// ml_kem.cpp
// ML-KEM-512
// Built with Botan 3

// Build: g++ -std=c++20 -O2 -Wall ml_kem.cpp -o mlkem $(pkg-config --cflags --libs botan-3)
// Run:    ./mlkem test [wycheproof_dir]     correctness checks
//         ./mlkem bench <N> [keygen_runs]    local timings, writes mlkem_bench.csv
//         ./mlkem server <port>              party V: owns the key pair, decapsulates, writes mlkem_server.csv
//         ./mlkem client <host> <port> <N>   party U: encapsulates N secrets, writes mlkem_client.csv

// Botan
#include <botan/auto_rng.h>
#include <botan/hash.h>
#include <botan/hex.h>
#include <botan/mac.h>
#include <botan/mem_ops.h>
#include <botan/xof.h>
#include <botan/pubkey.h>  // Botan's KEM interface - only used as a reference in test and bench
#include <botan/ml_kem.h>     // Botan's ML-KEM -  only used as a reference in test and bench

// Networking
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <unistd.h>

// Standard C++
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using Bytes = Botan::secure_vector<uint8_t>; // Byte array wiped from memory when freed
using ByteView = std::span<const uint8_t>; // Looks at bytes stored somewhere else without copying them

// Parameter set
constexpr size_t n = 256; // Coefficients per polynomial
constexpr uint32_t q = 3329; // The prime modulus
constexpr size_t k = 2; // Vectors of 2 polynomials for ML-KEM-512
constexpr size_t eta1 = 3; // Noise size for s, e and y
constexpr size_t eta2 = 2; // Noise size for e1 and e2
constexpr size_t du = 10; // Bits kept per coefficient of u in the ciphertext
constexpr size_t dv = 4; // Bits kept per coefficient of v in the ciphertext
constexpr size_t EK_LEN = 384 * k + 32; // Encapsulation key (800 bytes)
constexpr size_t DK_LEN = 768 * k + 96; // Decapsulation key (1632 bytes)
constexpr size_t CT_LEN = 32 * (du * k + dv); // Ciphertext (768 bytes)
constexpr size_t SS_LEN = 32; // Shared secret key K (32 bytes)
constexpr size_t MAC_KEY_LEN = 32; // MacKey (256 bits)
constexpr size_t KEY_DATA_LEN = 32; // The key the parties actually want
constexpr size_t KM_LEN = MAC_KEY_LEN + KEY_DATA_LEN; // Keying material derived from K (64 bytes)
constexpr size_t MAC_TAG_LEN = 32; // Full HMAC-SHA-256 output
constexpr size_t NONCE_LEN = 32; // V's random nonce, at least twice the 128 bit security strength
constexpr size_t WARMUP = 5; // First 5 runs are thrown away
const std::string ID_U = "party-U";
const std::string ID_V = "party-V";
const std::string KDF_LABEL = "ML-KEM-512 KC"; // Names what the derived keys are for

// Random number generator
Botan::RandomNumberGenerator& rng() { 
    static Botan::AutoSeeded_RNG r;
    return r;
}

// 32-bit number as 4 big-endian bytes
void put_u32(Bytes& out, uint32_t v) {
    for(int shift = 24; shift >= 0; shift -= 8) {
        out.push_back(static_cast<uint8_t>(v >> shift));
    }
}

void append(Bytes& out, ByteView b) { out.insert(out.end(), b.begin(), b.end()); } // Append bytes to a byte string
void append(Bytes& out, const std::string& s) { out.insert(out.end(), s.begin(), s.end()); } // Append a string to a byte string

// Concatenates two byte strings
Bytes concat(ByteView a, ByteView b) {
    Bytes out(a.begin(), a.end());
    append(out, b);
    return out;
}

// 1 if x == 0, else 0
uint8_t ct_is_zero(uint8_t x) {
    return static_cast<uint8_t>((static_cast<uint32_t>(x) - 1) >> 31); 
}

// 0xFF if a == b, else 0x00. Reads every byte so that there is no early exit
uint8_t ct_eq_mask(ByteView a, ByteView b) {
    if(a.size() != b.size()) 
        return 0x00; // Lengths are public, so this branch reveals nothing
    uint8_t diff = 0;
    for(size_t i = 0; i < a.size(); ++i) 
        diff |= a[i] ^ b[i];
    return static_cast<uint8_t>(0 - ct_is_zero(diff));
}

bool ct_equal(ByteView a, ByteView b) { return ct_eq_mask(a, b) == 0xFF; } // Checks tags and hashes

// H(s) = SHA3-256(s) (32 bytes)
Bytes H(ByteView s) {
    auto h = Botan::HashFunction::create_or_throw("SHA-3(256)");
    h->update(s);
    return h->final();
}

// J(s) = SHAKE256(s, 8 * 32) (32 bytes)
Bytes J(ByteView s) {
    auto xof = Botan::XOF::create_or_throw("SHAKE-256");
    xof->update(s);
    return xof->output(32);
}

// G(c) = SHA3-512(c), split into two 32-byte halves (a, b)
std::pair<Bytes, Bytes> G(ByteView c) {
    auto h = Botan::HashFunction::create_or_throw("SHA-3(512)");
    h->update(c);
    const Bytes ab = h->final();
    return {Bytes(ab.begin(), ab.begin() + 32), Bytes(ab.begin() + 32, ab.end())};
}

// PRF_eta(s, b) = SHAKE256(s || b, 8 * 64 * eta)
Bytes PRF(size_t eta, ByteView s, uint8_t b) {
    auto xof = Botan::XOF::create_or_throw("SHAKE-256");
    xof->update(s);
    xof->update(ByteView(&b, 1));
    return xof->output(64 * eta);
}

// Addition, subtraction and multiplication mod q
uint16_t add_q(uint32_t a, uint32_t b) { return static_cast<uint16_t>((a + b) % q); }
uint16_t sub_q(uint32_t a, uint32_t b) { return static_cast<uint16_t>((a + q - b) % q); }
uint16_t mul_q(uint32_t a, uint32_t b) { return static_cast<uint16_t>((a * b) % q); }

struct Poly { // 256 coefficients, each from 0 to 3328 stored in 16 bits.
    std::array<uint16_t, n> c{}; // Starts every coefficient at 0
    Poly() = default;
    Poly(const Poly&) = default;
    Poly& operator=(const Poly&) = default;
    ~Poly() { Botan::secure_scrub_memory(c.data(), sizeof(c)); } // Wiped when freed
    uint16_t& operator[](size_t i) { return c[i]; } // Writes a coefficient i
    uint16_t operator[](size_t i) const { return c[i]; } // Reads a constant coefficient i
};

using PolyVec = std::array<Poly, k>; // 2 polynomials
using PolyMat = std::array<PolyVec, k>; // 2 x 2 polynomials

// Add matching coefficients
Poly add(const Poly& a, const Poly& b) {
    Poly r;
    for(size_t i = 0; i < n; ++i)
        r[i] = add_q(a[i], b[i]);
    return r;
}

// Subtracting matching coefficients
Poly sub(const Poly& a, const Poly& b) {
    Poly r;
    for(size_t i = 0; i < n; ++i) 
        r[i] = sub_q(a[i], b[i]);
    return r;
}

// Adds matching polynomials
PolyVec add(const PolyVec& a, const PolyVec& b) {
    PolyVec r;
    for(size_t i = 0; i < k; ++i)
        r[i] = add(a[i], b[i]);
    return r;
}

// Compress a number mod 3329 into d bits
uint16_t Compress(uint32_t x, size_t d) { return static_cast<uint16_t>((((x << d) + q / 2) / q) & ((1u << d) - 1)); }

// Obtain the number back
uint16_t Decompress(uint32_t y, size_t d) { return static_cast<uint16_t>((y * q + (1u << (d - 1))) >> d); }

// Compress for every coefficient of a polynomial
Poly Compress(const Poly& f, size_t d) {
    Poly r;
    for(size_t i = 0; i < n; ++i)
        r[i] = Compress(f[i], d);
    return r;
}

// Decompress for every coefficient of a polynomial
Poly Decompress(const Poly& f, size_t d) {
    Poly r;
    for(size_t i = 0; i < n; ++i)
        r[i] = Decompress(f[i], d);
    return r;
}
// Compress for every polynomial of a vector
PolyVec Compress(const PolyVec& v, size_t d) {
    PolyVec r;
    for(size_t i = 0; i < k; ++i)
        r[i] = Compress(v[i], d);
    return r;
}

// Decompress for every polynomial of a vector
PolyVec Decompress(const PolyVec& v, size_t d) {
    PolyVec r;
    for(size_t i = 0; i < k; ++i)
        r[i] = Decompress(v[i], d);
    return r;
}

// Packs 256 numbers of d bits each into 32 * d bytes
Bytes ByteEncode(const Poly& F, size_t d) {
    Bytes B;
    B.reserve(32 * d);
    uint64_t acc = 0;
    size_t bits = 0;
    for(size_t i = 0; i < n; ++i) {
        acc |= static_cast<uint64_t>(F[i]) << bits;
        bits += d;
        while(bits >= 8) {
            B.push_back(static_cast<uint8_t>(acc));
            acc >>= 8;
            bits -= 8;
        }
    }
    return B;
}

// Reverse operation using BytesToBits
Poly ByteDecode(ByteView B, size_t d) {
    const uint64_t mask = (uint64_t(1) << d) - 1;
    Poly F;
    uint64_t acc = 0;
    size_t bits = 0;
    size_t pos = 0;
    for(size_t i = 0; i < n; ++i) {
        while(bits < d) {
            acc |= static_cast<uint64_t>(B[pos++]) << bits;
            bits += 8;
        }
        const uint32_t v = static_cast<uint32_t>(acc & mask);
        F[i] = static_cast<uint16_t>(d == 12 ? v % q : v);
        acc >>= d;
        bits -= d;
    }
    return F;
}

// A vector is encoded polynomial by polynomial, one block of 32 * d bytes after another
Bytes ByteEncode(const PolyVec& v, size_t d) {
    Bytes B;
    for(const Poly& f : v)
        append(B, ByteEncode(f, d));
    return B;
}

// A vector is decoded block by block
PolyVec ByteDecodeVec(ByteView B, size_t d) {
    PolyVec v;
    for(size_t i = 0; i < k; ++i)
        v[i] = ByteDecode(B.subspan(32 * d * i, 32 * d), d); // subspan(start, length) is the slice B[start:start+length]
    return v;
}

// Turns a 34-byte seed into a polynomial whose coefficients look uniformly random mod q
Poly SampleNTT(ByteView B) {
    auto xof = Botan::XOF::create_or_throw("SHAKE-128"); // ctx = XOF.Init()
    xof->update(B); // XOF.Absorb(ctx, B)
    std::array<uint8_t, 168> C{}; // 56 squeezes of 3 bytes at once
    size_t pos = C.size(); // Nothing yet
    Poly a_hat;
    size_t j = 0;
    while(j < n) { // Counts coefficients accepted so far
        if(pos == C.size()) {  // When the block is used up, squeeze the next one
            xof->output(C);
            pos = 0;
        }
        const uint32_t d1 = C[pos] + 256 * (C[pos + 1] % 16); // 0 <= d1 < 2^12
        const uint32_t d2 = C[pos + 1] / 16 + 16 * C[pos + 2]; // 0 <= d2 < 2^12
        pos += 3;
        if(d1 < q) { // Keep a number only if it is below q
            a_hat[j] = static_cast<uint16_t>(d1);
            ++j;
        }
        if(d2 < q && j < n) { // stops d2 from writing past the end
            a_hat[j] = static_cast<uint16_t>(d2);
            ++j;
        }
    }
    return a_hat;
}

uint32_t bit(ByteView B, size_t i) { return (B[i / 8] >> (i % 8)) & 1u; } // Bit i of a byte string

// Random noise
Poly SamplePolyCBD(ByteView B, size_t eta) {
    Poly f;
    for(size_t i = 0; i < n; ++i) { // For each coefficient, add up η random bits into x, η more into y, and output x - y
        uint32_t x = 0;
        uint32_t y = 0;
        for(size_t j = 0; j < eta; ++j) {
            x += bit(B, 2 * i * eta + j); // 0 <= x <= eta
            y += bit(B, 2 * i * eta + eta + j); // 0 <= y <= eta
        }
        f[i] = static_cast<uint16_t>((x + q - y) % q); // x - y mod q
    }
    return f;
}

// Reverses 7 bits
uint32_t BitRev7(uint32_t r) {
    uint32_t out = 0;
    for(uint32_t b = 0; b < 7; ++b) 
        out |= ((r >> b) & 1u) << (6 - b);
    return out;
}

// base^e mod q by square and multiply
uint32_t pow_q(uint32_t base, uint32_t e) {
    uint32_t r = 1;
    base %= q;
    while(e > 0) {
        if(e & 1u)
            r = mul_q(r, base);
        base = mul_q(base, base);
        e >>= 1;
    }
    return r;
}

// The 128 values zeta^BitRev7(i) mod q, zeta = 17
const std::array<uint16_t, 128>& zetas() {
    static const std::array<uint16_t, 128> table = [] {
        std::array<uint16_t, 128> t {};
        for(uint32_t i = 0; i < 128; ++i)
            t[i] = static_cast<uint16_t>(pow_q(17, BitRev7(i)));
        return t;
    }();
    return table;
}

// The 128 values zeta^(2 * BitRev7(i) + 1) mod q
const std::array<uint16_t, 128>& gammas() {
    static const std::array<uint16_t, 128> table = [] {
        std::array<uint16_t, 128> t{};
        for(uint32_t i = 0; i < 128; ++i)
            t[i] = static_cast<uint16_t>(pow_q(17, 2 * BitRev7(i) + 1));
        return t;
    } ();
    return table;
}

// Number Theoretic Transform
Poly NTT(Poly f) {
    size_t i = 1;
    for(size_t len = 128; len >= 2; len /= 2) // At each level the array splits into blocks of 2 * len, and each block gets its own zeta
        for(size_t start = 0; start < n; start += 2 * len) {
            const uint32_t zeta = zetas()[i]; // i runs from 1 to 127 across the whole transform
            ++i;
            for(size_t j = start; j < start + len; ++j) { // Splits one polynomial into two
                const uint16_t t = mul_q(zeta, f[j + len]);
                f[j + len] = sub_q(f[j], t);
                f[j] = add_q(f[j], t);
            }
        }
    return f; // 128 pairs (f[2i], f[2i + 1])
}

// Runs the levels of the NTT backwards
Poly NTT_inv(Poly f) {
    size_t i = 127;
    for(size_t len = 2; len <= 128; len *= 2) // len = 2 up to 128
        for(size_t start = 0; start < n; start += 2 * len) {
            const uint32_t zeta = zetas()[i]; // Twiddles in reverse order
            --i;
            for(size_t j = start; j < start + len; ++j) {
                const uint16_t t = f[j]; // (a, b) -> (a + b, zeta * (b - a))
                f[j] = add_q(t, f[j + len]);
                f[j + len] = mul_q(zeta, sub_q(f[j + len], t));
            }
        }
    for(size_t j = 0; j < n; ++j)
        f[j] = mul_q(f[j], 3303); // 3303 = 128^-1 mod q
    return f;
}

// Multiplication of base case for NTTs
std::array<uint16_t, 2> BaseCaseMultiply(uint32_t a0, uint32_t a1, uint32_t b0, uint32_t b1, uint32_t gamma) {
    const uint16_t c0 = add_q(mul_q(a0, b0), mul_q(mul_q(a1, b1), gamma));
    const uint16_t c1 = add_q(mul_q(a0, b1), mul_q(a1, b0));
    return {c0, c1};
}

// 128 independent base-case products, one per pair, each with its own γ
Poly MultiplyNTTs(const Poly& f_hat, const Poly& g_hat) {
    Poly h_hat;
    for(size_t i = 0; i < 128; ++i) {
        const auto c = BaseCaseMultiply(f_hat[2 * i], f_hat[2 * i + 1], g_hat[2 * i], g_hat[2 * i + 1], gammas()[i]);
        h_hat[2 * i] = c[0];
        h_hat[2 * i + 1] = c[1];
    }
    return h_hat;
}

// Run NTT on each of the k entries
PolyVec NTT(const PolyVec& v) {
    PolyVec r;
    for(size_t i = 0; i < k; ++i) 
        r[i] = NTT(v[i]);
    return r;
}

// Run NTT^-1 on each of the k entries
PolyVec NTT_inv(const PolyVec& v) {
    PolyVec r;
    for(size_t i = 0; i < k; ++i)
        r[i] = NTT_inv(v[i]);
    return r;
}

// Dot product. Multiply matching entries in the NTT domain and add
Poly dot(const PolyVec& u_hat, const PolyVec& v_hat) {
    Poly z_hat;
    for(size_t j = 0; j < k; ++j)
        z_hat = add(z_hat, MultiplyNTTs(u_hat[j], v_hat[j]));
    return z_hat;
}

// Matrix times vector
PolyVec mul(const PolyMat& A_hat, const PolyVec& u_hat) {
    PolyVec w_hat;
    for(size_t i = 0; i < k; ++i)
        w_hat[i] = dot(A_hat[i], u_hat);
    return w_hat;
}

// Same multiplication with rows and columns swapped
PolyVec mul_transposed(const PolyMat& A_hat, const PolyVec& u_hat) {
    PolyVec y_hat;
    for(size_t i = 0; i < k; ++i)
        for(size_t j = 0; j < k; ++j)
            y_hat[i] = add(y_hat[i], MultiplyNTTs(A_hat[j][i], u_hat[j]));
    return y_hat;
}

// Builds the public matrix Â from the 32-byte seed ρ
PolyMat generate_A(ByteView rho) {
    PolyMat A_hat;
    for(size_t i = 0; i < k; ++i)
        for(size_t j = 0; j < k; ++j) {
            Bytes B(rho.begin(), rho.end());
            B.push_back(static_cast<uint8_t>(j)); // j is byte 33
            B.push_back(static_cast<uint8_t>(i)); // i is byte 34
            A_hat[i][j] = SampleNTT(B);
        }
    return A_hat;
}

struct PkeKeyPair {
    Bytes ek_pke; // Encryption key: ByteEncode12(t_hat) || rho, 800 bytes
    Bytes dk_pke; // Decryption key: ByteEncode12(s_hat), 768 bytes
};

// Key Generation
PkeKeyPair K_PKE_KeyGen(ByteView d) {
    Bytes d_k(d.begin(), d.end());
    d_k.push_back(static_cast<uint8_t>(k)); // d || k
    const auto [rho, sigma] = G(d_k); // (ρ, σ) ← G(d ‖ k)
    uint8_t N = 0; // PRF counter
    const PolyMat A_hat = generate_A(rho); // Â in NTT form
    PolyVec s;
    PolyVec e;
    for(size_t i = 0; i < k; ++i) { // Secret s
        s[i] = SamplePolyCBD(PRF(eta1, sigma, N), eta1);
        ++N;
    }
    for(size_t i = 0; i < k; ++i) { // Error e
        e[i] = SamplePolyCBD(PRF(eta1, sigma, N), eta1);
        ++N;
    }
    const PolyVec s_hat = NTT(s);
    const PolyVec e_hat = NTT(e);
    const PolyVec t_hat = add(mul(A_hat, s_hat), e_hat); // Compute t̂ = Âŝ + ê
    PkeKeyPair pke;
    pke.ek_pke = ByteEncode(t_hat, 12);
    append(pke.ek_pke, rho); // ekPKE = ByteEncode12(t̂) ‖ ρ
    pke.dk_pke = ByteEncode(s_hat, 12); // dkPKE = ByteEncode12(ŝ)
    return pke;
}

// Encrypts a 32-byte message m using randomness r
Bytes K_PKE_Encrypt(ByteView ek_pke, ByteView m, ByteView r) {
    uint8_t N = 0;
    const PolyVec t_hat = ByteDecodeVec(ek_pke.first(384 * k), 12); // Decode t̂ from the first 768 bytes of the key
    const ByteView rho = ek_pke.subspan(384 * k, 32); // Take ρ from the last 32
    const PolyMat A_hat = generate_A(rho); // Regenerate the same Â the key owner used
    PolyVec y;
    PolyVec e1;
    for(size_t i = 0; i < k; ++i) { //  y (η1 = 3, N = 0, 1)
        y[i] = SamplePolyCBD(PRF(eta1, r, N), eta1);
        ++N;
    }
    for(size_t i = 0; i < k; ++i) { // e1 (η2 = 2, N = 2, 3)
        e1[i] = SamplePolyCBD(PRF(eta2, r, N), eta2);
        ++N;
    }
    const Poly e2 = SamplePolyCBD(PRF(eta2, r, N), eta2); // e2 (N = 4)
    const PolyVec y_hat = NTT(y);
    const PolyVec u = add(NTT_inv(mul_transposed(A_hat, y_hat)), e1); // u = ATy + e1
    const Poly mu = Decompress(ByteDecode(m, 1), 1); // Turns 32 bytes into 256 bits, and maps bit 0 -> 0 and bit 1 -> 1665 ≈ q/2
    const Poly v = add(add(NTT_inv(dot(t_hat, y_hat)), e2), mu); // v = tTy + e2 + μ
    Bytes c = ByteEncode(Compress(u, du), du); // Compress u to 10 bits per coefficient
    append(c, ByteEncode(Compress(v, dv), dv)); // Compress v to 4 bits
    return c;
}

// Decryption
Bytes K_PKE_Decrypt(ByteView dk_pke, ByteView c) {
    const ByteView c1 = c.first(32 * du * k); // Split c into c1 (640 bytes)
    const ByteView c2 = c.subspan(32 * du * k, 32 * dv); // Split c into c2 (128 bytes)
    const PolyVec u_prime = Decompress(ByteDecodeVec(c1, du), du); // Undo the compression (u)
    const Poly v_prime = Decompress(ByteDecode(c2, dv), dv); // Undo the compression (v)
    const PolyVec s_hat = ByteDecodeVec(dk_pke, 12); // Secret ŝ
    const Poly w = sub(v_prime, NTT_inv(dot(s_hat, NTT(u_prime)))); // w = v′ − sTu′
    return ByteEncode(Compress(w, 1), 1); //Rounds each coefficient to 0 or 1
}

struct KeyPair {
    Bytes ek; // Encapsulation key, 800 bytes (public)
    Bytes dk; // Decapsulation key, 1632 bytes (secret)
    Bytes seed; // d || z, 64 bytes (secret)
}

// Turns two 32-byte random seeds into ML-KEM's key pair
KeyPair ML_KEM_KeyGen_internal(ByteView d, ByteView z) {
    const PkeKeyPair pke = K_PKE_KeyGen(d); //Set encapsulation key
    KeyPair kp;
    kp.ek = pke.ek_pke;
    kp.dk = pke.dk_pke; // dk = dkPKE ‖ ek ‖ H(ek) ‖ z
    append(kp.dk, kp.ek);
    append(kp.dk, H(kp.ek));
    append(kp.dk, z);
    kp.seed = concat(d, z);
    return kp;
}

struct Encapsulation {
    Bytes K; // Shared secret key, 32 bytes (secret)
    Bytes c; // Cyphertext, 768 bytes (public)
}

// Produces the shared secret K and the ciphertext c
Encapsulation ML_KEM_Encaps_internal(ByteView ek, ByteView m) {
    const auto [K, r] = G(concat(m, H(ek))); // (K, r) ← G(m ‖ H(ek))
    return {K, K_PKE_Encrypt(ek, m, r)}; // Encrypt m with randomness r
}

// Turns V's decapsulation key and the 768-byte c into a 32-byte shared secret
Bytes ML_KEM_Decaps_internal(ByteView dk, ByteView c) {
    const ByteView dk_pke = dk.subspan(0, 384 * k); // Slice dk into its four parts
    const ByteView ek_pke = dk.subspan(384 * k, 384 * k + 32);
    const ByteView h = dk.subspan(768 * k + 32, 32);
    const ByteView z = dk.subspan(768 * k + 64, 32);
    const Bytes m_prime = K_PKE_Decrypt(dk_pke, c); // Decrypt to m'
    auto [K_prime, r_prime] = G(concat(m_prime, h)); // Derive (K', r')
    const Bytes K_bar = J(concat(z, c)); // Implicit rejectiuon key K̄ = J(z ‖ c)
    const Bytes c_prime = K_PKE_Encrypt(ek_pke, m_prime, r_prime); // Re-encrypt m' with r'.
    const uint8_t keep = ct_eq_mask(c, c_prime); // 0xFF if c == c', 0x00 if not
    for(size_t i = 0; i < SS_LEN; ++i) 
        K_prime[i] = static_cast<uint8_t>((K_prime[i] & keep) | (K_bar[i] & ~keep));
    return K_prime; // One 32-byte key
}

// Key Generation
KeyPair ML_KEM_KeyGen() {
    Bytes d(32);
    Bytes z(32);
    rng().randomize(d);
    rng().randomize(z);
    return ML_KEM_KeyGen_internal(d, z);
}

// Checks encapsulation key, ran once per connection by U and returns "" if the key passes
std::string check_encaps_key(ByteView ek) {
    if(ek.size() != EK_LEN) // Type check
        return "encapsulation key has the wrong length";
    const ByteView t = ek.first(384 * k);
    const Bytes test = ByteEncode(ByteDecodeVec(t, 12), 12); // Modulus check
    if(!std:equal(test.begin(), test.end(), t.begin(), t.end()))
        return "encapsulation key has a coefficient of q or more";
    return "";
}

// Checks decapsulation key, ran once per connection by V and returns "" if the key passes
std::string check_decaps_key(ByteView dk) {
    if(dk.size() != DK_LEN) // Type check
        return "decapsulation key has the wrong length";
    const Bytes test = H(dk.subspan(384 * k, 384 * k + 32)); // Hash check
    if(!ct_equal(test, dk.subspan(768 * k + 32, 32)))
        return "decapsulation key failed the hash check";
    return "";
}

// Key Encapsulation
Encapsulation ML_KEM_Encaps(ByteView ek) {
    if(ek.size() != EK_LEN) // Length check
        throw std::runtime_error("encapsulation key has the wrong length");
    Bytes m(32); // 32 random bytes m
    rng().randomize(m);
    return ML_KEM_Encaps_internal(ek, m);
}

// Key Decapsulation
Bytes ML_KEM_Decaps(ByteView dk, ByteView c) {
    if(c.size() != CT_LEN) // Cyphertext length check
        throw std::runtime_error("ciphertext has the wrong length");
    if(dk.size() != DK_LEN) // Key length check
        throw std::runtime_error("decapsulation key has the wrong length");
    return ML_KEM_Decaps_internal(dk, c);
}

// Key pair check
std::string check_key_pair(const KeyPair& kp) {
    if(kp.seed.size() == 64) { // Seed consistency
        const ByteView seed(kp.seed);
        const KeyPair again = ML_KEM_KeyGen_internal(seed.first(32), seed.las(32));
        if(again.ek != kp.ek || again.dk != kp.dk)
            return "key pair does not match its seed";
    }
    if(const std::string p = check_encaps_key(kp.ek); !p.empty()) // Encapsulation key check
        return p;
    if(const std::string p = check_decaps_key(kp.dk); !p.empty()) // Decapsulation key check
        return p;
    Bytes m(32); // Pair-wise consistency check
    rng().randomize(m);
    const Encapsulation enc = ML_KEM_Encaps_internal(kp.ek, m);
    if(ML_KEM_Decaps_internal(kp.dk, enc.c) != enc.K)
        return "pair-wise consistency failure";
    return "";
}

// Datalen || Data
void append_lv(Bytes& out, const std::string& s) {
    put_u32(out, static_cast<uint32_t>(s.size()));
    append(out, s);
}

// // A = ID_U || ID_V
Bytes additional_input() {
    Bytes A;
    append_lv(A, ID_U);
    append_lv(A, ID_V);
    return A;
}

// HMAC-SHA-256 from Botan
Bytes hmac_sha256(ByteView key, ByteView data) {
    auto mac = Botan::MessageAuthenticationCode::create_or_throw("HMAC(SHA-256)");
    mac->set_key(key);
    mac->update(data);
    return mac->final();
}

// Key Derivation Function
Bytes KDF(ByteView K) {
    Bytes fixed; // Label || 0x00 || Context || [L]_32
    append(fixed, KDF_LABEL);
    fixed.push_back(0x00);
    append(fixed, additional_input());
    put_u32(fixed, 8 * KM_LEN); // L = 512 bits
    Bytes out;
    for(uint32_t i = 1; out.size() < KM_LEN; ++i) { // n = ceil(L / 256) = 2 rounds
        Bytes block;
        put_u32(block, i); // [i]_32 || fixed input data
        append(block, fixed);
        append(out, hmac_sha256(K, block)); // K(i) = HMAC(K, [i]32 ‖ fixed), for i = 1, 2
    }
    out.resize(KM_LEN);
    return out; // MacKey || KeyData
}

Bytes mac_data_V(ByteView nonce, ByteView c) { // MAC_DATA = KC_Step_Label ‖ IDP ‖ IDR ‖ EphP ‖ EphR ‖ ExtraP ‖ ExtraR
    Bytes data;
    append(data, std::string("KC_1_D")); // First key-confirmation message
    append_lv(data, ID_V); // The provider, V (IDP)
    append_lv(data, ID_U); // The recipient, U (IDR)
    append(data, nonce); // EphP
    append(data, c); // EphR
    return data; // ExtraP and ExtraR
}

// MacTag = T[HMAC(MacKey, MAC_Data)]
Bytes mac_tag(ByteView mac_key, ByteView mac_data) {
    Bytes tag = hmac_sha256(mac_key, mac_data);
    tag.resize(MAC_TAG_LEN); // Keep the leftmost MacTagLen bytes
    return tag;
}

struct SenderState {
    Bytes c, mac_key, key_data; // What party U keeps after sending
}

SenderState party_U_wrap(ByteView ekV) {
    const Encapsulation enc = ML_KEM_Encaps(ekV); // (K, c) = ML-KEM.Encaps(ek)
    const Bytes km = KDF(enc.K); // MacKey || KeyData = KDF(K)
    SenderState u;
    u.c = enc.c;
    u.mac_key.assign(km.begin(), km.begin() + MAC_KEY_LEN);
    u.key_data.assign(km.begin() + MAC_KEY_LEN, km.end());
    return u; // Send c (by the caller)
}

//What party V ends up with
struct ReceiverResult {
    Bytes key_data, nonce, tag;
};

//Decapsulate, derive the same MacKey || KeyData, pick a new 32-byte nonce and compute MacTagV
ReceiverResult party_V_unwrap(const KeyPair& kpV, ByteView c) {
    const Bytes K = ML_KEM_Decaps(kpV.dk, c); // K' = ML-KEM.Decaps(dk, c)
    const Bytes km = KDF(K); // MacKey || KeyData = KDF(K')
    const Bytes mac_key(km.begin(), km.begin() + MAC_KEY_LEN);
    ReceiverResult v;
    v.nonce.resize(NONCE_LEN);
    rng().randomize(v.nonce); // a new nonce for every exchange
    v.tag = mac_tag(mac_key, mac_data_V(v.nonce, c)); // MacTagV, sent back with the nonce
    v.key_data.assign(km.begin() + MAC_KEY_LEN, km.end());
    return v;
}

// Recompute the tag with V's nonce and compare
bool party_U_confirm(const SenderState& u, ByteView nonce, ByteView tagV) {
    if(nonce.size() != NONCE_LEN || tagV.size() != MAC_TAG_LEN)
        return false;
    const Bytes expected = mac_tag(u.mac_key, mac_data_V(nonce, u.c));
    return ct_equal(expected, tagV);
}

// NETWORK

constexpr uint32_t MAX_FRAME = 4096; // Nothing is bigger than 4096 bytes

// Keep sending until everything has gone out
void send_all(int fd, const uint8_t* p, size_t len) {
    while(len > 0) {
        ssize_t w = ::send(fd, p, len, MSG_NOSIGNAL);
        if(w <= 0)  // The other side might have closed the connection
            throw std::runtime_error("send failed");
        p += w; // Move past the bytes that went out
        len -= static_cast<size_t>(w); // Fewer bytes left to send
    }
}

// Keep receiving until n bytes have arrived
bool recv_all(int fd, uint8_t* p, size_t len) {
    size_t got = 0;
    while(got < len) {
        ssize_t r = ::recv(fd, p + got, len - got, 0);
        if(r == 0 && got == 0) return false; // The other side finished and hung up
        if(r <= 0) throw std::runtime_error("connection lost mid-message"); // Something went wrong
        got += static_cast<size_t>(r);
    }
    return true;
}

// Every message starts with 4 bytes that give the payload's length
void send_frame(int fd, const ByteView payload) {
    Bytes frame;
    put_u32(frame, static_cast<uint32_t>(payload.size()));
    append(frame, payload);
    send_all(fd, frame.data(), frame.size());
}

// Reads exactly 4 bytes to get the length of the message
bool recv_frame(int fd, Bytes& out) {
    uint8_t hdr[4];
    if(!recv_all(fd, hdr, 4)) return false;
    const uint32_t len = (uint32_t(hdr[0]) << 24) | (uint32_t(hdr[1]) << 16) | (uint32_t(hdr[2]) << 8) | hdr[3]; // Rebuilds the length from the 4 bytes
    if(len > MAX_FRAME) throw std::runtime_error("frame too large"); // Check length of the frame before trusting it
    out.resize(len);
    if(len > 0 && !recv_all(fd, out.data(), len)) throw std::runtime_error("connection lost mid-message");
    return true;
}

// Disable Nagle's algorithm, which holds onto small amounts of data in case more is coming, to send them on a larger packet (bad for benchmarking speed)
void no_delay(int fd) {
    int one = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

// Client side
int connect_to(const std::string& host, const std::string& port) {
    addrinfo hints {};
    hints.ai_family = AF_INET; // IPv4 only
    hints.ai_socktype = SOCK_STREAM; // TCP
    addrinfo* res = nullptr;
    if(::getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0) throw std::runtime_error("cannot resolve " + host);
    int fd = ::socket(res->ai_family, res->ai_socktype, res->ai_protocol); // Creates an unconnected socket
    if(fd < 0 || ::connect(fd, res->ai_addr, res->ai_addrlen) != 0) { // Contacts the server
        if(fd >= 0) ::close(fd);
        :: freeaddrinfo(res); // Frees the memory get addrinfo allocated
        throw std::runtime_error("cannot connect to " + host + ":" + port);
    }
    ::freeaddrinfo(res); // Frees the memory get addrinfo allocated
    no_delay(fd);
    return fd; // Return the connected socket
}

// Server side
int listen_on(uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY); // Listen on every IP that the machine has
    addr.sin_port = htons(port);
    if(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || ::listen(fd, 1) != 0) { // Claims the port and marks the socket as a server
        throw std::runtime_error("cannot listen on port " + std::to_string(port)); 
    }
    return fd; // Returns a listening socket
}

// BENCHMARKING

using Clock = std::chrono::steady_clock;

//Microseconds of wall-clock since t0
double micros_since(Clock::time_point t0) {
    return std::chrono::duration<double, std::micro>(Clock::now() - t0).count();
}

// How long the processor worked for this program (not including how long it waited)
double cpu_micros() {
    timespec ts{};
    ::clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts);
    return static_cast<double>(ts.tv_sec) * 1e6 + static_cast<double>(ts.tv_nsec) / 1e3;
}

// The most RAM this process has held at once so far, in KiB
long peak_memory_kib() { 
    rusage ru{};
    ::getrusage(RUSAGE_SELF, &ru);
    return ru.ru_maxrss;
}

struct Sample { // One measurement of one operation (its wall-clock time and its CPU time)
    double wall_us, cpu_us;
};

struct Stopwatch { // Reads both clocks
    Clock::time_point wall0 = Clock::now();
    double cpu0 = cpu_micros();
    Sample stop() const {
        const double cpu = cpu_micros() - cpu0; 
        return {micros_since(wall0), cpu};
    }
};

struct Series { // Every kept measurement of one operation
    std::string name;
    std::vector<double> wall{}, cpu{};
    void add(const Sample& s) {
        wall.push_back(s.wall_us);
        cpu.push_back(s.cpu_us);
    }
};

// Prints one row of the results table for one operation
void report(const Series& s) {
    if(s.wall.empty()) return; 
    std::vector<double> w = s.wall;
    std::sort(w.begin(), w.end()); // Sort a copy of the wall times (smallest first, median in the middle and 95th percentile 95% of the way along)
    double wall_sum = 0, cpu_sum = 0;
    for(size_t i = 0; i < w.size(); ++i) { // Add up all wall and CPU times.
        wall_sum += s.wall[i];
        cpu_sum += s.cpu[i];
    }
    const double median = w[w.size() / 2];
    const double p95 = w[std::min(w.size() - 1, w.size() * 95 / 100)]; // 95% of runs were at least as fast
    std::printf("%-24s %6zu %10.1f %10.1f %10.1f %10.1f %6.1f%%\n", s.name.c_str(), w.size(), w.front(), median, p95, wall_sum / static_cast<double>(w.size()), wall_sum > 0 ? 100 * cpu_sum / wall_sum : 0.0);
}

// Prints the table header, one row per operation, and writes every individual run to a CSV file
void report_all(const std::vector<const Series*>& all, const char* csv_path) {
    std::printf("%-24s %6s %10s %10s %10s %10s %7s\n", "operation (microseconds)", "n", "min", "median", "p95", "mean", "CPU");
    for(const Series* s : all) 
        report(*s);
    std::ofstream csv(csv_path);
    csv << "operation,run,wall_us,cpu_us\n";
    for(const Series* s : all)
        for(size_t i = 0; i < s->wall.size(); ++i)
            csv << s->name << ',' << i << ',' << s->wall[i] << ',' << s->cpu[i] << '\n';
}

// Prints the peak memory at the start of the mode
void report_memory(long start_kib) {
    std::printf("peak memory (max resident set): %ld KiB at start, %ld KiB at end\n", start_kib, peak_memory_kib());
}

// Reads public values and constants to obtain sizes
void report_sizes(const PublicKey& pub, const Bytes& C) {
    const size_t e_len = pub.e.bytes();
    std::printf("sizes in bytes\n");
    std::printf("  encapsulation key ek               %5zu\n", kp.ek.size());
    std::printf("  decapsulation key dk               %5zu\n", kp.dk.size());
    std::printf("  key-pair seed (d, z)               %5zu\n", kp.seed.size());
    std::printf("  ciphertext c                       %5zu\n", c.size());
    std::printf("  nonce (V's ephemeral data)         %5zu\n", NONCE_LEN);
    std::printf("  MacTag                             %5zu\n", MAC_TAG_LEN);
    std::printf("  shared secret key K (KEM output)   %5zu\n", SS_LEN);
    std::printf("  keying material (MacKey, KeyData)  %5zu\n", KM_LEN);
    std::printf("  shared secret (KeyData)            %5zu\n", KEY_DATA_LEN);
}

// SERVER SIDE BENCHMARKING

// Run ML-KEM on the server side, measuring each process
int run_server(uint16_t port) {
    const long mem0 = peak_memory_kib(); // Baseline peak memory
    Stopwatch sw; // Generate V's key pair once and report how long it took
    const KeyPair kpV = ML_KEM_KeyGen();
    const Sample kg = sw.stop();
    std::printf("key generation: %.1f ms (CPU %.1f ms)\n", kg.wall_us / 1000, kg.cpu_us / 1000);
    const std::string problem = check_key_pair(kpV); // Validate our own key before offering it
    if (!problem.empty()) throw std::runtime_error("own key pair invalid: " + problem);
    const int ls = listen_on(port); // Start listening on the chosen port
    std::printf("party V listening on port %u\n", port);
    for(;;) { // Serve one party U at a time until stopped
        const int fd = ::accept(ls, nullptr, nullptr); // Wait until party U connects. Returns a new socket for this conversation
        if(fd < 0) continue;
        no_delay(fd);
        Series unwrap{"V unwrap+tag"};
        try {
            // Message 1 is the public key (n, e)
            send_frame(fd, kpV.ek);
            Bytes c;
            for(size_t run = 0; recv_frame(fd, c); ++run) { // Repeatedly read a ciphertext until the client closes the connection
                Stopwatch t; // Times only V's computation
                ReceiverResult v = party_V_unwrap(kV, c);
                const Sample s = t.stop();
                send_frame(fd, concat(v.nonce, v.tag)); // MacTagV is sent back to Party U. Not part of the measurement
                if(run >= WARMUP) unwrap.add(s); // Skip warm-up runs
            }
        } catch(const std::exception& ex) {
            std::printf("connection ended: %s\n", ex.what()); // Report and end the connection if something goes wrong
        }
        ::close(fd);
        if(!unwrap.wall.empty()) { // A failed connection must not overwrite the last server.csv
            report_all({&unwrap}, "mlkem_server.csv");
            report_memory(mem0);
        }
    }
}

// CLIENT SIDE BENCHMARKING

// Run ML-KEM on the client side, measuring each process
int run_client(const std::string& host, const std::string& port, size_t n_runs) {
    const long mem0 = peak_memory_kib(); // Baseline peak memory
    // Connect to V and read message 1
    const int fd = connect_to(host, port);
    Bytes ekV;
    if(!recv_frame(fd, ekV)) throw std::runtime_error("server closed before sending its encapsulation key");
    const size_t key_bytes = 4 + ekv.size(); // Size of the message 1 on the wire
    const PublicKey pubV{BS2I(nb), BS2I(eb)}; // Turn the received bytes into numbers
    // Partial public-key validation before using the key
    Stopwatch sw;
    const std::string problem = check_encaps_key(ekV);
    const Sample pv = sw.stop();
    std::printf("public-key validation (encapsulation key check): %.3f ms (CPU %.3f ms)\n", pv.wall_us / 1000, pv.cpu_us / 1000);
    if(!problem.empty()) throw std::runtime_error("refusing encapsulation key: " + problem); // If the key fails, refuse to continue
    Series wrap{"U wrap"}, rtt{"U round trip"}, confirm{"U confirm"}; // Three measured steps per exchange
    size_t sent = 0, received = 0; // Byte counters for messages 2 and 3
    for(size_t run = 0; run < WARMUP + n_runs; ++run) { // Runs the full exchange
        Stopwatch t1; // wrap
        SenderState u = party_U_wrap(ekV);
        const Sample w = t1.stop();
        Stopwatch t2; // Round trip from sending C until the tag has fully arrived
        send_frame(fd, u.c);
        Bytes reply;
        if(!recv_frame(fd, reply)) throw std::runtime_error("party V closed the connection: transaction failed"); // If V hangs up instead of replying, V failed to decrypt
        const Sample r = t2.stop();
        Stopwatch t3; // Recompute and compare the tag
        const bool ok = rv.size() == NONCE_LEN + MAC_TAG_LEN && party_U_confirm(u, rv.first(NONCE_LEN), rv.last(MAC_TAG_LEN));
        const Sample c = t3.stop();
        if(!ok) throw std::runtime_error("key confirmation failed: discard the key"); // A wrong tag means U must discard the key
        // Count message 2 and message 3
        sent += 4 + u.c.size();
        received += 4 + reply.size();
        if(run >= WARMUP) { // Keep the three samples, skipping warm-up runs
            wrap.add(w);
            rtt.add(r);
            confirm.add(c);
        }
    }
    ::close(fd); // Closes the connection
    const size_t runs = WARMUP + n_runs;
    std::printf("%zu exchanges completed, every key confirmed\n", n_runs);
    report_all({&wrap, &rtt, &confirm}, "mlkem_client.csv"); // Print the table and write client.csv
    std::printf("bytes on the wire (frame headers included, TCP/IP headers not): encapsulation key %zu once, per exchange %zu sent + %zu received = %zu\n", key_bytes, sent / runs, received / runs, (sent + received) / runs); // Print bytes per exchange
    report_memory(mem0); // Print peak memory
    return 0;
}

// LOCAL BENCHMARK

// Local benchmark on one machine, with no network
int run_bench(size_t n_runs, size_t keygen_runs) {
    const long mem0 = peak_memory_kib(); // Baseline peak memory
    // One Series per measured operation
    Series keygen{"keygen"}, validate{"validate key pair"}, kgen{"K generation"}, encap{"U encapsulate"}, kdf{"KDF (MacKey, KeyData)"}, wrap{"U wrap (encapsulate)"}, decap{"V decapsulate"}, vtag{"V tag (HMAC)"}, unwrap{"V unwrap+tag"}, confirm{"U confirm"}, total{"exchange total"}, ref_enc{"Botan ML-KEM encaps"}, ref_dec{"Botan ML-KEM decaps"};
    KeyPair kpV; // Key used for the rest of the benchmark
    for(size_t i = 0; i < keygen_runs; ++i) { // Key generation gets its own repeat count, as it varies a lot from run to run
        Stopwatch t;
        kpV = ML_KEM_KeyGen();
        const Sample kg = t.stop();
        Stopwatch t2;
        if(!check_key_pair(kpV).empty()) throw std::runtime_error("generated key failed validation");
        const Sample kv = t2.stop();
        if(i >= WARMUP) {
            keygen.add(kg);
            validate.add(kv);
        }
    }
    const PublicKey pubV = kV.pub(); // Party U's copy of the public key
    // Botan's own ML-KEM key built from the same 64-byte seed
    const Botan::ML_KEM_PrivateKey ref_key(kpV.seed, Botan::ML_KEM_Mode::ML_KEM_512);
    Botan::PK_KEM_Encryptor ref_enc_op(ref_key, "Raw");
    Botan::PK_KEM_Decryptor ref_dec_op(ref_key, rng(), "Raw");
    Bytes msg(K_LEN, 0x42);
    for(size_t run = 0; run < WARMUP + n_runs; ++run) {
        Stopwatch t0; // Shared secret generation
        Bytes m(32);
        rng().randomize(m);
        const auto Kr = G(concat(m, H(kpV.ek)));
        const Sample g = t0.stop();
        Stopwatch t1; // Party U's whole wrap step
        const Encapsulation enc = ML_KEM_Encaps(kpV.ek);
        const Sample e = t1.stop();
        Stopwatch t2; // RSA-OAEP decryption of the same ciphertext without the confirmation tag
        const Bytes km_u = KDF(enc.k);
        const Sample kd = t2.stop();
        Stopwatch t3; // HMAC-SHA-256 over MacData
        SenderState u = party_U_wrap(kpV.ek);
        const Sample w = t3.stop();
        Stopwatch t4; // Party V's complete step as the server runs it
        const Bytes K = ML_KEM_Decaps(kpV.dk, u.c);
        const Sample d = t4.stop();
        Stopwatch t5; // Party U checks the tag
        ReceiverResult v = party_V_unwrap(kpV, u.c);
        const Sample vt = t5.stop();
        const Bytes km_v = KDF(K);
        const Bytes mac_key(km_v.begin(), km_v.begin() + MAC_KEY_LEN);
        Stopwatch t6;
        const Bytes tag = mac_tag(mac_key, mac_data_V(v.nonce, u.c));
        const Sample h = t6.stop();
        Stopwatch t7;
        const bool ok = party_U_confirm(u, v.nonce, v.tag);
        const Sample c = t7.stop();
        if(!ok || v.key_data != u.key_data || tag != v.tag || !std::equal(km_v.begin() + MAC_KEY_LEN, km_v.end(), u.key_data.begin(), u.key_data.end())) throw std::runtime_error("exchange failed");
        Stopwatch t8;
        const auto ref_kem = ref_enc_op.encrypt(rng());
        const Sample re = t8.stop();
        Stopwatch t9;
        const auto ref_K = ref_dec_op.decrypt(ref_kem.encapsulated_shared_key());
        const Sample rd = t9.stop;
        if(ref_K != ref_kem.shared_key()) throw std:: runtime_error("Botan's exchange failed");
        if(run >= WARMUP) {
            kgen.add(g);
            encap.add(e);
            kdf.add(kd);
            wrap.add(w);
            decap.add(d);
            vtag.add(h);
            unwrap.add(vt);
            confirm.add(c);
            total.add({w.wall_us + vt.wall_us + c.wall_us, w.cpu_us + vt.cpu_us + c.cpu_us});
            ref_enc.add(re);
            ref_dec.add(rd);
        }
    }
    report_all({&keygen, &validate, &kgen, &encap, &kdf, &wrap, &decap, &vtag, &unwrap, &confirm, &total, &ref_enc, &ref_dec}, "mlkem_bench.csv"); // Print the table and write bench.csv
    report_sizes(pkV, party_U_wrap(kpV.ek).c); // Print the key, ciphertext and message sizes
    report_memory(mem0); // Print the peak memory usage
    return 0;
}

// TESTING

int failures = 0; // Counts failed checks

// PASS or FAIL with a descriptions
void check(bool ok, const std::string& what) {
    std::printf("[%s] %s\n", ok ? "PASS" : "FAIL", what.c_str());
    if(!ok) ++failures;
}

// Check that bad inputs are refused
template <typename F>
bool throws(F f) {
    try {
        f();
    } catch(const std::exception&) {
        return true;
    }
    return false;
}

// Hex text to bytes
Bytes hex(const std::string& s) { return Botan::hex_decode_locked(s); }

// A polynomial with random coefficients for the arithmetic tests
Poly random_poly() {
    Bytes r(2 * n);
    rng().randomize(r);
    Poly f;
    for(size_t i = 0; i < n; ++i)
        f[i] = static_cast<uint16_t>((r[2 * i] | (r[2 * i + 1] << 8)) % q);
    return f;
}

// Polynomial multiplication the slow way, to compare with the NTT's answer
Poly schoolbook_multiply(const Poly& a, const Poly& b) {
    Poly c;
    for(size_t i = 0; i < n; ++i)
        for(size_t j = 0; j < n; ++j) {
            const uint16_t t = mul_q(a[i], b[j]);
            if(i + j < n) {
                c[i + j] = add_q(c[i + j], t);
            } else {
                c[i + j - n] = sub_q(c[i + j - n], t);
            }
        }
    return c;
}

// Known-answer test that needs no file
bool accumulated_vector() {
    auto source = Botan::XOF::create_or_throw("SHAKE-128"); // Gives d, z, m and a random "ciphertext"
    auto sink = Botan::XOF::create_or_throw("SHAKE-128"); // Takes ek, c, K and the rejection key
    for(int round = 0; round < 10000; ++round) {
        const Bytes d = source->output(32);
        const Bytes z = source->output(32);
        const KeyPair kp = ML_KEM_KeyGen_internal(d, z);
        sink->update(kp.ek);
        const Bytes m = source->output(32);
        const Encapsulation enc = ML_KEM_encaps_internal(kp.ek, m);
        sink->update(enc.c);
        sink->update(enc.K);
        if(ML_KEM_Decaps(kp.dk, enc.c) != enc.K) return false;
        const Bytes random_c = source->output(CT_LEN);
        sink->update(ML_KEM_Decaps(kp.dk, random_c));
    }
    return sink->output(32) == hex("e0112db334d4240ca6feed5b0beab1318925edd4ff7d840c2ebe6d61971fc14c")
}

// Mode selection. argv holds the command-line arguments.
int main(int argc, char**argv) {
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    try {
        const std::string mode = argc > 1 ? argv[1] : "";
        if(mode == "test") return run_tests(argc > 2 ? argv[2] : "");
        if(mode == "bench" && argc > 2) return run_bench(std::stoul(argv[2]), argc > 3 ? std::max <size_t>(1, std::stoul(argv[3])) : 10);
        if(mode == "server" && argc > 2) return run_server(static_cast<uint16_t>(std::stoul(argv[2])));
        if(mode == "client" && argc > 4) return run_client(argv[2], argv[3], std::stoul(argv[4]));
        std::fprintf(stderr, "usage: %s test [wycheproof_dir] | bench <N> [keygen_runs] | server <port> | client <host> <port> <N>\n", argv[0]);
        return 2;
    } catch(const std::exception& ex) {
        std::fprintf(stderr, "error: %s\n", ex.what());
        return 1;
    }
}
