// ml_kem.cpp
// ML-KEM-512
// Built with Botan 3

// Build: g++ -std=c++20 -O2 -Wall ml_kem.cpp -o mlkem $(pkg-config --cflags --libs botan-3)
// Run:    ./mlkem test [wycheproof.json]     correctness checks
//         ./mlkem bench <N> [keygen_runs]    local timings, writes ml_kem_bench.csv
//         ./mlkem server <port>              party V: owns the key pair, decapsulates, writes ml_kem_server.csv
//         ./mlkem client <host> <port> <N>   party U: wraps N secrets, writes ml_kem_client.csv

// Botan
#include <botan/auto_rng.h>
#include <botan/hash.h>
#include <botan/hex.h>
#include <botan/mac.h>
#include <botan/mem_ops.h>
#include <botan/xof.h>
#include <botan/pubkey.h>  // Botan's OAEP - only used as a reference in test and bench
#include <botan/ml_kem.h>     // Botan's RSA -  only used as a reference in test and bench

// Networking}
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
constexpr size_t CT_LEN = 32 * (du * k * dv); // Ciphertext (768 bytes)
constexpr size_t SS_LEN = 32; // Shared secret key K (32 bytes)
constexpr size_t MAC_KEY_LEN = 32; // MacKey (256 bits)
constexpr size_t KEY_DATA_LEN = 32; // The key the parties actually want
constexpr size_t KM_LEN = MAC_KEY_LEN + KEY_DATA_LEN; // Keying material derived from K (64 bytes)
constexpr size_t MAC_TAG_LEN = 32; // Full HMAC-SHA-256 output
constexpr size_t NONCE_LEN = 32; // V's random nonce, at least twice the 128 bit security strength
constexpr size_t WARMUP = 5; // First 5 runs are thrown away
const std::string ID_U = "party-U";
const std::string ID_V = "party-V";
const std::string KDF_LABEL = "ML-KEM-512 KC" // Names what the derived keys are for
