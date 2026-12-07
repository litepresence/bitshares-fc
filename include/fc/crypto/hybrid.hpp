#pragma once
#include <fc/crypto/mlkem.hpp>
#include <fc/crypto/sha256.hpp>   // for SHA-384 via OpenSSL fallback
#include <fc/crypto/elliptic.hpp>  // fc::ecc::public_key / private_key
#include <cstddef>
#include <cstdint>
#include <vector>

namespace fc
{

/**
 * SP 800-56C / SP 800-227 hybrid key combiner.
 *
 * Concatenates a classical shared secret (secp256k1 ECDH or X25519) with a
 * PQ shared secret (ML-KEM) and derives final key material via HKDF-SHA-384
 * with domain-separation context binding. Used during the hybrid transition
 * window (classical + post-quantum, both legs verified).
 *
 * Returns at most 48 bytes (HKDF-SHA-384 output length).
 */
std::vector<char> hybrid_sp800_56c_combine(
   const std::vector<char>& classical_secret,   // may be empty for PQ-only
   const std::vector<char>& pq_secret,          // ML-KEM shared secret
   const std::vector<char>& context,            // domain separation string
   size_t                   output_len );       // <= 48 bytes

/**
 * One-shot memo key derivation: encapsulate ML-KEM to the recipient's
 * encapsulation key, combine the PQ shared secret with the classical ECDH
 * shared secret (hybrid window), and return the derived AES-256-GCM key.
 */
std::vector<char> derive_memo_shared_secret(
   const mlkem_encapsulation_key& recipient_ek,
   const fc::ecc::public_key&     classical_pub,
   const fc::ecc::private_key&    classical_priv,
   const std::vector<char>&       context );

} // namespace fc
