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
   const std::vector<char>& party_u_info,       // local party binding data (public key/ciphertext)
   const std::vector<char>& party_v_info,       // remote party binding data (public key/ciphertext)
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

/**
 * P2P bidirectional KEM key derivation per BTS-PQ-1 Task 3.2.
 * 
 * Both peers encapsulate to each other's static PQ memo key (ML-KEM-1024).
 * The shared secrets are combined with the classical ECDH shared secret
 * using HKDF-SHA-384 with the transcript hash as salt and domain-separation
 * info string "BTS-PQ-P2P/v1".
 * 
 * The two shared secrets (I2R and R2I) are ordered lexicographically by
 * the peers' static public key bytes to ensure both peers derive the same
 * session key regardless of who initiated.
 *
 * @param classical_secret  Classical ECDH shared secret (32 bytes)
 * @param ss_i2r            Initiator-to-responder ML-KEM shared secret (32 bytes)
 * @param ss_r2i            Responder-to-initiator ML-KEM shared secret (32 bytes)
 * @param initiator_pub_key Initiator ML-KEM-1024 encapsulation key bytes (for canonical ordering)
 * @param responder_pub_key Responder ML-KEM-1024 encapsulation key bytes (for canonical ordering)
 * @param transcript_hash   Transcript hash of the handshake (32 bytes) used as salt
 * @return                  Derived session key (32 bytes for AES-256-GCM)
 */
std::vector<char> derive_p2p_session_key(
   const std::vector<char>& classical_secret,
   const std::vector<char>& ss_i2r,
   const std::vector<char>& ss_r2i,
   const std::vector<char>& initiator_pub_key,
   const std::vector<char>& responder_pub_key,
   const std::vector<char>& transcript_hash );

} // namespace fc
