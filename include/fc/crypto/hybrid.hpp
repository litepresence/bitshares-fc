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
 * HKDF-SHA-384 (RFC 5869). Public wrapper so wallet/P2P code uses one
 * implementation instead of hand-rolled HMAC loops.
 *
 * @param ikm        input keying material
 * @param salt       non-secret salt (may be empty)
 * @param info       domain-separation context (may be empty)
 * @param output_len output length in bytes (<= 255 * 48)
 */
std::vector<char> hkdf_sha384(
   const std::vector<char>& ikm,
   const std::vector<char>& salt,
   const std::vector<char>& info,
   size_t                   output_len );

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

/**
 * BSIP-138: Derive PQ keys from a brainkey via HKDF-SHA-384.
 *
 * mldsa_seed = HKDF-SHA384(ikm=brainkey_bytes, salt=chain_id, info=role_info, L=32)
 * mlkem_seed = HKDF-SHA384(ikm=brainkey_bytes, salt=chain_id, info=role_info, L=64)
 * role_info = 'BTS-PQ-v1' || varuint(account_index) || role
 *
 * When extra_entropy is non-empty, it is mixed into the HKDF info as
 * role_info || b"extra" || extra_entropy, making the derived keys
 * non-reproducible from the brainkey alone (independent entropy path,
 * mitigates single-seed risk per BSIP-138).
 *
 * @param brainkey_bytes  Brainkey bytes (SHA-256 of the brainkey string)
 * @param chain_id        Chain ID bytes (32 bytes)
 * @param account_index   Account index (varuint encoded)
 * @param role            Role string: "owner", "active", "memo"
 * @param extra_entropy   Optional independent entropy (32 bytes from CSPRNG).
 *                        Empty vector means no independent entropy.
 * @param mldsa_seed_out  Output buffer for ML-DSA-87 seed (32 bytes)
 * @param mlkem_seed_out  Output buffer for ML-KEM-1024 seed (64 bytes)
 */
void derive_pq_keys_from_brainkey(
   const std::vector<char>& brainkey_bytes,
   const std::vector<char>& chain_id,
   uint32_t                 account_index,
   const std::string&       role,
   const std::vector<char>& extra_entropy,
   std::vector<char>&       mldsa_seed_out,
   std::vector<char>&       mlkem_seed_out );

} // namespace fc
