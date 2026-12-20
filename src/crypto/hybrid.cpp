#include <fc/crypto/hybrid.hpp>
#include <fc/crypto/hmac.hpp>
#include <fc/crypto/sha256.hpp>
#include <fc/exception/exception.hpp>
#include <fc/crypto/elliptic.hpp>
#include <fc/crypto/mlkem.hpp>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <cstring>
#include <cstdlib>

namespace fc {

#if !defined(FC_PQ_BACKEND_OPENSSL) && !defined(FC_PQ_BACKEND_AWSLC) && !defined(FC_PQ_BACKEND_LIBOQS)
#  define FC_PQ_BACKEND_OPENSSL 1
#endif

namespace detail {

std::vector<char> hkdf_sha384_derive(
   const std::vector<char>& ikm,
   const std::vector<char>& salt,
   const std::vector<char>& info,
   size_t                   output_len )
{
   // RFC 5869 allows up to 255 * HashLen bytes of output.
   if (output_len > 48 * 255) {
       FC_THROW_EXCEPTION(fc::exception, "hkdf_sha384_derive: output_len exceeds HKDF-SHA-384 maximum (12240 bytes)");
   }

   // Use OpenSSL's built-in HKDF (constant-time) via EVP_KDF API
   EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
   if (!kdf) {
       FC_THROW_EXCEPTION(fc::exception, "hkdf_sha384_derive: cannot fetch HKDF KDF");
   }

   std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> kctx(
       EVP_KDF_CTX_new(kdf), EVP_KDF_CTX_free);
   EVP_KDF_free(kdf);
   
   if (!kctx) {
       FC_THROW_EXCEPTION(fc::exception, "hkdf_sha384_derive: cannot create HKDF context");
   }

   // Set parameters using OSSL_PARAM
   OSSL_PARAM params[5];
   int param_idx = 0;
   
   // Set digest to SHA-384
   params[param_idx++] = OSSL_PARAM_construct_utf8_string(
       OSSL_KDF_PARAM_DIGEST, const_cast<char*>("SHA384"), 0);
   
   // Set IKM (input keying material) - this is the "key" parameter
   params[param_idx++] = OSSL_PARAM_construct_octet_string(
       OSSL_KDF_PARAM_KEY,
       const_cast<unsigned char*>(reinterpret_cast<const unsigned char*>(ikm.data())),
       ikm.size());
   
   // Set salt (can be empty)
   if (!salt.empty()) {
       params[param_idx++] = OSSL_PARAM_construct_octet_string(
           OSSL_KDF_PARAM_SALT,
           const_cast<unsigned char*>(reinterpret_cast<const unsigned char*>(salt.data())),
           salt.size());
   }
   
   // Set info
   if (!info.empty()) {
       params[param_idx++] = OSSL_PARAM_construct_octet_string(
           OSSL_KDF_PARAM_INFO,
           const_cast<unsigned char*>(reinterpret_cast<const unsigned char*>(info.data())),
           info.size());
   }
   
   params[param_idx] = OSSL_PARAM_construct_end();

   if (EVP_KDF_CTX_set_params(kctx.get(), params) != 1) {
       FC_THROW_EXCEPTION(fc::exception, "hkdf_sha384_derive: failed to set HKDF parameters");
   }

   std::vector<char> output(output_len);
   // Output length is passed directly to EVP_KDF_derive
   if (EVP_KDF_derive(kctx.get(), reinterpret_cast<unsigned char*>(output.data()), output_len, nullptr) != 1) {
       FC_THROW_EXCEPTION(fc::exception, "hkdf_sha384_derive: HKDF derivation failed");
   }

   return output;
}

} // namespace detail

std::vector<char> hkdf_sha384(
   const std::vector<char>& ikm,
   const std::vector<char>& salt,
   const std::vector<char>& info,
   size_t                   output_len )
{
   return detail::hkdf_sha384_derive( ikm, salt, info, output_len );
}

std::vector<char> hybrid_sp800_56c_combine(
   const std::vector<char>& classical_secret,
   const std::vector<char>& pq_secret,
   const std::vector<char>& context,
   const std::vector<char>& party_u_info,
   const std::vector<char>& party_v_info,
   size_t                   output_len )
{
   if ( output_len > 48 )
      FC_THROW_EXCEPTION( fc::exception,
                          "hybrid_sp800_56c_combine: output_len exceeds HKDF-SHA-384 max 48" );

   // IKM = classical_secret || pq_secret (concatenated per SP 800-56C).
   std::vector<char> ikm;
   ikm.reserve( classical_secret.size() + pq_secret.size() );
   ikm.insert( ikm.end(), classical_secret.begin(), classical_secret.end() );
   ikm.insert( ikm.end(), pq_secret.begin(), pq_secret.end() );

   // Per Spec §5.2 S-5, the context parameter already binds public keys and
   // ciphertexts (computed by the caller as SHA-384(prefix || sender_ek ||
   // recipient_ek || kem_ct)). Use it directly as HKDF info without a
   // pre-hash, matching Python/JS implementations.
   std::vector<char> info;
   info.reserve( context.size() + party_u_info.size() + party_v_info.size() );
   info.insert( info.end(), context.begin(), context.end() );
   info.insert( info.end(), party_u_info.begin(), party_u_info.end() );
   info.insert( info.end(), party_v_info.begin(), party_v_info.end() );

   return detail::hkdf_sha384_derive( ikm, /*salt=*/{}, info, output_len );
}

std::vector<char> derive_memo_shared_secret(
   const mlkem_encapsulation_key& recipient_ek,
   const fc::ecc::public_key&     classical_pub,
   const fc::ecc::private_key&    classical_priv,
   const std::vector<char>&       context )
{
   // Ephemeral ML-KEM key pair: encapsulate to recipient EK.
   auto kp = mlkem1024_keypair();
   auto enc = mlkem1024_encaps( recipient_ek );
   const auto& ss_pq = enc.shared_secret;

   // Classical ECDH shared secret.
   std::vector<char> ss_classical;
   // fc::ecc::private_key::get_shared_secret returns SHA-512 of the EC point;
   // we take the first 32 bytes as the classical shared secret material.
   auto shared = classical_priv.get_shared_secret( classical_pub );
   ss_classical.assign( shared.data(), shared.data() + 32 );

   return hybrid_sp800_56c_combine( ss_classical,
                                    std::vector<char>( ss_pq.begin(), ss_pq.end() ),
                                    context,
                                    {}, // party_u_info - bound via context in caller
                                    {}, // party_v_info - bound via context in caller
                                    32 ); // AES-256-GCM key length
}

//------------------------------------------------------------------------------
// P2P Bidirectional KEM Key Derivation
//------------------------------------------------------------------------------
std::vector<char> derive_p2p_session_key(
   const std::vector<char>& classical_secret,
   const std::vector<char>& ss_i2r,
   const std::vector<char>& ss_r2i,
   const std::vector<char>& initiator_pub_key,
   const std::vector<char>& responder_pub_key,
   const std::vector<char>& transcript_hash )
{
   // Order the two PQ shared secrets canonically by peer public key bytes,
   // not by shared secret values. This ensures both peers derive the same
   // session key regardless of role or ephemeral shared secret values.
   std::vector<char> ss_first, ss_second;
   if ( initiator_pub_key <= responder_pub_key )
   {
      ss_first = ss_i2r;
      ss_second = ss_r2i;
   }
   else
   {
      ss_first = ss_r2i;
      ss_second = ss_i2r;
   }

   // IKM = classical_secret || ss_first || ss_second (concatenated per SP 800-56C)
   std::vector<char> ikm;
   ikm.reserve( classical_secret.size() + ss_first.size() + ss_second.size() );
   ikm.insert( ikm.end(), classical_secret.begin(), classical_secret.end() );
   ikm.insert( ikm.end(), ss_first.begin(), ss_first.end() );
   ikm.insert( ikm.end(), ss_second.begin(), ss_second.end() );

   // Domain separation info string (bind public keys per Spec §5.2 S-5)
   const char info_str[] = "BTS-PQ-P2P/v1";
   std::vector<char> info;
   info.reserve( sizeof(info_str) - 1 + initiator_pub_key.size() + responder_pub_key.size() );
   info.insert( info.end(), info_str, info_str + sizeof(info_str) - 1 );
   info.insert( info.end(), initiator_pub_key.begin(), initiator_pub_key.end() );
   info.insert( info.end(), responder_pub_key.begin(), responder_pub_key.end() );

   // Use HKDF-SHA-384 with transcript hash as salt
   return detail::hkdf_sha384_derive( ikm, transcript_hash, info, 32 );
}

void derive_pq_keys_from_brainkey(
   const std::vector<char>& brainkey_bytes,
   const std::vector<char>& chain_id,
   uint32_t                 account_index,
   const std::string&       role,
   const std::vector<char>& extra_entropy,
   std::vector<char>&       mldsa_seed_out,
   std::vector<char>&       mlkem_seed_out )
{
   // Build role_info = 'BTS-PQ-v1' || varuint(account_index) || role
   std::vector<char> role_info;
   const char prefix[] = "BTS-PQ-v1";
   role_info.insert( role_info.end(), prefix, prefix + sizeof(prefix) - 1 );

   // Encode account_index as varuint (LEB128)
   uint32_t idx = account_index;
   do
   {
      uint8_t byte = idx & 0x7F;
      idx >>= 7;
      if ( idx != 0 )
         byte |= 0x80;
      role_info.push_back( static_cast<char>( byte ) );
   } while ( idx != 0 );

   // Append role string
   role_info.insert( role_info.end(), role.begin(), role.end() );

   // Mix independent entropy into info if provided:
   // role_info || b"extra" || extra_entropy
   if ( !extra_entropy.empty() )
   {
      const char extra_label[] = "extra";
      role_info.insert( role_info.end(), extra_label, extra_label + sizeof(extra_label) - 1 );
      role_info.insert( role_info.end(), extra_entropy.begin(), extra_entropy.end() );
   }

   // Derive ML-DSA-87 seed: HKDF-SHA384(ikm=brainkey, salt=chain_id, info=role_info || "mldsa", L=32)
   // Distinct per-algorithm label provides domain separation (R9-005).
   {
      std::vector<char> mldsa_info = role_info;
      const char mldsa_label[] = "mldsa";
      mldsa_info.insert( mldsa_info.end(), mldsa_label, mldsa_label + sizeof(mldsa_label) - 1 );
      mldsa_seed_out = detail::hkdf_sha384_derive( brainkey_bytes, chain_id, mldsa_info, 32 );
   }

   // Derive ML-KEM-1024 seed: HKDF-SHA384(ikm=brainkey, salt=chain_id, info=role_info || "mlkem", L=64)
   // Distinct per-algorithm label provides domain separation (R9-005).
   {
      std::vector<char> mlkem_info = role_info;
      const char mlkem_label[] = "mlkem";
      mlkem_info.insert( mlkem_info.end(), mlkem_label, mlkem_label + sizeof(mlkem_label) - 1 );
      mlkem_seed_out = detail::hkdf_sha384_derive( brainkey_bytes, chain_id, mlkem_info, 64 );
   }
}

} // namespace fc
