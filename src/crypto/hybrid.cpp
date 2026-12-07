#include <fc/crypto/hybrid.hpp>
#include <fc/crypto/hmac.hpp>
#include <fc/crypto/sha256.hpp>
#include <fc/exception/exception.hpp>
#include <fc/ecc/public_key.hpp>
#include <fc/crypto/mlkem.hpp>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <cstring>
#include <cstdlib>

namespace fc {

#if !defined(FC_PQ_BACKEND_OPENSSL) && !defined(FC_PQ_BACKEND_AWSLC) && !defined(FC_PQ_BACKEND_LIBOQS)
#  define FC_PQ_BACKEND_OPENSSL 1
#endif

namespace detail {

// HKDF-SHA-384 extract-and-derive to output_len bytes (max 48).
inline std::vector<char> hkdf_sha384_derive(
   const std::vector<char>& ikm,
   const std::vector<char>& salt,
   const std::vector<char>& info,
   size_t                   output_len );

} // namespace detail

std::vector<char> hybrid_sp800_56c_combine(
   const std::vector<char>& classical_secret,
   const std::vector<char>& pq_secret,
   const std::vector<char>& context,
   size_t                   output_len )
{
   if ( output_len > 48 )
      FC_THROW_EXCEPTION( fc::exception,
                          "hybrid_sp800_56c_combine: output_len %zu exceeds HKDF-SHA-384 max 48",
                          output_len );

   // IKM = classical_secret || pq_secret (concatenated per SP 800-56C).
   std::vector<char> ikm;
   ikm.reserve( classical_secret.size() + pq_secret.size() );
   ikm.insert( ikm.end(), classical_secret.begin(), classical_secret.end() );
   ikm.insert( ikm.end(), pq_secret.begin(), pq_secret.end() );

   return detail::hkdf_sha384_derive( ikm, /*salt=*/{}, context, output_len );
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
   ss_classical.assign( shared.begin(), shared.begin() + 32 );

   return hybrid_sp800_56c_combine( ss_classical,
                                    std::vector<char>( ss_pq.begin(), ss_pq.end() ),
                                    context,
                                    32 ); // AES-256-GCM key length
}

namespace detail {

std::vector<char> hkdf_sha384_derive(
   const std::vector<char>& ikm,
   const std::vector<char>& salt,
   const std::vector<char>& info,
   size_t                   output_len )
{
   const size_t hash_len = 48; // SHA-384
   std::vector<char> prk;

   // Extract: PRK = HMAC-SHA-384( salt || ikm )
   {
      HMAC_CTX* ctx = HMAC_CTX_new();
      HMAC_Init_ex( ctx, salt.empty() ? nullptr : salt.data(),
                    salt.empty() ? 0 : salt.size(), EVP_sha384(), nullptr );
      HMAC_Update( ctx, ikm.data(), ikm.size() );
      unsigned char out[ EVP_MAX_MD_SIZE ];
      unsigned int  out_len = 0;
      HMAC_Final( ctx, out, &out_len );
      HMAC_CTX_free( ctx );
      prk.assign( out, out + out_len );
   }

   // Expand: T = PRK; T_i = HMAC-SHA-384( PRK, T_{i-1} || info || i )
   std::vector<char> output;
   std::vector<char> t;
   unsigned char counter = 1;
   while ( output.size() < output_len )
   {
      HMAC_CTX* ctx = HMAC_CTX_new();
      HMAC_Init_ex( ctx, prk.data(), prk.size(), EVP_sha384(), nullptr );
      if ( !t.empty() ) HMAC_Update( ctx, t.data(), t.size() );
      if ( !info.empty() ) HMAC_Update( ctx, info.data(), info.size() );
      HMAC_Update( ctx, &counter, 1 );
      unsigned char out[ EVP_MAX_MD_SIZE ];
      unsigned int  out_len = 0;
      HMAC_Final( ctx, out, &out_len );
      HMAC_CTX_free( ctx );
      t.assign( out, out + out_len );
      output.insert( output.end(), t.begin(), t.end() );
      ++counter;
   }
   output.resize( output_len );
   return output;
}

} // namespace detail
} // namespace fc
