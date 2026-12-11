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

   // Per Spec §5.2 S-5 and SP 800-56C, bind public keys/ciphertexts into
   // the HKDF info by hashing context || party_u_info || party_v_info.
   EVP_MD_CTX* md = EVP_MD_CTX_new();
   if( !md )
      FC_THROW_EXCEPTION( fc::exception, "hybrid_sp800_56c_combine: cannot create context digest" );
   unsigned char info_digest[48];
   unsigned int info_len = 0;
   bool ok = EVP_DigestInit_ex( md, EVP_sha384(), nullptr ) == 1;
   ok = ok && EVP_DigestUpdate( md, context.data(), context.size() ) == 1;
   ok = ok && EVP_DigestUpdate( md, party_u_info.data(), party_u_info.size() ) == 1;
   ok = ok && EVP_DigestUpdate( md, party_v_info.data(), party_v_info.size() ) == 1;
   ok = ok && EVP_DigestFinal_ex( md, info_digest, &info_len ) == 1;
   EVP_MD_CTX_free( md );
   if( !ok || info_len != sizeof(info_digest) )
      FC_THROW_EXCEPTION( fc::exception, "hybrid_sp800_56c_combine: info digest failed" );

   std::vector<char> info( reinterpret_cast<char*>( info_digest ),
                           reinterpret_cast<char*>( info_digest ) + info_len );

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

namespace detail {

// SHA-384 digest of data.
static std::vector<unsigned char> sha384_digest( const unsigned char* data, size_t len )
{
   unsigned char md[ EVP_MAX_MD_SIZE ];
   unsigned int  md_len = 0;
   EVP_MD_CTX* ctx = EVP_MD_CTX_new();
   EVP_DigestInit_ex( ctx, EVP_sha384(), nullptr );
   EVP_DigestUpdate( ctx, data, len );
   EVP_DigestFinal_ex( ctx, md, &md_len );
   EVP_MD_CTX_free( ctx );
   return std::vector<unsigned char>( md, md + md_len );
}

// HMAC-SHA-384(K, m) = SHA-384((K' ^ opad) || SHA-384((K' ^ ipad) || m))
static std::vector<unsigned char> hmac_sha384( const unsigned char* key, size_t key_len,
                                                const unsigned char* data, size_t data_len )
{
   const size_t block_size = 128; // SHA-384 block size
   unsigned char k_padded[ block_size ] = { 0 };
   if ( key_len > block_size )
   {
      auto hashed = sha384_digest( key, key_len );
      memcpy( k_padded, hashed.data(), hashed.size() );
   }
   else
   {
      memcpy( k_padded, key, key_len );
   }

   unsigned char ipad_key[ block_size ];
   unsigned char opad_key[ block_size ];
   for ( size_t i = 0; i < block_size; ++i )
   {
      ipad_key[ i ] = k_padded[ i ] ^ 0x36;
      opad_key[ i ] = k_padded[ i ] ^ 0x5c;
   }

   // inner = SHA-384( ipad_key || data )
   EVP_MD_CTX* ctx = EVP_MD_CTX_new();
   EVP_DigestInit_ex( ctx, EVP_sha384(), nullptr );
   EVP_DigestUpdate( ctx, ipad_key, block_size );
   EVP_DigestUpdate( ctx, data, data_len );
   unsigned char inner_md[ EVP_MAX_MD_SIZE ];
   unsigned int  inner_len = 0;
   EVP_DigestFinal_ex( ctx, inner_md, &inner_len );
   EVP_MD_CTX_free( ctx );

   // outer = SHA-384( opad_key || inner )
   ctx = EVP_MD_CTX_new();
   EVP_DigestInit_ex( ctx, EVP_sha384(), nullptr );
   EVP_DigestUpdate( ctx, opad_key, block_size );
   EVP_DigestUpdate( ctx, inner_md, inner_len );
   unsigned char outer_md[ EVP_MAX_MD_SIZE ];
   unsigned int  outer_len = 0;
   EVP_DigestFinal_ex( ctx, outer_md, &outer_len );
   EVP_MD_CTX_free( ctx );

   return std::vector<unsigned char>( outer_md, outer_md + outer_len );
}

std::vector<char> hkdf_sha384_derive(
   const std::vector<char>& ikm,
   const std::vector<char>& salt,
   const std::vector<char>& info,
   size_t                   output_len )
{
   const size_t hash_len = 48; // SHA-384
   std::vector<char> prk;

   // Extract: PRK = HMAC-SHA-384( salt || ikm )
   auto prk_bytes = hmac_sha384(
      salt.empty() ? nullptr : reinterpret_cast<const unsigned char*>( salt.data() ),
      salt.empty() ? 0 : salt.size(),
      reinterpret_cast<const unsigned char*>( ikm.data() ), ikm.size() );
   prk.assign( prk_bytes.begin(), prk_bytes.end() );

   // Expand: T = PRK; T_i = HMAC-SHA-384( PRK, T_{i-1} || info || i )
   std::vector<char> output;
   std::vector<char> t;
   unsigned char counter = 1;
   while ( output.size() < output_len )
   {
      std::vector<unsigned char> t_input;
      t_input.reserve( t.size() + info.size() + 1 );
      t_input.insert( t_input.end(), t.begin(), t.end() );
      t_input.insert( t_input.end(), info.begin(), info.end() );
      t_input.push_back( counter );

      auto t_bytes = hmac_sha384(
         reinterpret_cast<const unsigned char*>( prk.data() ), prk.size(),
         t_input.data(), t_input.size() );
      t.assign( t_bytes.begin(), t_bytes.end() );
      output.insert( output.end(), t.begin(), t.end() );
      ++counter;
   }
   output.resize( output_len );
   return output;
}

} // namespace detail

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

} // namespace fc
