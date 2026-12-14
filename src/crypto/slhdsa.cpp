#include <fc/crypto/slhdsa.hpp>
#include <fc/fwd_impl.hpp>
#include <fc/exception/exception.hpp>
#include <fc/string.hpp>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include <memory>

#ifndef FC_PQ_SLHDSA_AGILITY
#  error "SLH-DSA is a crypto-agility slot only. Build with -DFC_PQ_SLHDSA_AGILITY=ON to include slhdsa.cpp."
#endif

namespace fc {

#if !defined(FC_PQ_BACKEND_OPENSSL) && !defined(FC_PQ_BACKEND_AWSLC) && !defined(FC_PQ_BACKEND_LIBOQS)
#  define FC_PQ_BACKEND_OPENSSL 1
#endif

namespace detail {

#if defined(FC_PQ_BACKEND_OPENSSL)
inline const char* openssl_slhdsa_name( slhdsa_variant v )
{
   return ( v == slhdsa_variant::slhdsa_128s ) ? "SLH-DSA-SHA2-128s" : "SLH-DSA-SHA2-256s";
}

inline bool openssl_slhdsa_available( slhdsa_variant v )
{
   std::unique_ptr<EVP_PKEY_CTX, decltype( &EVP_PKEY_CTX_free )> ctx(
      EVP_PKEY_CTX_new_from_name( nullptr, openssl_slhdsa_name( v ), nullptr ), EVP_PKEY_CTX_free );
   return ctx != nullptr;
}

inline std::vector<char> openssl_slhdsa_sign( slhdsa_variant v,
                                               const std::vector<char>& sk,
                                               const std::vector<char>& msg,
                                               [[maybe_unused]] size_t& context_slot )
{

   std::unique_ptr<EVP_PKEY, decltype( &EVP_PKEY_free )> pkey(
      EVP_PKEY_new_raw_private_key_ex( nullptr, openssl_slhdsa_name( v ), nullptr,
                                       reinterpret_cast<const unsigned char*>( sk.data() ), sk.size() ),
      EVP_PKEY_free );
   if ( !pkey )
      FC_THROW_EXCEPTION( fc::exception, "openssl_slhdsa_sign: cannot import private key" );

   std::unique_ptr<EVP_MD_CTX, decltype( &EVP_MD_CTX_free )> ctx( EVP_MD_CTX_new(), EVP_MD_CTX_free );
   if ( !ctx )
      FC_THROW_EXCEPTION( fc::exception, "openssl_slhdsa_sign: cannot create digest context" );
   if ( EVP_DigestSignInit( ctx.get(), nullptr, nullptr, nullptr, pkey.get() ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_slhdsa_sign: DigestSignInit failed" );

   size_t sig_len = 0;
   if ( EVP_DigestSign( ctx.get(), nullptr, &sig_len,
                        reinterpret_cast<const unsigned char*>( msg.data() ), msg.size() ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_slhdsa_sign: cannot size signature" );

   std::vector<char> sig( sig_len );
   if ( EVP_DigestSign( ctx.get(), reinterpret_cast<unsigned char*>( sig.data() ), &sig_len,
                        reinterpret_cast<const unsigned char*>( msg.data() ), msg.size() ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_slhdsa_sign: signing failed" );
   sig.resize( sig_len );
   return sig;
}

inline bool openssl_slhdsa_verify( slhdsa_variant v,
                                    const std::vector<char>& pk,
                                    const std::vector<char>& msg,
                                    const std::vector<char>& sig )
{
   std::unique_ptr<EVP_PKEY, decltype( &EVP_PKEY_free )> pkey(
      EVP_PKEY_new_raw_public_key_ex( nullptr, openssl_slhdsa_name( v ), nullptr,
                                      reinterpret_cast<const unsigned char*>( pk.data() ), pk.size() ),
      EVP_PKEY_free );
   if ( !pkey )
      return false;

   std::unique_ptr<EVP_MD_CTX, decltype( &EVP_MD_CTX_free )> ctx( EVP_MD_CTX_new(), EVP_MD_CTX_free );
   if ( !ctx )
      return false;
   if ( EVP_DigestVerifyInit( ctx.get(), nullptr, nullptr, nullptr, pkey.get() ) != 1 )
      return false;

   return EVP_DigestVerify( ctx.get(),
                            reinterpret_cast<const unsigned char*>( sig.data() ), sig.size(),
                            reinterpret_cast<const unsigned char*>( msg.data() ), msg.size() ) == 1;
}
#endif

#if defined(FC_PQ_BACKEND_AWSLC)
// AWS-LC SLH-DSA.
inline bool aws_lc_slhdsa_available( slhdsa_variant v );
inline std::vector<char> aws_lc_slhdsa_sign( slhdsa_variant v,
                                              const std::vector<char>& sk,
                                              const std::vector<char>& msg,
                                              size_t& context_slot );
inline bool              aws_lc_slhdsa_verify( slhdsa_variant v,
                                                 const std::vector<char>& pk,
                                                 const std::vector<char>& msg,
                                                 const std::vector<char>& sig );

inline bool aws_lc_slhdsa_available( slhdsa_variant v )
{
   static const OSSL_PROVIDER* awsllc = OSSL_PROVIDER_load( nullptr, "awsllc" );
   if ( !awsllc )
      return false;

   const char* alg = nullptr;
   switch ( v )
   {
   case slhdsa_variant::slhdsa_128s: alg = "SLH-DSA-SHA2-128s"; break;
   case slhdsa_variant::slhdsa_256s: alg = "SLH-DSA-SHA2-256s"; break;
   default: return false;
   }

   EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name( nullptr, alg, nullptr );
   if ( !ctx )
      return false;
   EVP_PKEY_CTX_free( ctx );
   return true;
}

inline std::vector<char> aws_lc_slhdsa_sign( slhdsa_variant v,
                                              const std::vector<char>& sk,
                                              const std::vector<char>& msg,
                                              size_t& context_slot )
{
   (void)context_slot; // AWS-LC SLH-DSA does not use context slot
   static const OSSL_PROVIDER* awsllc = OSSL_PROVIDER_load( nullptr, "awsllc" );
   if ( !awsllc )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_slhdsa_sign: AWS-LC provider not available" );

   const char* alg = nullptr;
   int type = 0;
   switch ( v )
   {
   case slhdsa_variant::slhdsa_128s: alg = "SLH-DSA-SHA2-128s"; type = EVP_PKEY_SLH_DSA_SHA2_128S; break;
   case slhdsa_variant::slhdsa_256s: alg = "SLH-DSA-SHA2-256s"; type = EVP_PKEY_SLH_DSA_SHA2_256S; break;
   default: FC_THROW_EXCEPTION( fc::exception, "aws_lc_slhdsa_sign: unsupported variant" );
   }

   std::unique_ptr<EVP_PKEY_CTX, decltype( &EVP_PKEY_CTX_free )> ctx(
      EVP_PKEY_CTX_new_from_name( nullptr, alg, nullptr ), EVP_PKEY_CTX_free );
   if ( !ctx )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_slhdsa_sign: cannot create context" );

   std::unique_ptr<EVP_PKEY, decltype( &EVP_PKEY_free )> pkey(
      EVP_PKEY_new_raw_private_key_ex( nullptr, nullptr, type,
                                       reinterpret_cast<const unsigned char*>( sk.data() ), sk.size() ),
      EVP_PKEY_free );
   if ( !pkey )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_slhdsa_sign: cannot import private key" );

   EVP_MD_CTX* dctx = EVP_MD_CTX_new();
   if ( !dctx )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_slhdsa_sign: cannot create digest context" );

   if ( EVP_DigestSignInit( dctx, nullptr, nullptr, nullptr, pkey.get() ) != 1 )
   {
      EVP_MD_CTX_free( dctx );
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_slhdsa_sign: DigestSignInit failed" );
   }

   size_t sig_len = 0;
   if ( EVP_DigestSign( dctx, nullptr, &sig_len,
                        reinterpret_cast<const unsigned char*>( msg.data() ), msg.size() ) != 1 )
   {
      EVP_MD_CTX_free( dctx );
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_slhdsa_sign: DigestSign length failed" );
   }
   std::vector<char> sig( sig_len );
   if ( EVP_DigestSign( dctx, reinterpret_cast<unsigned char*>( sig.data() ), &sig_len,
                        reinterpret_cast<const unsigned char*>( msg.data() ), msg.size() ) != 1 )
   {
      EVP_MD_CTX_free( dctx );
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_slhdsa_sign: DigestSign failed" );
   }
   sig.resize( sig_len );
   EVP_MD_CTX_free( dctx );
   return sig;
}

inline bool aws_lc_slhdsa_verify( slhdsa_variant v,
                                   const std::vector<char>& pk,
                                   const std::vector<char>& msg,
                                   const std::vector<char>& sig )
{
   static const OSSL_PROVIDER* awsllc = OSSL_PROVIDER_load( nullptr, "awsllc" );
   if ( !awsllc )
      return false;

   int type = 0;
   switch ( v )
   {
   case slhdsa_variant::slhdsa_128s: type = EVP_PKEY_SLH_DSA_SHA2_128S; break;
   case slhdsa_variant::slhdsa_256s: type = EVP_PKEY_SLH_DSA_SHA2_256S; break;
   default: return false;
   }

   EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key_ex( nullptr, nullptr, type,
                                                    reinterpret_cast<const unsigned char*>( pk.data() ), pk.size() );
   if ( !pkey )
      return false;
   EVP_MD_CTX* dctx = EVP_MD_CTX_new();
   if ( !dctx )
   {
      EVP_PKEY_free( pkey );
      return false;
   }
   if ( EVP_DigestVerifyInit( dctx, nullptr, nullptr, nullptr, pkey ) != 1 )
   {
      EVP_MD_CTX_free( dctx );
      EVP_PKEY_free( pkey );
      return false;
   }
   int rc = EVP_DigestVerify( dctx, reinterpret_cast<const unsigned char*>( sig.data() ), sig.size(),
                               reinterpret_cast<const unsigned char*>( msg.data() ), msg.size() );
   EVP_MD_CTX_free( dctx );
   EVP_PKEY_free( pkey );
   return rc == 1;
}
#endif

#if defined(FC_PQ_BACKEND_LIBOQS)
// liboqs OQS_SIG_sphincs*.
// Must wrap in extern "C" to prevent C++ name mangling inside fc::detail namespace
extern "C" {
#include <oqs/sig_sphincs.h>
}

inline bool liboqs_slhdsa_available( slhdsa_variant v )
{
   if ( v == slhdsa_variant::slhdsa_128s )
      return OQS_SIG_sphincs_sha2_128s_simple_new() != nullptr;
   else if ( v == slhdsa_variant::slhdsa_256s )
      return OQS_SIG_sphincs_sha2_256s_simple_new() != nullptr;
   return false;
}

inline std::vector<char> liboqs_slhdsa_sign( slhdsa_variant v,
                                              const std::vector<char>& sk,
                                              const std::vector<char>& msg,
                                              size_t& context_slot )
{
   context_slot = 0; // liboqs doesn't use context slot for SPHINCS+
   
   if ( v == slhdsa_variant::slhdsa_128s )
   {
      std::vector<char> sig( OQS_SIG_sphincs_sha2_128s_simple_length_signature );
      size_t sig_len = 0;
      OQS_STATUS rc = OQS_SIG_sphincs_sha2_128s_simple_sign(
          reinterpret_cast<uint8_t*>( sig.data() ), &sig_len,
          reinterpret_cast<const uint8_t*>( msg.data() ), msg.size(),
          reinterpret_cast<const uint8_t*>( sk.data() ) );
      if ( rc != OQS_SUCCESS )
         FC_THROW_EXCEPTION( fc::exception, "liboqs SLH-DSA-128s signing failed" );
      sig.resize( sig_len );
      return sig;
   }
   else if ( v == slhdsa_variant::slhdsa_256s )
   {
      std::vector<char> sig( OQS_SIG_sphincs_sha2_256s_simple_length_signature );
      size_t sig_len = 0;
      OQS_STATUS rc = OQS_SIG_sphincs_sha2_256s_simple_sign(
          reinterpret_cast<uint8_t*>( sig.data() ), &sig_len,
          reinterpret_cast<const uint8_t*>( msg.data() ), msg.size(),
          reinterpret_cast<const uint8_t*>( sk.data() ) );
      if ( rc != OQS_SUCCESS )
         FC_THROW_EXCEPTION( fc::exception, "liboqs SLH-DSA-256s signing failed" );
      sig.resize( sig_len );
      return sig;
   }
   FC_THROW_EXCEPTION( fc::exception, "Unsupported SLH-DSA variant" );
   return {};
}

inline bool liboqs_slhdsa_verify( slhdsa_variant v,
                                   const std::vector<char>& pk,
                                   const std::vector<char>& msg,
                                   const std::vector<char>& sig )
{
   if ( v == slhdsa_variant::slhdsa_128s )
   {
      OQS_STATUS rc = OQS_SIG_sphincs_sha2_128s_simple_verify(
          reinterpret_cast<const uint8_t*>( msg.data() ), msg.size(),
          reinterpret_cast<const uint8_t*>( sig.data() ), sig.size(),
          reinterpret_cast<const uint8_t*>( pk.data() ) );
      return rc == OQS_SUCCESS;
   }
   else if ( v == slhdsa_variant::slhdsa_256s )
   {
      OQS_STATUS rc = OQS_SIG_sphincs_sha2_256s_simple_verify(
          reinterpret_cast<const uint8_t*>( msg.data() ), msg.size(),
          reinterpret_cast<const uint8_t*>( sig.data() ), sig.size(),
          reinterpret_cast<const uint8_t*>( pk.data() ) );
      return rc == OQS_SUCCESS;
   }
   return false;
}
#endif

} // namespace detail

slhdsa_public_key::slhdsa_public_key( slhdsa_variant v, const std::vector<char>& data )
   : _variant( v ), _data( data )
{
   size_t expected = ( _variant == slhdsa_variant::slhdsa_128s )
                     ? SLH_DSA_128S_PUBLIC_KEY_SIZE
                     : SLH_DSA_256S_PUBLIC_KEY_SIZE;
   if ( _data.size() != expected )
      FC_THROW_EXCEPTION( fc::exception,
                           "slhdsa_public_key: size mismatch for variant" );
}

slhdsa_public_key::slhdsa_public_key( slhdsa_variant v, const char* data, size_t size )
   : _variant( v ), _data( data, data + size )
{
   size_t expected = ( _variant == slhdsa_variant::slhdsa_128s )
                     ? SLH_DSA_128S_PUBLIC_KEY_SIZE
                     : SLH_DSA_256S_PUBLIC_KEY_SIZE;
   if ( _data.size() != expected )
      FC_THROW_EXCEPTION( fc::exception,
                           "slhdsa_public_key: size mismatch for variant" );
}

const std::vector<char>& slhdsa_public_key::data() const { return _data; }
size_t                   slhdsa_public_key::data_size() const { return _data.size(); }
slhdsa_variant           slhdsa_public_key::variant() const { return _variant; }

slhdsa_private_key::slhdsa_private_key( slhdsa_variant v, const std::vector<char>& data )
   : _variant( v ), _data( data )
{
   size_t expected = ( _variant == slhdsa_variant::slhdsa_128s )
                     ? SLH_DSA_128S_SECRET_KEY_SIZE
                     : SLH_DSA_256S_SECRET_KEY_SIZE;
   if ( _data.size() != expected )
      FC_THROW_EXCEPTION( fc::exception,
                          "slhdsa_private_key: size mismatch for variant" );
}

slhdsa_private_key::slhdsa_private_key( slhdsa_variant v, const char* data, size_t size )
   : _variant( v ), _data( data, data + size )
{
   size_t expected = ( _variant == slhdsa_variant::slhdsa_128s )
                     ? SLH_DSA_128S_SECRET_KEY_SIZE
                     : SLH_DSA_256S_SECRET_KEY_SIZE;
   if ( _data.size() != expected )
      FC_THROW_EXCEPTION( fc::exception,
                          "slhdsa_private_key: size mismatch for variant" );
}

const std::vector<char>& slhdsa_private_key::data() const { return _data; }
size_t                   slhdsa_private_key::data_size() const { return _data.size(); }
slhdsa_variant           slhdsa_private_key::variant() const { return _variant; }

std::vector<char> slhdsa_sign( const slhdsa_private_key& sk,
                               const std::vector<char>&  message,
                               size_t&                   context_slot )
{
#if defined(FC_PQ_BACKEND_OPENSSL)
   return detail::openssl_slhdsa_sign( sk.variant(), sk.data(), message, context_slot );
#elif defined(FC_PQ_BACKEND_AWSLC)
   return detail::aws_lc_slhdsa_sign( sk.variant(), sk.data(), message, context_slot );
#elif defined(FC_PQ_BACKEND_LIBOQS)
   return detail::liboqs_slhdsa_sign( sk.variant(), sk.data(), message, context_slot );
#else
   FC_THROW_EXCEPTION( fc::exception, "slhdsa_sign: no PQ backend enabled" );
#endif
}

bool slhdsa_verify( const slhdsa_public_key& pk,
                    const std::vector<char>& message,
                    const std::vector<char>& signature )
{
#if defined(FC_PQ_BACKEND_OPENSSL)
   return detail::openssl_slhdsa_verify( pk.variant(), pk.data(), message, signature );
#elif defined(FC_PQ_BACKEND_AWSLC)
   return detail::aws_lc_slhdsa_verify( pk.variant(), pk.data(), message, signature );
#elif defined(FC_PQ_BACKEND_LIBOQS)
   return detail::liboqs_slhdsa_verify( pk.variant(), pk.data(), message, signature );
#else
   FC_THROW_EXCEPTION( fc::exception, "slhdsa_verify: no PQ backend enabled" );
#endif
}

} // namespace fc
