#include <fc/crypto/mldsa.hpp>
#include <fc/fwd_impl.hpp>
#include <fc/exception/exception.hpp>
#include <fc/string.hpp>
#include <fc/log/logger.hpp>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include <memory>

namespace fc {

// Backend selection macros (set by CMake per FC_PQ_IMPL switch):
//   FC_PQ_BACKEND_OPENSSL  - OpenSSL 3.5 PQ provider (default)
//   FC_PQ_BACKEND_AWSLC    - AWS-LC native ML-DSA-87
//   FC_PQ_BACKEND_LIBOQS   - liboqs ML-DSA-87
#if !defined(FC_PQ_BACKEND_OPENSSL) && !defined(FC_PQ_BACKEND_AWSLC) && !defined(FC_PQ_BACKEND_LIBOQS)
#  define FC_PQ_BACKEND_OPENSSL 1
#endif

// ---------------------------------------------------------------------------
// ML-DSA-87 backend operations
// ---------------------------------------------------------------------------

namespace detail {

#if defined(FC_PQ_BACKEND_OPENSSL)
// OpenSSL 3.5 PQ provider path. Requires OpenSSL built with ML-DSA support;
// throws fc::exception at runtime if the provider is not compiled in.
inline bool openssl_mldsa87_available()
{
   EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name( nullptr, "ML-DSA-87", nullptr );
   if ( !ctx )
      return false;
   EVP_PKEY_CTX_free( ctx );
   return true;
}

inline void openssl_mldsa87_export_private( EVP_PKEY* pkey, std::vector<char>& out )
{
   size_t sk_len = 0;
   if ( EVP_PKEY_get_raw_private_key( pkey, nullptr, &sk_len ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mldsa87: cannot size private key" );
   out.resize( sk_len );
   if ( EVP_PKEY_get_raw_private_key( pkey, reinterpret_cast<unsigned char*>( out.data() ), &sk_len ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mldsa87: cannot export private key" );
   out.resize( sk_len );
}

inline std::vector<char> openssl_mldsa87_export_public( EVP_PKEY* pkey )
{
   size_t pk_len = 0;
   if ( EVP_PKEY_get_raw_public_key( pkey, nullptr, &pk_len ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mldsa87: cannot size public key" );
   std::vector<char> pk( pk_len );
   if ( EVP_PKEY_get_raw_public_key( pkey, reinterpret_cast<unsigned char*>( pk.data() ), &pk_len ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mldsa87: cannot export public key" );
   pk.resize( pk_len );
   return pk;
}

inline std::vector<char> openssl_mldsa87_keypair_impl( const unsigned char* seed,
                                                       size_t               seed_len,
                                                       std::vector<char>&   sk_out )
{
   std::unique_ptr<EVP_PKEY_CTX, decltype( &EVP_PKEY_CTX_free )> ctx(
      EVP_PKEY_CTX_new_from_name( nullptr, "ML-DSA-87", nullptr ), EVP_PKEY_CTX_free );
   if ( !ctx )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mldsa87_keypair: cannot create ML-DSA-87 context" );
   if ( EVP_PKEY_keygen_init( ctx.get() ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mldsa87_keypair: keygen_init failed" );

   if ( seed != nullptr )
   {
      OSSL_PARAM params[] = {
         OSSL_PARAM_construct_octet_string( OSSL_PKEY_PARAM_ML_DSA_SEED,
                                            const_cast<unsigned char*>( seed ), seed_len ),
         OSSL_PARAM_construct_end()
      };
      if ( EVP_PKEY_CTX_set_params( ctx.get(), params ) != 1 )
         FC_THROW_EXCEPTION( fc::exception, "openssl_mldsa87_keypair: cannot set seed" );
   }

   EVP_PKEY* raw = nullptr;
   if ( EVP_PKEY_generate( ctx.get(), &raw ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mldsa87_keypair: keygen failed" );
   std::unique_ptr<EVP_PKEY, decltype( &EVP_PKEY_free )> pkey( raw, EVP_PKEY_free );

   std::vector<char> pk = openssl_mldsa87_export_public( pkey.get() );
   openssl_mldsa87_export_private( pkey.get(), sk_out );
   return pk;
}

inline std::vector<char> openssl_mldsa87_keypair_pk( std::vector<char>& sk_out )
{
   return openssl_mldsa87_keypair_impl( nullptr, 0, sk_out );
}

inline std::vector<char> openssl_mldsa87_keypair_from_seed( const unsigned char* seed,
                                                            size_t               seed_len,
                                                            std::vector<char>&   sk_out )
{
   return openssl_mldsa87_keypair_impl( seed, seed_len, sk_out );
}

inline std::vector<char> openssl_mldsa87_sign( const std::vector<char>& sk,
                                                const std::vector<char>& msg,
                                                const std::vector<char>& entropy )
{
   (void)entropy;
   EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key( EVP_PKEY_ML_DSA_87, nullptr,
                                                   reinterpret_cast<const unsigned char*>( sk.data() ), sk.size() );
   if ( !pkey )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mldsa87_sign: cannot load private key" );
   EVP_MD_CTX* dctx = EVP_MD_CTX_new();
   if ( !dctx )
   {
      EVP_PKEY_free( pkey );
      FC_THROW_EXCEPTION( fc::exception, "openssl_mldsa87_sign: cannot create digest context" );
   }
   if ( EVP_DigestSignInit( dctx, nullptr, nullptr, nullptr, pkey ) != 1 )
   {
      EVP_MD_CTX_free( dctx );
      EVP_PKEY_free( pkey );
      FC_THROW_EXCEPTION( fc::exception, "openssl_mldsa87_sign: DigestSignInit failed" );
   }
   size_t sig_len = 0;
   if ( EVP_DigestSign( dctx, nullptr, &sig_len,
                        reinterpret_cast<const unsigned char*>( msg.data() ), msg.size() ) != 1 )
   {
      EVP_MD_CTX_free( dctx );
      EVP_PKEY_free( pkey );
      FC_THROW_EXCEPTION( fc::exception, "openssl_mldsa87_sign: DigestSign length failed" );
   }
   std::vector<char> sig( sig_len );
   if ( EVP_DigestSign( dctx, reinterpret_cast<unsigned char*>( sig.data() ), &sig_len,
                        reinterpret_cast<const unsigned char*>( msg.data() ), msg.size() ) != 1 )
   {
      EVP_MD_CTX_free( dctx );
      EVP_PKEY_free( pkey );
      FC_THROW_EXCEPTION( fc::exception, "openssl_mldsa87_sign: DigestSign failed" );
   }
   sig.resize( sig_len );
   EVP_MD_CTX_free( dctx );
   EVP_PKEY_free( pkey );
   return sig;
}

inline bool openssl_mldsa87_verify( const std::vector<char>& pk,
                                     const std::vector<char>& msg,
                                     const std::vector<char>& sig )
{
   EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key( EVP_PKEY_ML_DSA_87, nullptr,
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

#if defined(FC_PQ_BACKEND_AWSLC)
// AWS-LC native ML-DSA-87 via EVP_PKEY.
inline bool aws_lc_mldsa87_available();
inline std::vector<char> aws_lc_mldsa87_keypair_pk( std::vector<char>& sk_out );
inline std::vector<char> aws_lc_mldsa87_sign( const std::vector<char>& sk,
                                               const std::vector<char>& msg,
                                               const std::vector<char>& entropy );
inline bool              aws_lc_mldsa87_verify( const std::vector<char>& pk,
                                                  const std::vector<char>& msg,
                                                  const std::vector<char>& sig );
#endif

#if defined(FC_PQ_BACKEND_LIBOQS)
// liboqs OQS_SIG_ml_dsa_87 path.
inline bool liboqs_mldsa87_available();
inline std::vector<char> liboqs_mldsa87_keypair_pk( std::vector<char>& sk_out );
inline std::vector<char> liboqs_mldsa87_sign( const std::vector<char>& sk,
                                               const std::vector<char>& msg,
                                               const std::vector<char>& entropy );
inline bool              liboqs_mldsa87_verify( const std::vector<char>& pk,
                                                  const std::vector<char>& msg,
                                                  const std::vector<char>& sig );
#endif

} // namespace detail

// ---------------------------------------------------------------------------
// mldsa87_public_key
// ---------------------------------------------------------------------------

mldsa87_public_key::mldsa87_public_key()
   : _data( ML_DSA_87_PUBLIC_KEY_SIZE, 0 )
{}

mldsa87_public_key::mldsa87_public_key( const std::vector<char>& data )
{
   if ( data.size() != ML_DSA_87_PUBLIC_KEY_SIZE )
      FC_THROW_EXCEPTION( fc::exception,
                          "mldsa87_public_key: size mismatch" );
   _data = data;
}

mldsa87_public_key::mldsa87_public_key( const char* data, size_t size )
{
   if ( size != ML_DSA_87_PUBLIC_KEY_SIZE )
      FC_THROW_EXCEPTION( fc::exception,
                          "mldsa87_public_key: size mismatch" );
   _data.assign( data, data + size );
}

const std::vector<char>& mldsa87_public_key::data() const
{
   return _data;
}

std::string mldsa87_public_key::to_base58() const
{
   return fc::to_base58( _data );
}

mldsa87_public_key mldsa87_public_key::from_base58( const std::string& s )
{
   std::vector<char> data = fc::from_base58( s );
   if ( data.size() != ML_DSA_87_PUBLIC_KEY_SIZE )
      FC_THROW_EXCEPTION( fc::exception,
                          "mldsa87_public_key::from_base58: size mismatch" );
   return mldsa87_public_key( data );
}

// ---------------------------------------------------------------------------
// mldsa87_private_key
// ---------------------------------------------------------------------------

mldsa87_private_key::mldsa87_private_key()
{}

mldsa87_private_key mldsa87_private_key::generate()
{
   mldsa87_private_key sk;
#if defined(FC_PQ_BACKEND_OPENSSL)
   sk._pk_data = detail::openssl_mldsa87_keypair_pk( sk._data );
#elif defined(FC_PQ_BACKEND_AWSLC)
   sk._pk_data = detail::aws_lc_mldsa87_keypair_pk( sk._data );
#elif defined(FC_PQ_BACKEND_LIBOQS)
   sk._pk_data = detail::liboqs_mldsa87_keypair_pk( sk._data );
#else
   FC_THROW_EXCEPTION( fc::exception, "mldsa87_private_key::generate: no PQ backend enabled" );
#endif
   return sk;
}

mldsa87_private_key mldsa87_private_key::from_seed( const std::array<unsigned char, 32>& seed )
{
   (void)seed;
   mldsa87_private_key sk;
#if defined(FC_PQ_BACKEND_OPENSSL)
   sk._pk_data = detail::openssl_mldsa87_keypair_from_seed( seed.data(), seed.size(), sk._data );
#else
   FC_THROW_EXCEPTION( fc::exception,
                       "mldsa87_private_key::from_seed: seed-based keygen is implemented only for the OpenSSL backend" );
#endif
   return sk;
}

const std::vector<char>& mldsa87_private_key::data() const
{
   return _data;
}

mldsa87_public_key mldsa87_private_key::public_key() const
{
   return mldsa87_public_key( _pk_data );
}

std::vector<char> mldsa87_private_key::sign( const std::vector<char>& message ) const
{
   // OpenSSL's ML-DSA provider applies FIPS 204 hedged signing with its
   // internal DRBG. The provider does not expose a way to inject caller
   // entropy, so the detail call keeps the parameter unused.
#if defined(FC_PQ_BACKEND_OPENSSL)
   return detail::openssl_mldsa87_sign( _data, message, {} );
#elif defined(FC_PQ_BACKEND_AWSLC)
   return detail::aws_lc_mldsa87_sign( _data, message, {} );
#elif defined(FC_PQ_BACKEND_LIBOQS)
   return detail::liboqs_mldsa87_sign( _data, message, {} );
#else
   FC_THROW_EXCEPTION( fc::exception, "mldsa87_private_key::sign: no PQ backend enabled" );
#endif
}

bool mldsa87_private_key::verify( const mldsa87_public_key& pk,
                                  const std::vector<char>& message,
                                  const std::vector<char>& signature ) const
{
   return mldsa87_verify( pk, message, signature );
}

mldsa87_signature::mldsa87_signature()
   : _data( ML_DSA_87_SIGNATURE_SIZE, 0 )
{}

mldsa87_signature::mldsa87_signature( const std::vector<char>& data )
{
   if ( data.size() != ML_DSA_87_SIGNATURE_SIZE )
      FC_THROW_EXCEPTION( fc::exception,
                          "mldsa87_signature: size mismatch" );
   _data = data;
}

mldsa87_signature::mldsa87_signature( const char* data, size_t size )
{
   if ( size != ML_DSA_87_SIGNATURE_SIZE )
      FC_THROW_EXCEPTION( fc::exception,
                          "mldsa87_signature: size mismatch" );
   _data.assign( data, data + size );
}

const std::vector<char>& mldsa87_signature::data() const
{
   return _data;
}

// ---------------------------------------------------------------------------
// Free functions
// ---------------------------------------------------------------------------

std::vector<char> mldsa87_sign_hedged( const mldsa87_private_key& sk,
                                       const std::vector<char>&   message,
                                       const std::vector<char>&   extra_entropy )
{
   (void)extra_entropy;
   return sk.sign( message ); // sign() already builds hedged entropy internally
}

bool mldsa87_verify( const mldsa87_public_key& pk,
                     const std::vector<char>&  message,
                     const std::vector<char>&  signature )
{
   if ( signature.size() != ML_DSA_87_SIGNATURE_SIZE )
      return false;

#if defined(FC_PQ_BACKEND_OPENSSL)
   return detail::openssl_mldsa87_verify( pk.data(), message, signature );
#elif defined(FC_PQ_BACKEND_AWSLC)
   return detail::aws_lc_mldsa87_verify( pk.data(), message, signature );
#elif defined(FC_PQ_BACKEND_LIBOQS)
   return detail::liboqs_mldsa87_verify( pk.data(), message, signature );
#else
   FC_THROW_EXCEPTION( fc::exception, "mldsa87_verify: no PQ backend enabled" );
#endif
}

} // namespace fc
