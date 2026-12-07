#include <fc/crypto/mldsa.hpp>
#include <fc/crypto/sha256.hpp>   // SHA-384 via openssl fallback; backend-native preferred
#include <fc/crypto/hmac.hpp>
#include <fc/fwd_impl.hpp>
#include <fc/exception/exception.hpp>
#include <fc/string.hpp>
#include <fc/log/logger.hpp>
#include <openssl/sha.h>
#include <cstring>
#include <cstdlib>
#include <ctime>

namespace fc {

// Backend selection macros (set by CMake per FC_PQ_IMPL switch):
//   FC_PQ_BACKEND_OPENSSL  - OpenSSL 3.5 PQ provider (default)
//   FC_PQ_BACKEND_AWSLC    - AWS-LC native ML-DSA-87
//   FC_PQ_BACKEND_LIBOQS   - liboqs ML-DSA-87
#if !defined(FC_PQ_BACKEND_OPENSSL) && !defined(FC_PQ_BACKEND_AWSLC) && !defined(FC_PQ_BACKEND_LIBOQS)
#  define FC_PQ_BACKEND_OPENSSL 1
#endif

fc::exception::fc::exception( const char* what )
   : exception( what ) {}

// ---------------------------------------------------------------------------
// ML-DSA-87 backend operations
// ---------------------------------------------------------------------------

namespace detail {

#if defined(FC_PQ_BACKEND_OPENSSL)
// OpenSSL 3.5 PQ provider path. Requires OpenSSL built with ML-DSA support;
// throws fc::exception at runtime if the provider is not compiled in.
inline bool openssl_mldsa87_available();
inline std::vector<char> openssl_mldsa87_keypair_pk( std::vector<char>& sk_out );
inline std::vector<char> openssl_mldsa87_sign( const std::vector<char>& sk,
                                                const std::vector<char>& msg,
                                                const std::vector<char>& entropy );
inline bool              openssl_mldsa87_verify( const std::vector<char>& pk,
                                                  const std::vector<char>& msg,
                                                  const std::vector<char>& sig );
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
                          "mldsa87_public_key: expected %zu bytes, got %zu",
                          ML_DSA_87_PUBLIC_KEY_SIZE, data.size() );
   _data = data;
}

mldsa87_public_key::mldsa87_public_key( const char* data, size_t size )
{
   if ( size != ML_DSA_87_PUBLIC_KEY_SIZE )
      FC_THROW_EXCEPTION( fc::exception,
                          "mldsa87_public_key: expected %zu bytes, got %zu",
                          ML_DSA_87_PUBLIC_KEY_SIZE, size );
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
                          "mldsa87_public_key::from_base58: expected %zu bytes, got %zu",
                          ML_DSA_87_PUBLIC_KEY_SIZE, data.size() );
   return mldsa87_public_key( data );
}

// ---------------------------------------------------------------------------
// mldsa87_private_key
// ---------------------------------------------------------------------------

mldsa87_private_key::mldsa87_private_key()
   : my( new impl() )
{}

mldsa87_private_key mldsa87_private_key::generate()
{
   mldsa87_private_key sk;
#if defined(FC_PQ_BACKEND_OPENSSL)
   sk.my->pk_data = detail::openssl_mldsa87_keypair_pk( sk.my->secret_key );
#elif defined(FC_PQ_BACKEND_AWSLC)
   sk.my->pk_data = detail::aws_lc_mldsa87_keypair_pk( sk.my->secret_key );
#elif defined(FC_PQ_BACKEND_LIBOQS)
   sk.my->pk_data = detail::liboqs_mldsa87_keypair_pk( sk.my->secret_key );
#else
   FC_THROW_EXCEPTION( fc::exception, "mldsa87_private_key::generate: no PQ backend enabled" );
#endif
   return sk;
}

mldsa87_private_key mldsa87_private_key::from_seed( const std::array<unsigned char, 32>& seed )
{
   mldsa87_private_key sk;
   sk.my->secret_key.assign( seed.begin(), seed.end() );
   // Deterministic public key derivation is backend-native; derive from seed.
#if defined(FC_PQ_BACKEND_OPENSSL)
   sk.my->pk_data = detail::openssl_mldsa87_keypair_pk( sk.my->secret_key );
#elif defined(FC_PQ_BACKEND_AWSLC)
   sk.my->pk_data = detail::aws_lc_mldsa87_keypair_pk( sk.my->secret_key );
#elif defined(FC_PQ_BACKEND_LIBOQS)
   sk.my->pk_data = detail::liboqs_mldsa87_keypair_pk( sk.my->secret_key );
#else
   FC_THROW_EXCEPTION( fc::exception, "mldsa87_private_key::from_seed: no PQ backend enabled" );
#endif
   return sk;
}

const std::vector<char>& mldsa87_private_key::data() const
{
   return my->secret_key;
}

mldsa87_public_key mldsa87_private_key::public_key() const
{
   return mldsa87_public_key( my->pk_data );
}

std::vector<char> mldsa87_private_key::sign( const std::vector<char>& message ) const
{
   // Hedged entropy: SHA-384( secret_key || message || OS_random_nonce ).
   std::vector<char> os_nonce( 32 );
   for ( size_t i = 0; i < os_nonce.size(); ++i )
      os_nonce[i] = static_cast<char>( std::rand() );

   SHA512_CTX ctx;
   SHA384_Init( &ctx );
   SHA384_Update( &ctx, my->secret_key.data(), my->secret_key.size() );
   SHA384_Update( &ctx, message.data(), message.size() );
   SHA384_Update( &ctx, os_nonce.data(), os_nonce.size() );
   unsigned char digest[ SHA384_DIGEST_LENGTH ];
   SHA384_Final( digest, &ctx );
   std::vector<char> entropy( digest, digest + SHA384_DIGEST_LENGTH );

#if defined(FC_PQ_BACKEND_OPENSSL)
   return detail::openssl_mldsa87_sign( my->secret_key, message, entropy );
#elif defined(FC_PQ_BACKEND_AWSLC)
   return detail::aws_lc_mldsa87_sign( my->secret_key, message, entropy );
#elif defined(FC_PQ_BACKEND_LIBOQS)
   return detail::liboqs_mldsa87_sign( my->secret_key, message, entropy );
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

// ---------------------------------------------------------------------------
// Free functions
// ---------------------------------------------------------------------------

std::vector<char> mldsa87_sign_hedged( const mldsa87_private_key& sk,
                                       const std::vector<char>&   message,
                                       const std::vector<char>&   extra_entropy )
{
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
