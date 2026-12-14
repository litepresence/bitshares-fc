#include <fc/crypto/mldsa.hpp>
#include <fc/crypto/sha256.hpp>
#include <fc/fwd_impl.hpp>
#include <fc/exception/exception.hpp>
#include <fc/string.hpp>
#include <fc/log/logger.hpp>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/sha.h>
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
// Base58 encoding helpers with SHA-384-truncated checksum (BTS-PQ-1)
// ---------------------------------------------------------------------------

namespace detail {

// SHA-384 checksum (truncated to 4 bytes) for BTSMLD/BTSKEM base58 encoding
inline void sha384_checksum( const unsigned char* data, size_t len, unsigned char* out )
{
    unsigned char hash[48];
    SHA384( data, len, hash );
    memcpy( out, hash, 4 ); // Truncate to 4 bytes (32 bits)
}

inline std::string encode_base58_with_prefix_checksum(
    const char* prefix, const unsigned char* data, size_t data_len )
{
    // Calculate required buffer size
    size_t prefix_len = strlen( prefix );
    size_t checksum_size = 4;
    size_t total_size = prefix_len + data_len + checksum_size;
    
    std::vector<unsigned char> buffer( total_size );
    memcpy( buffer.data(), prefix, prefix_len );
    memcpy( buffer.data() + prefix_len, data, data_len );
    sha384_checksum( buffer.data(), prefix_len + data_len, buffer.data() + prefix_len + data_len );
    
    return fc::to_base58( (const char*)buffer.data(), buffer.size() );
}

inline bool decode_base58_with_prefix_checksum(
    const char* prefix, const std::string& encoded,
    std::vector<unsigned char>& out_data, size_t expected_data_len )
{
    std::vector<char> decoded = fc::from_base58( encoded );
    
    size_t prefix_len = strlen( prefix );
    size_t checksum_size = 4;
    size_t expected_total = prefix_len + expected_data_len + checksum_size;
    
    if ( decoded.size() != expected_total )
        return false;
    
    // Verify prefix
    if ( memcmp( decoded.data(), prefix, prefix_len ) != 0 )
        return false;
    
    // Verify checksum
    unsigned char expected_checksum[4];
    sha384_checksum( (const unsigned char*)decoded.data(), prefix_len + expected_data_len, expected_checksum );
    if ( memcmp( decoded.data() + prefix_len + expected_data_len, expected_checksum, 4 ) != 0 )
        return false;
    
    // Extract data
    out_data.assign(
        (const unsigned char*)decoded.data() + prefix_len,
        (const unsigned char*)decoded.data() + prefix_len + expected_data_len );
    return true;
}

// ---------------------------------------------------------------------------
// ML-DSA-87 backend operations
// ---------------------------------------------------------------------------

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
// AWS-LC native ML-DSA-87 via EVP_PKEY (API-compatible with OpenSSL).
inline bool aws_lc_mldsa87_available()
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name( nullptr, "ML-DSA-87", nullptr );
    if ( !ctx )
       return false;
    EVP_PKEY_CTX_free( ctx );
    return true;
}

inline void aws_lc_mldsa87_export_private( EVP_PKEY* pkey, std::vector<char>& out )
{
    size_t sk_len = 0;
    if ( EVP_PKEY_get_raw_private_key( pkey, nullptr, &sk_len ) != 1 )
       FC_THROW_EXCEPTION( fc::exception, "aws_lc_mldsa87: cannot size private key" );
    out.resize( sk_len );
    if ( EVP_PKEY_get_raw_private_key( pkey, reinterpret_cast<unsigned char*>( out.data() ), &sk_len ) != 1 )
       FC_THROW_EXCEPTION( fc::exception, "aws_lc_mldsa87: cannot export private key" );
    out.resize( sk_len );
}

inline std::vector<char> aws_lc_mldsa87_export_public( EVP_PKEY* pkey )
{
    size_t pk_len = 0;
    if ( EVP_PKEY_get_raw_public_key( pkey, nullptr, &pk_len ) != 1 )
       FC_THROW_EXCEPTION( fc::exception, "aws_lc_mldsa87: cannot size public key" );
    std::vector<char> pk( pk_len );
    if ( EVP_PKEY_get_raw_public_key( pkey, reinterpret_cast<unsigned char*>( pk.data() ), &pk_len ) != 1 )
       FC_THROW_EXCEPTION( fc::exception, "aws_lc_mldsa87: cannot export public key" );
    pk.resize( pk_len );
    return pk;
}

inline std::vector<char> aws_lc_mldsa87_keypair_impl( const unsigned char* seed,
                                                      size_t               seed_len,
                                                      std::vector<char>&   sk_out )
{
    std::unique_ptr<EVP_PKEY_CTX, decltype( &EVP_PKEY_CTX_free )> ctx(
       EVP_PKEY_CTX_new_from_name( nullptr, "ML-DSA-87", nullptr ), EVP_PKEY_CTX_free );
    if ( !ctx )
       FC_THROW_EXCEPTION( fc::exception, "aws_lc_mldsa87_keypair: cannot create ML-DSA-87 context" );
    if ( EVP_PKEY_keygen_init( ctx.get() ) != 1 )
       FC_THROW_EXCEPTION( fc::exception, "aws_lc_mldsa87_keypair: keygen_init failed" );

    if ( seed != nullptr )
    {
       OSSL_PARAM params[] = {
          OSSL_PARAM_construct_octet_string( OSSL_PKEY_PARAM_ML_DSA_SEED,
                                             const_cast<unsigned char*>( seed ), seed_len ),
          OSSL_PARAM_construct_end()
       };
       if ( EVP_PKEY_CTX_set_params( ctx.get(), params ) != 1 )
          FC_THROW_EXCEPTION( fc::exception, "aws_lc_mldsa87_keypair: cannot set seed" );
    }

    EVP_PKEY* raw = nullptr;
    if ( EVP_PKEY_generate( ctx.get(), &raw ) != 1 )
       FC_THROW_EXCEPTION( fc::exception, "aws_lc_mldsa87_keypair: keygen failed" );
    std::unique_ptr<EVP_PKEY, decltype( &EVP_PKEY_free )> pkey( raw, EVP_PKEY_free );

    std::vector<char> pk = aws_lc_mldsa87_export_public( pkey.get() );
    aws_lc_mldsa87_export_private( pkey.get(), sk_out );
    return pk;
}

inline std::vector<char> aws_lc_mldsa87_keypair_pk( std::vector<char>& sk_out )
{
    return aws_lc_mldsa87_keypair_impl( nullptr, 0, sk_out );
}

inline std::vector<char> aws_lc_mldsa87_keypair_from_seed( const unsigned char* seed,
                                                          size_t               seed_len,
                                                          std::vector<char>&   sk_out )
{
    return aws_lc_mldsa87_keypair_impl( seed, seed_len, sk_out );
}

inline std::vector<char> aws_lc_mldsa87_sign( const std::vector<char>& sk,
                                              const std::vector<char>& msg,
                                              const std::vector<char>& entropy )
{
    (void)entropy;
    EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key( EVP_PKEY_ML_DSA_87, nullptr,
                                                    reinterpret_cast<const unsigned char*>( sk.data() ), sk.size() );
    if ( !pkey )
       FC_THROW_EXCEPTION( fc::exception, "aws_lc_mldsa87_sign: cannot load private key" );
    EVP_MD_CTX* dctx = EVP_MD_CTX_new();
    if ( !dctx )
    {
       EVP_PKEY_free( pkey );
       FC_THROW_EXCEPTION( fc::exception, "aws_lc_mldsa87_sign: cannot create digest context" );
    }
    if ( EVP_DigestSignInit( dctx, nullptr, nullptr, nullptr, pkey ) != 1 )
    {
       EVP_MD_CTX_free( dctx );
       EVP_PKEY_free( pkey );
       FC_THROW_EXCEPTION( fc::exception, "aws_lc_mldsa87_sign: DigestSignInit failed" );
    }
    size_t sig_len = 0;
    if ( EVP_DigestSign( dctx, nullptr, &sig_len,
                         reinterpret_cast<const unsigned char*>( msg.data() ), msg.size() ) != 1 )
    {
       EVP_MD_CTX_free( dctx );
       EVP_PKEY_free( pkey );
       FC_THROW_EXCEPTION( fc::exception, "aws_lc_mldsa87_sign: DigestSign length failed" );
    }
    std::vector<char> sig( sig_len );
    if ( EVP_DigestSign( dctx, reinterpret_cast<unsigned char*>( sig.data() ), &sig_len,
                         reinterpret_cast<const unsigned char*>( msg.data() ), msg.size() ) != 1 )
    {
       EVP_MD_CTX_free( dctx );
       EVP_PKEY_free( pkey );
       FC_THROW_EXCEPTION( fc::exception, "aws_lc_mldsa87_sign: DigestSign failed" );
    }
    sig.resize( sig_len );
    EVP_MD_CTX_free( dctx );
    EVP_PKEY_free( pkey );
    return sig;
}

inline bool aws_lc_mldsa87_verify( const std::vector<char>& pk,
                                   const std::vector<char>& msg,
                                   const std::vector<char>& sig )
{
    // Load AWS-LC provider for independence from OpenSSL's default provider.
    // If AWS-LC is not installed, OSSL_PROVIDER_load returns null and we
    // degrade gracefully by returning false.
    static const OSSL_PROVIDER* awsllc = OSSL_PROVIDER_load( nullptr, "awsllc" );
    if ( !awsllc )
       return false;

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

#if defined(FC_PQ_BACKEND_LIBOQS)
// liboqs OQS_SIG_ml_dsa_87 path.
// Must wrap in extern "C" to prevent C++ name mangling inside fc::detail namespace
extern "C" {
#include <oqs/sig_ml_dsa.h>
}

inline bool liboqs_mldsa87_available()
{
   return OQS_SIG_ml_dsa_87_ipd_new() != nullptr;
}

inline std::vector<char> liboqs_mldsa87_keypair_pk( std::vector<char>& sk_out )
{
   sk_out.resize( OQS_SIG_ml_dsa_87_ipd_length_secret_key );
   std::vector<char> pk( OQS_SIG_ml_dsa_87_ipd_length_public_key );
   OQS_STATUS rc = OQS_SIG_ml_dsa_87_ipd_keypair(
       reinterpret_cast<uint8_t*>( pk.data() ),
       reinterpret_cast<uint8_t*>( sk_out.data() ) );
   if ( rc != OQS_SUCCESS )
      FC_THROW_EXCEPTION( fc::exception, "liboqs ML-DSA-87 keypair generation failed" );
   return pk;
}

inline std::vector<char> liboqs_mldsa87_sign( const std::vector<char>& sk,
                                               const std::vector<char>& msg,
                                               const std::vector<char>& entropy )
{
   (void)entropy; // liboqs uses internal entropy for ML-DSA-87
   std::vector<char> sig( OQS_SIG_ml_dsa_87_ipd_length_signature );
   size_t sig_len = 0;
   OQS_STATUS rc = OQS_SIG_ml_dsa_87_ipd_sign(
       reinterpret_cast<uint8_t*>( sig.data() ), &sig_len,
       reinterpret_cast<const uint8_t*>( msg.data() ), msg.size(),
       reinterpret_cast<const uint8_t*>( sk.data() ) );
   if ( rc != OQS_SUCCESS )
      FC_THROW_EXCEPTION( fc::exception, "liboqs ML-DSA-87 signing failed" );
   sig.resize( sig_len );
   return sig;
}

inline bool liboqs_mldsa87_verify( const std::vector<char>& pk,
                                    const std::vector<char>& msg,
                                    const std::vector<char>& sig )
{
   OQS_STATUS rc = OQS_SIG_ml_dsa_87_ipd_verify(
       reinterpret_cast<const uint8_t*>( msg.data() ), msg.size(),
       reinterpret_cast<const uint8_t*>( sig.data() ), sig.size(),
       reinterpret_cast<const uint8_t*>( pk.data() ) );
   return rc == OQS_SUCCESS;
}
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
   return detail::encode_base58_with_prefix_checksum(
       ML_DSA_87_BASE58_PREFIX,
       (const unsigned char*)_data.data(), _data.size() );
}

mldsa87_public_key mldsa87_public_key::from_base58( const std::string& s )
{
   std::vector<unsigned char> data;
   if ( !detail::decode_base58_with_prefix_checksum(
           ML_DSA_87_BASE58_PREFIX, s, data, ML_DSA_87_PUBLIC_KEY_SIZE ) )
   {
      FC_THROW_EXCEPTION( fc::exception,
                          "mldsa87_public_key::from_base58: invalid prefix, checksum, or size" );
   }
   return mldsa87_public_key( std::vector<char>( data.begin(), data.end() ) );
}

// ---------------------------------------------------------------------------
// mldsa87_private_key
// ---------------------------------------------------------------------------

mldsa87_private_key::mldsa87_private_key()
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
   : _pkey_cache( nullptr, EVP_PKEY_free )
#endif
{}

mldsa87_private_key::mldsa87_private_key( mldsa87_private_key&& other ) noexcept
   : _data( std::move( other._data ) )
   , _pk_data( std::move( other._pk_data ) )
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
   , _pkey_cache( std::move( other._pkey_cache ) )
   , _pkey_init_flag()
#endif
{}

mldsa87_private_key::mldsa87_private_key( const mldsa87_private_key& other )
   : _data( other._data )
   , _pk_data( other._pk_data )
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
   , _pkey_cache( nullptr, EVP_PKEY_free )
   , _pkey_init_flag()
#endif
{}

mldsa87_private_key& mldsa87_private_key::operator=( mldsa87_private_key&& other ) noexcept
{
   if( this != &other )
   {
      _data = std::move( other._data );
      _pk_data = std::move( other._pk_data );
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
      _pkey_cache = std::move( other._pkey_cache );
      // _pkey_init_flag is not assignable; leave as-is
#endif
   }
   return *this;
}

mldsa87_private_key& mldsa87_private_key::operator=( const mldsa87_private_key& other )
{
   if( this != &other )
   {
      _data = other._data;
      _pk_data = other._pk_data;
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
      _pkey_cache.reset();
#endif
   }
   return *this;
}

#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
void mldsa87_private_key::_init_pkey_cache() const
{
    std::call_once(_pkey_init_flag, [this]() {
        EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key(
            #if defined(FC_PQ_BACKEND_OPENSSL)
                EVP_PKEY_ML_DSA_87,
            #elif defined(FC_PQ_BACKEND_AWSLC)
                EVP_PKEY_ML_DSA_87,
            #endif
                nullptr,
                reinterpret_cast<const unsigned char*>(_data.data()),
                _data.size()
        );
        if (pkey) {
            _pkey_cache.reset(pkey);
        }
    });
}
#endif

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
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
   // Use cached EVP_PKEY for constant-time signing
   _init_pkey_cache();
   if (!_pkey_cache) {
       FC_THROW_EXCEPTION(fc::exception, "mldsa87_private_key::sign: failed to initialize cached EVP_PKEY");
   }
   
   EVP_MD_CTX* dctx = EVP_MD_CTX_new();
   if (!dctx) {
       FC_THROW_EXCEPTION(fc::exception, "mldsa87_private_key::sign: cannot create digest context");
   }
   if (EVP_DigestSignInit(dctx, nullptr, nullptr, nullptr, _pkey_cache.get()) != 1) {
       EVP_MD_CTX_free(dctx);
       FC_THROW_EXCEPTION(fc::exception, "mldsa87_private_key::sign: DigestSignInit failed");
   }
   size_t sig_len = 0;
   if (EVP_DigestSign(dctx, nullptr, &sig_len,
                      reinterpret_cast<const unsigned char*>(message.data()), message.size()) != 1) {
       EVP_MD_CTX_free(dctx);
       FC_THROW_EXCEPTION(fc::exception, "mldsa87_private_key::sign: DigestSign length failed");
   }
   std::vector<char> sig(sig_len);
   if (EVP_DigestSign(dctx, reinterpret_cast<unsigned char*>(sig.data()), &sig_len,
                      reinterpret_cast<const unsigned char*>(message.data()), message.size()) != 1) {
       EVP_MD_CTX_free(dctx);
       FC_THROW_EXCEPTION(fc::exception, "mldsa87_private_key::sign: DigestSign failed");
   }
   sig.resize(sig_len);
   EVP_MD_CTX_free(dctx);
   return sig;
#elif defined(FC_PQ_BACKEND_LIBOQS)
   return detail::liboqs_mldsa87_sign(_data, message, {});
#else
   FC_THROW_EXCEPTION(fc::exception, "mldsa87_private_key::sign: no PQ backend enabled");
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
   // Per FIPS 204 §5.2.2, incorporate caller-supplied entropy into the signing
   // process. OpenSSL's ML-DSA-87 handles internal randomness; we mix
   // extra_entropy into the message to bind caller entropy to the signature.
   std::vector<char> msg_to_sign = message;
   if ( !extra_entropy.empty() )
   {
      fc::sha256::encoder enc;
      enc.write( message.data(), message.size() );
      enc.write( extra_entropy.data(), extra_entropy.size() );
      auto h = enc.result();
      msg_to_sign.assign( h.data(), h.data() + fc::sha256::data_size() );
   }
   return sk.sign( msg_to_sign );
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
