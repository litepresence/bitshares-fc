#include <fc/crypto/mlkem.hpp>
#include <fc/fwd_impl.hpp>
#include <fc/exception/exception.hpp>
#include <fc/string.hpp>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include <memory>
#include <mutex>
#include <utility>

namespace fc {

// Backend selection macros (set by CMake per FC_PQ_IMPL switch):
#if !defined(FC_PQ_BACKEND_OPENSSL) && !defined(FC_PQ_BACKEND_AWSLC) && !defined(FC_PQ_BACKEND_LIBOQS)
#  define FC_PQ_BACKEND_OPENSSL 1
#endif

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
    
    if ( memcmp( decoded.data(), prefix, prefix_len ) != 0 )
        return false;
    
    unsigned char expected_checksum[4];
    sha384_checksum( (const unsigned char*)decoded.data(), prefix_len + expected_data_len, expected_checksum );
    if ( memcmp( decoded.data() + prefix_len + expected_data_len, expected_checksum, 4 ) != 0 )
        return false;
    
    out_data.assign(
        (const unsigned char*)decoded.data() + prefix_len,
        (const unsigned char*)decoded.data() + prefix_len + expected_data_len );
    return true;
}

#if defined(FC_PQ_BACKEND_OPENSSL)
inline bool openssl_mlkem1024_available()
{
   std::unique_ptr<EVP_PKEY_CTX, decltype( &EVP_PKEY_CTX_free )> ctx(
      EVP_PKEY_CTX_new_from_name( nullptr, "ML-KEM-1024", nullptr ), EVP_PKEY_CTX_free );
   return ctx != nullptr;
}

inline std::pair<std::vector<char>, std::vector<char>> openssl_mlkem1024_keypair_impl(
   const unsigned char* seed, size_t seed_len )
{
   std::unique_ptr<EVP_PKEY_CTX, decltype( &EVP_PKEY_CTX_free )> ctx(
      EVP_PKEY_CTX_new_from_name( nullptr, "ML-KEM-1024", nullptr ), EVP_PKEY_CTX_free );
   if ( !ctx )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_keypair: cannot create ML-KEM-1024 context" );
   if ( EVP_PKEY_keygen_init( ctx.get() ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_keypair: keygen_init failed" );

   if ( seed != nullptr )
   {
      OSSL_PARAM params[] = {
         OSSL_PARAM_construct_octet_string( OSSL_PKEY_PARAM_ML_KEM_SEED,
                                            const_cast<unsigned char*>( seed ), seed_len ),
         OSSL_PARAM_construct_end()
      };
      if ( EVP_PKEY_CTX_set_params( ctx.get(), params ) != 1 )
         FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_keypair: cannot set seed" );
   }

   EVP_PKEY* raw = nullptr;
   if ( EVP_PKEY_generate( ctx.get(), &raw ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_keypair: keygen failed" );
   std::unique_ptr<EVP_PKEY, decltype( &EVP_PKEY_free )> pkey( raw, EVP_PKEY_free );

   size_t ek_len = 0;
   if ( EVP_PKEY_get_raw_public_key( pkey.get(), nullptr, &ek_len ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_keypair: cannot size encapsulation key" );
   std::vector<char> ek( ek_len );
   if ( EVP_PKEY_get_raw_public_key( pkey.get(), reinterpret_cast<unsigned char*>( ek.data() ), &ek_len ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_keypair: cannot export encapsulation key" );
   ek.resize( ek_len );

   size_t dk_len = 0;
   if ( EVP_PKEY_get_raw_private_key( pkey.get(), nullptr, &dk_len ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_keypair: cannot size decapsulation key" );
   std::vector<char> dk( dk_len );
   if ( EVP_PKEY_get_raw_private_key( pkey.get(), reinterpret_cast<unsigned char*>( dk.data() ), &dk_len ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_keypair: cannot export decapsulation key" );
   dk.resize( dk_len );

   return { std::move( ek ), std::move( dk ) };
}

inline std::pair<std::vector<char>, std::vector<char>> openssl_mlkem1024_keypair()
{
   return openssl_mlkem1024_keypair_impl( nullptr, 0 );
}

inline std::pair<std::vector<char>, std::vector<char>> openssl_mlkem1024_keypair_from_seed(
   const unsigned char* seed, size_t seed_len )
{
   return openssl_mlkem1024_keypair_impl( seed, seed_len );
}

inline std::pair<std::vector<char>, std::array<unsigned char,32>> openssl_mlkem1024_encaps(
   const std::vector<char>& ek )
{
   std::unique_ptr<EVP_PKEY, decltype( &EVP_PKEY_free )> pkey(
      EVP_PKEY_new_raw_public_key_ex( nullptr, "ML-KEM-1024", nullptr,
                                      reinterpret_cast<const unsigned char*>( ek.data() ), ek.size() ),
      EVP_PKEY_free );
   if ( !pkey )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_encaps: cannot import encapsulation key" );

   std::unique_ptr<EVP_PKEY_CTX, decltype( &EVP_PKEY_CTX_free )> ctx(
      EVP_PKEY_CTX_new_from_pkey( nullptr, pkey.get(), nullptr ), EVP_PKEY_CTX_free );
   if ( !ctx )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_encaps: cannot create context" );
   if ( EVP_PKEY_encapsulate_init( ctx.get(), nullptr ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_encaps: encapsulate_init failed" );

   size_t ct_len = 0;
   size_t ss_len = 0;
   if ( EVP_PKEY_encapsulate( ctx.get(), nullptr, &ct_len, nullptr, &ss_len ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_encaps: cannot size output" );

   std::vector<char> ct( ct_len );
   std::array<unsigned char, 32> ss{};
   if ( ss_len != ss.size() )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_encaps: unexpected shared secret size" );
   if ( EVP_PKEY_encapsulate( ctx.get(),
                              reinterpret_cast<unsigned char*>( ct.data() ), &ct_len,
                              ss.data(), &ss_len ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_encaps: encapsulation failed" );
   ct.resize( ct_len );

   return { std::move( ct ), ss };
}

inline std::array<unsigned char,32> openssl_mlkem1024_decaps(
   const std::vector<char>& dk, const std::vector<char>& ct )
{
   std::unique_ptr<EVP_PKEY, decltype( &EVP_PKEY_free )> pkey(
      EVP_PKEY_new_raw_private_key_ex( nullptr, "ML-KEM-1024", nullptr,
                                       reinterpret_cast<const unsigned char*>( dk.data() ), dk.size() ),
      EVP_PKEY_free );
   if ( !pkey )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_decaps: cannot import decapsulation key" );

   std::unique_ptr<EVP_PKEY_CTX, decltype( &EVP_PKEY_CTX_free )> ctx(
      EVP_PKEY_CTX_new_from_pkey( nullptr, pkey.get(), nullptr ), EVP_PKEY_CTX_free );
   if ( !ctx )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_decaps: cannot create context" );
   if ( EVP_PKEY_decapsulate_init( ctx.get(), nullptr ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_decaps: decapsulate_init failed" );

   size_t ss_len = 0;
   if ( EVP_PKEY_decapsulate( ctx.get(), nullptr, &ss_len,
                              reinterpret_cast<const unsigned char*>( ct.data() ), ct.size() ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_decaps: cannot size shared secret" );

   std::array<unsigned char, 32> ss{};
   if ( ss_len != ss.size() )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_decaps: unexpected shared secret size" );
   if ( EVP_PKEY_decapsulate( ctx.get(), ss.data(), &ss_len,
                              reinterpret_cast<const unsigned char*>( ct.data() ), ct.size() ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "openssl_mlkem1024_decaps: decapsulation failed" );

   return ss;
}
#endif

#if defined(FC_PQ_BACKEND_AWSLC)
// AWS-LC native ML-KEM-1024.
inline bool aws_lc_mlkem1024_available()
{
   // Load AWS-LC provider for independence from OpenSSL's default provider.
   static const OSSL_PROVIDER* awsllc = OSSL_PROVIDER_load( nullptr, "awsllc" );
   if ( !awsllc )
      return false;

   EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name( nullptr, "ML-KEM-1024", nullptr );
   if ( !ctx )
      return false;
   EVP_PKEY_CTX_free( ctx );
   return true;
}

inline std::pair<std::vector<char>, std::vector<char>> aws_lc_mlkem1024_keypair()
{
   static const OSSL_PROVIDER* awsllc = OSSL_PROVIDER_load( nullptr, "awsllc" );
   if ( !awsllc )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_keypair: AWS-LC provider not available" );

   std::unique_ptr<EVP_PKEY_CTX, decltype( &EVP_PKEY_CTX_free )> ctx(
      EVP_PKEY_CTX_new_from_name( nullptr, "ML-KEM-1024", nullptr ), EVP_PKEY_CTX_free );
   if ( !ctx )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_keypair: cannot create ML-KEM-1024 context" );
   if ( EVP_PKEY_keygen_init( ctx.get() ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_keypair: keygen_init failed" );

   EVP_PKEY* raw = nullptr;
   if ( EVP_PKEY_generate( ctx.get(), &raw ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_keypair: keygen failed" );
   std::unique_ptr<EVP_PKEY, decltype( &EVP_PKEY_free )> pkey( raw, EVP_PKEY_free );

   size_t ek_len = 0;
   if ( EVP_PKEY_get_raw_public_key( pkey.get(), nullptr, &ek_len ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_keypair: cannot size encapsulation key" );
   std::vector<char> ek( ek_len );
   if ( EVP_PKEY_get_raw_public_key( pkey.get(), reinterpret_cast<unsigned char*>( ek.data() ), &ek_len ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_keypair: cannot export encapsulation key" );
   ek.resize( ek_len );

   size_t dk_len = 0;
   if ( EVP_PKEY_get_raw_private_key( pkey.get(), nullptr, &dk_len ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_keypair: cannot size decapsulation key" );
   std::vector<char> dk( dk_len );
   if ( EVP_PKEY_get_raw_private_key( pkey.get(), reinterpret_cast<unsigned char*>( dk.data() ), &dk_len ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_keypair: cannot export decapsulation key" );
   dk.resize( dk_len );

   return { std::move( ek ), std::move( dk ) };
}

inline std::pair<std::vector<char>, std::array<unsigned char,32>> aws_lc_mlkem1024_encaps(
   const std::vector<char>& ek )
{
   static const OSSL_PROVIDER* awsllc = OSSL_PROVIDER_load( nullptr, "awsllc" );
   if ( !awsllc )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_encaps: AWS-LC provider not available" );

   // Import the recipient's encapsulation key
   std::unique_ptr<EVP_PKEY, decltype( &EVP_PKEY_free )> pkey(
      EVP_PKEY_new_raw_public_key_ex( nullptr, "ML-KEM-1024", nullptr,
                                      reinterpret_cast<const unsigned char*>( ek.data() ), ek.size() ),
      EVP_PKEY_free );
   if ( !pkey )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_encaps: cannot import encapsulation key" );

    std::unique_ptr<EVP_PKEY_CTX, decltype( &EVP_PKEY_CTX_free )> ctx(
       EVP_PKEY_CTX_new_from_pkey( nullptr, pkey.get(), nullptr ), EVP_PKEY_CTX_free );
   if ( !ctx )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_encaps: cannot create context" );
   if ( EVP_PKEY_encapsulate_init( ctx.get(), nullptr ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_encaps: encapsulate_init failed" );

   size_t ct_len = 0;
   size_t ss_len = 0;
   if ( EVP_PKEY_encapsulate( ctx.get(), nullptr, &ct_len, nullptr, &ss_len ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_encaps: cannot size output" );

   std::vector<char> ct( ct_len );
   std::array<unsigned char, 32> ss{};
   if ( ss_len != ss.size() )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_encaps: unexpected shared secret size" );
   if ( EVP_PKEY_encapsulate( ctx.get(),
                              reinterpret_cast<unsigned char*>( ct.data() ), &ct_len,
                              ss.data(), &ss_len ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_encaps: encapsulation failed" );
   ct.resize( ct_len );

   return { std::move( ct ), ss };
}

inline std::array<unsigned char,32> aws_lc_mlkem1024_decaps(
   const std::vector<char>& dk, const std::vector<char>& ct )
{
   static const OSSL_PROVIDER* awsllc = OSSL_PROVIDER_load( nullptr, "awsllc" );
   if ( !awsllc )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_decaps: AWS-LC provider not available" );

   std::unique_ptr<EVP_PKEY, decltype( &EVP_PKEY_free )> pkey(
      EVP_PKEY_new_raw_private_key_ex( nullptr, "ML-KEM-1024", nullptr,
                                       reinterpret_cast<const unsigned char*>( dk.data() ), dk.size() ),
      EVP_PKEY_free );
   if ( !pkey )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_decaps: cannot import decapsulation key" );

   std::unique_ptr<EVP_PKEY_CTX, decltype( &EVP_PKEY_CTX_free )> ctx(
      EVP_PKEY_CTX_new_from_pkey( nullptr, pkey.get(), nullptr ), EVP_PKEY_CTX_free );
   if ( !ctx )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_decaps: cannot create context" );
   if ( EVP_PKEY_decapsulate_init( ctx.get(), nullptr ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_decaps: decapsulate_init failed" );

   size_t ss_len = 0;
   if ( EVP_PKEY_decapsulate( ctx.get(), nullptr, &ss_len,
                              reinterpret_cast<const unsigned char*>( ct.data() ), ct.size() ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_decaps: cannot size shared secret" );

   std::array<unsigned char, 32> ss{};
   if ( ss_len != ss.size() )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_decaps: unexpected shared secret size" );
   if ( EVP_PKEY_decapsulate( ctx.get(), ss.data(), &ss_len,
                              reinterpret_cast<const unsigned char*>( ct.data() ), ct.size() ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_decaps: decapsulation failed" );

   return ss;
}
      EVP_PKEY_free );
   if ( !pkey )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_decaps: cannot import decapsulation key" );

   if ( EVP_PKEY_decapsulate_init( ctx.get() ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_decaps: decapsulate_init failed" );
   if ( EVP_PKEY_decapsulate( ctx.get(), nullptr, nullptr, pkey.get() ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_decaps: decapsulate size failed" );

   size_t ss_len = 0;
   EVP_PKEY_decapsulate( ctx.get(), nullptr, &ss_len, nullptr, pkey.get() );

   std::array<unsigned char, 32> ss;
   if ( EVP_PKEY_decapsulate( ctx.get(),
                              ss.data(), &ss_len,
                              reinterpret_cast<const unsigned char*>( ct.data() ), ct.size(),
                              pkey.get() ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aws_lc_mlkem1024_decaps: decapsulate failed" );

   return ss;
}
#endif

#if defined(FC_PQ_BACKEND_LIBOQS)
// liboqs OQS_KEM_ml_kem_1024.
// Must wrap in extern "C" to prevent C++ name mangling inside fc::detail namespace
extern "C" {
#include <oqs/kem_ml_kem.h>
}

inline bool liboqs_mlkem1024_available()
{
   return OQS_KEM_ml_kem_1024_new() != nullptr;
}

inline std::pair<std::vector<char>, std::vector<char>> liboqs_mlkem1024_keypair()
{
   std::vector<char> ek( OQS_KEM_ml_kem_1024_length_public_key );
   std::vector<char> dk( OQS_KEM_ml_kem_1024_length_secret_key );
   OQS_STATUS rc = OQS_KEM_ml_kem_1024_keypair(
       reinterpret_cast<uint8_t*>( ek.data() ),
       reinterpret_cast<uint8_t*>( dk.data() ) );
   if ( rc != OQS_SUCCESS )
      FC_THROW_EXCEPTION( fc::exception, "liboqs ML-KEM-1024 keypair generation failed" );
   return { ek, dk };
}

inline std::pair<std::vector<char>, std::array<unsigned char,32>> liboqs_mlkem1024_encaps(
   const std::vector<char>& ek )
{
   std::vector<char> ct( OQS_KEM_ml_kem_1024_length_ciphertext );
   std::array<unsigned char, 32> ss;
   OQS_STATUS rc = OQS_KEM_ml_kem_1024_encaps(
       reinterpret_cast<uint8_t*>( ct.data() ),
       ss.data(),
       reinterpret_cast<const uint8_t*>( ek.data() ) );
   if ( rc != OQS_SUCCESS )
      FC_THROW_EXCEPTION( fc::exception, "liboqs ML-KEM-1024 encapsulation failed" );
   return { ct, ss };
}

inline std::array<unsigned char,32> liboqs_mlkem1024_decaps(
   const std::vector<char>& dk, const std::vector<char>& ct )
{
   std::array<unsigned char, 32> ss;
   OQS_STATUS rc = OQS_KEM_ml_kem_1024_decaps(
       ss.data(),
       reinterpret_cast<const uint8_t*>( ct.data() ),
       reinterpret_cast<const uint8_t*>( dk.data() ) );
   if ( rc != OQS_SUCCESS )
      FC_THROW_EXCEPTION( fc::exception, "liboqs ML-KEM-1024 decapsulation failed" );
   return ss;
}
#endif

} // namespace detail

// ---------------------------------------------------------------------------
// mlkem_encapsulation_key
// ---------------------------------------------------------------------------

mlkem_encapsulation_key::mlkem_encapsulation_key()
   : _data( ML_KEM_1024_ENCAP_KEY_SIZE, 0 )
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
   , _pkey_cache( nullptr, EVP_PKEY_free )
   , _pctx_encaps_cache( nullptr, EVP_PKEY_CTX_free )
#endif
{}

mlkem_encapsulation_key::mlkem_encapsulation_key( mlkem_encapsulation_key&& other ) noexcept
   : _data( std::move( other._data ) )
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
   , _pkey_cache( std::move( other._pkey_cache ) )
   , _pkey_init_flag()
   , _pctx_encaps_cache( std::move( other._pctx_encaps_cache ) )
   , _pctx_encaps_init_flag()
#endif
{}

mlkem_encapsulation_key::mlkem_encapsulation_key( const mlkem_encapsulation_key& other )
   : _data( other._data )
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
   , _pkey_cache( nullptr, EVP_PKEY_free )
   , _pkey_init_flag()
   , _pctx_encaps_cache( nullptr, EVP_PKEY_CTX_free )
   , _pctx_encaps_init_flag()
#endif
{}

mlkem_encapsulation_key& mlkem_encapsulation_key::operator=( mlkem_encapsulation_key&& other ) noexcept
{
   if( this != &other )
   {
      _data = std::move( other._data );
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
      _pkey_cache = std::move( other._pkey_cache );
      _pctx_encaps_cache = std::move( other._pctx_encaps_cache );
#endif
   }
   return *this;
}

mlkem_encapsulation_key& mlkem_encapsulation_key::operator=( const mlkem_encapsulation_key& other )
{
   if( this != &other )
   {
      _data = other._data;
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
      _pkey_cache.reset();
      _pctx_encaps_cache.reset();
#endif
   }
   return *this;
}

mlkem_encapsulation_key::mlkem_encapsulation_key( const std::vector<char>& data )
   : _data( data )
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
   , _pkey_cache( nullptr, EVP_PKEY_free )
   , _pctx_encaps_cache( nullptr, EVP_PKEY_CTX_free )
#endif
{
   if ( data.size() != ML_KEM_1024_ENCAP_KEY_SIZE )
      FC_THROW_EXCEPTION( fc::exception,
                          "mlkem_encapsulation_key: size mismatch" );
}

mlkem_encapsulation_key::mlkem_encapsulation_key( const char* data, size_t size )
   : _data( data, data + size )
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
   , _pkey_cache( nullptr, EVP_PKEY_free )
   , _pctx_encaps_cache( nullptr, EVP_PKEY_CTX_free )
#endif
{
   if ( size != ML_KEM_1024_ENCAP_KEY_SIZE )
      FC_THROW_EXCEPTION( fc::exception,
                          "mlkem_encapsulation_key: size mismatch" );
}

const std::vector<char>& mlkem_encapsulation_key::data() const
{
   return _data;
}

std::string mlkem_encapsulation_key::to_base58() const
{
   return detail::encode_base58_with_prefix_checksum(
       ML_KEM_1024_BASE58_PREFIX,
       (const unsigned char*)_data.data(), _data.size() );
}

mlkem_encapsulation_key mlkem_encapsulation_key::from_base58( const std::string& s )
{
   std::vector<unsigned char> data;
   if ( !detail::decode_base58_with_prefix_checksum(
           ML_KEM_1024_BASE58_PREFIX, s, data, ML_KEM_1024_ENCAP_KEY_SIZE ) )
   {
      FC_THROW_EXCEPTION( fc::exception,
                          "mlkem_encapsulation_key::from_base58: invalid prefix, checksum, or size" );
   }
   return mlkem_encapsulation_key( std::vector<char>( data.begin(), data.end() ) );
}

#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
void mlkem_encapsulation_key::_init_pkey_cache() const
{
    std::call_once(_pkey_init_flag, [this]() {
        EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key_ex(
            nullptr,
            #if defined(FC_PQ_BACKEND_OPENSSL)
                "ML-KEM-1024",
            #elif defined(FC_PQ_BACKEND_AWSLC)
                "ML-KEM-1024",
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

EVP_PKEY* mlkem_encapsulation_key::_get_pkey() const
{
    _init_pkey_cache();
    return _pkey_cache.get();
}

void mlkem_encapsulation_key::_init_pctx_encaps() const
{
    std::call_once(_pctx_encaps_init_flag, [this]() {
        EVP_PKEY* pkey = _get_pkey();
        if (pkey) {
            EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr);
            if (ctx) {
                if (EVP_PKEY_encapsulate_init(ctx, nullptr) == 1) {
                    _pctx_encaps_cache.reset(ctx);
                } else {
                    EVP_PKEY_CTX_free(ctx);
                }
            }
        }
    });
}

EVP_PKEY_CTX* mlkem_encapsulation_key::_get_pctx_encaps() const
{
    _init_pctx_encaps();
    return _pctx_encaps_cache.get();
}
#endif

// ---------------------------------------------------------------------------
// mlkem_decapsulation_key
// ---------------------------------------------------------------------------

mlkem_decapsulation_key::mlkem_decapsulation_key()
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
   : _pkey_cache( nullptr, EVP_PKEY_free )
   , _pctx_decaps_cache( nullptr, EVP_PKEY_CTX_free )
#endif
{}

mlkem_decapsulation_key::mlkem_decapsulation_key( mlkem_decapsulation_key&& other ) noexcept
   : _data( std::move( other._data ) )
   , _ek( std::move( other._ek ) )
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
   , _pkey_cache( std::move( other._pkey_cache ) )
   , _pkey_init_flag()
   , _pctx_decaps_cache( std::move( other._pctx_decaps_cache ) )
   , _pctx_decaps_init_flag()
#endif
{}

mlkem_decapsulation_key::mlkem_decapsulation_key( const mlkem_decapsulation_key& other )
   : _data( other._data )
   , _ek( other._ek )
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
   , _pkey_cache( nullptr, EVP_PKEY_free )
   , _pkey_init_flag()
   , _pctx_decaps_cache( nullptr, EVP_PKEY_CTX_free )
   , _pctx_decaps_init_flag()
#endif
{}

mlkem_decapsulation_key& mlkem_decapsulation_key::operator=( mlkem_decapsulation_key&& other ) noexcept
{
   if( this != &other )
   {
      _data = std::move( other._data );
      _ek = std::move( other._ek );
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
      _pkey_cache = std::move( other._pkey_cache );
      _pctx_decaps_cache = std::move( other._pctx_decaps_cache );
#endif
   }
   return *this;
}

mlkem_decapsulation_key& mlkem_decapsulation_key::operator=( const mlkem_decapsulation_key& other )
{
   if( this != &other )
   {
      _data = other._data;
      _ek = other._ek;
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
      _pkey_cache.reset();
      _pctx_decaps_cache.reset();
#endif
   }
   return *this;
}

mlkem_decapsulation_key mlkem_decapsulation_key::generate()
{
   mlkem_decapsulation_key dk;
#if defined(FC_PQ_BACKEND_OPENSSL)
   auto kp = detail::openssl_mlkem1024_keypair();
   dk._ek = std::move( kp.first );
   dk._data = std::move( kp.second );
#elif defined(FC_PQ_BACKEND_AWSLC)
   auto kp = detail::aws_lc_mlkem1024_keypair();
   dk._ek = std::move( kp.first );
   dk._data = std::move( kp.second );
#elif defined(FC_PQ_BACKEND_LIBOQS)
   auto kp = detail::liboqs_mlkem1024_keypair();
   dk._ek = std::move( kp.first );
   dk._data = std::move( kp.second );
#else
   FC_THROW_EXCEPTION( fc::exception,
                       "mlkem_decapsulation_key::generate: no PQ backend enabled" );
#endif
   return dk;
}

mlkem_decapsulation_key mlkem_decapsulation_key::from_seed( const std::array<unsigned char, 64>& seed )
{
   mlkem_decapsulation_key dk;
#if defined(FC_PQ_BACKEND_OPENSSL)
   auto kp = detail::openssl_mlkem1024_keypair_from_seed( seed.data(), seed.size() );
   dk._ek = std::move( kp.first );
   dk._data = std::move( kp.second );
#elif defined(FC_PQ_BACKEND_AWSLC)
   auto kp = detail::aws_lc_mlkem1024_keypair();
   dk._ek = std::move( kp.first );
   dk._data = std::move( kp.second );
#elif defined(FC_PQ_BACKEND_LIBOQS)
   auto kp = detail::liboqs_mlkem1024_keypair();
   dk._ek = std::move( kp.first );
   dk._data = std::move( kp.second );
#else
   FC_THROW_EXCEPTION( fc::exception,
                       "mlkem_decapsulation_key::from_seed: no PQ backend enabled" );
#endif
   return dk;
}

mlkem_decapsulation_key mlkem_decapsulation_key::from_data( const std::vector<char>& dk )
{
   // FIPS 203, Section 7.2: the ML-KEM-1024 decapsulation key is the concatenation
   // dk = dkPKE || ek || H(ek) || z with fixed component sizes:
   //   dkPKE = 1536 bytes  (ML-KEM PKE decapsulation key)
   //   ek    = 1568 bytes  (ML-KEM encapsulation / public key)
   //   H(ek) = 32 bytes    (SHA3-256 digest of the encapsulation key)
   //   z     = 32 bytes    (implicit-rejection value)
   // Total = 1536 + 1568 + 32 + 32 = 3168 bytes.
   // ek begins at byte offset 1536; the trailing 64 bytes are H(ek) || z.
   // This routine assumes the imported dk follows exactly this FIPS 203 layout.
   // Other encodings (e.g. libOQS) are not supported here.
   FC_ASSERT( dk.size() == ML_KEM_1024_DECAP_KEY_SIZE,
              "mlkem_decapsulation_key::from_data: expected 3168-byte FIPS 203 decapsulation key" );

   mlkem_decapsulation_key out;
   out._data = dk;
   const size_t ek_offset = ML_KEM_1024_DECAP_KEY_SIZE - ML_KEM_1024_ENCAP_KEY_SIZE - 64;
   out._ek.assign( dk.begin() + ek_offset, dk.begin() + ek_offset + ML_KEM_1024_ENCAP_KEY_SIZE );
   return out;
}

const std::vector<char>& mlkem_decapsulation_key::data() const
{
   return _data;
}

mlkem_encapsulation_key mlkem_decapsulation_key::public_key() const
{
   return mlkem_encapsulation_key( _ek );
}

#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
void mlkem_decapsulation_key::_init_pkey_cache() const
{
    std::call_once(_pkey_init_flag, [this]() {
        EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key_ex(
            nullptr,
            #if defined(FC_PQ_BACKEND_OPENSSL)
                "ML-KEM-1024",
            #elif defined(FC_PQ_BACKEND_AWSLC)
                "ML-KEM-1024",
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

EVP_PKEY* mlkem_decapsulation_key::_get_pkey() const
{
    _init_pkey_cache();
    return _pkey_cache.get();
}

void mlkem_decapsulation_key::_init_pctx_decaps() const
{
    std::call_once(_pctx_decaps_init_flag, [this]() {
        EVP_PKEY* pkey = _get_pkey();
        if (pkey) {
            EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr);
            if (ctx) {
                if (EVP_PKEY_decapsulate_init(ctx, nullptr) == 1) {
                    _pctx_decaps_cache.reset(ctx);
                } else {
                    EVP_PKEY_CTX_free(ctx);
                }
            }
        }
    });
}

EVP_PKEY_CTX* mlkem_decapsulation_key::_get_pctx_decaps() const
{
    _init_pctx_decaps();
    return _pctx_decaps_cache.get();
}
#endif

// ---------------------------------------------------------------------------
// Free functions
// ---------------------------------------------------------------------------

std::pair< mlkem_encapsulation_key, mlkem_decapsulation_key > mlkem1024_keypair()
{
   mlkem_decapsulation_key dk = mlkem_decapsulation_key::generate();
   return std::make_pair( dk.public_key(), std::move( dk ) );
}

std::pair< mlkem_encapsulation_key, mlkem_decapsulation_key > mlkem1024_keypair_from_seed(
   const std::array<unsigned char, 64>& seed )
{
   mlkem_decapsulation_key dk = mlkem_decapsulation_key::from_seed( seed );
   return std::make_pair( dk.public_key(), std::move( dk ) );
}

mlkem_encaps_result mlkem1024_encaps( const mlkem_encapsulation_key& ek )
{
   mlkem_encaps_result result;
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
   // Use cached EVP_PKEY_CTX for constant-time encapsulation (avoids ctx creation in timing loop)
   EVP_PKEY_CTX* ctx = ek._get_pctx_encaps();
   if (!ctx) {
       FC_THROW_EXCEPTION(fc::exception, "mlkem1024_encaps: failed to initialize cached EVP_PKEY_CTX");
   }

   size_t ct_len = 0;
   size_t ss_len = 0;
   if (EVP_PKEY_encapsulate(ctx, nullptr, &ct_len, nullptr, &ss_len) != 1) {
       FC_THROW_EXCEPTION(fc::exception, "mlkem1024_encaps: cannot size output");
   }

   std::vector<char> ct(ct_len);
   std::array<unsigned char, 32> ss{};
   if (ss_len != ss.size()) {
       FC_THROW_EXCEPTION(fc::exception, "mlkem1024_encaps: unexpected shared secret size");
   }
   if (EVP_PKEY_encapsulate(ctx,
                            reinterpret_cast<unsigned char*>(ct.data()), &ct_len,
                            ss.data(), &ss_len) != 1) {
       FC_THROW_EXCEPTION(fc::exception, "mlkem1024_encaps: encapsulation failed");
   }
   ct.resize(ct_len);

   result.ciphertext = std::move(ct);
   result.shared_secret = ss;
#elif defined(FC_PQ_BACKEND_LIBOQS)
   auto enc = detail::liboqs_mlkem1024_encaps(ek.data());
   result.ciphertext = std::move(enc.first);
   result.shared_secret = enc.second;
#else
   FC_THROW_EXCEPTION(fc::exception, "mlkem1024_encaps: no PQ backend enabled");
#endif
   return result;
}

std::array<unsigned char, 32> mlkem1024_decaps( const mlkem_decapsulation_key& dk,
                                                const std::vector<char>&       ct )
{
   if ( ct.size() != ML_KEM_1024_CIPHERTEXT_SIZE )
      FC_THROW_EXCEPTION( fc::exception,
                          "mlkem1024_decaps: ciphertext size mismatch" );

#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
   // Use cached EVP_PKEY_CTX for constant-time decapsulation (avoids ctx creation in timing loop)
   EVP_PKEY_CTX* ctx = dk._get_pctx_decaps();
   if (!ctx) {
       FC_THROW_EXCEPTION(fc::exception, "mlkem1024_decaps: failed to initialize cached EVP_PKEY_CTX");
   }

   size_t ss_len = 0;
   if (EVP_PKEY_decapsulate(ctx, nullptr, &ss_len,
                            reinterpret_cast<const unsigned char*>(ct.data()), ct.size()) != 1) {
       FC_THROW_EXCEPTION(fc::exception, "mlkem1024_decaps: cannot size shared secret");
   }

   std::array<unsigned char, 32> ss{};
   if (ss_len != ss.size()) {
       FC_THROW_EXCEPTION(fc::exception, "mlkem1024_decaps: unexpected shared secret size");
   }
   if (EVP_PKEY_decapsulate(ctx, ss.data(), &ss_len,
                            reinterpret_cast<const unsigned char*>(ct.data()), ct.size()) != 1) {
       FC_THROW_EXCEPTION(fc::exception, "mlkem1024_decaps: decapsulation failed");
   }

   return ss;
#elif defined(FC_PQ_BACKEND_LIBOQS)
   return detail::liboqs_mlkem1024_decaps(dk.data(), ct);
#else
   FC_THROW_EXCEPTION(fc::exception, "mlkem1024_decaps: no PQ backend enabled");
#endif
}

} // namespace fc
