#include <fc/crypto/mlkem.hpp>
#include <fc/fwd_impl.hpp>
#include <fc/exception/exception.hpp>
#include <fc/string.hpp>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include <memory>
#include <utility>

namespace fc {

// Backend selection macros (set by CMake per FC_PQ_IMPL switch):
#if !defined(FC_PQ_BACKEND_OPENSSL) && !defined(FC_PQ_BACKEND_AWSLC) && !defined(FC_PQ_BACKEND_LIBOQS)
#  define FC_PQ_BACKEND_OPENSSL 1
#endif

namespace detail {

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
inline bool aws_lc_mlkem1024_available();
inline std::pair<std::vector<char>, std::vector<char>> aws_lc_mlkem1024_keypair();
inline std::pair<std::vector<char>, std::array<unsigned char,32>> aws_lc_mlkem1024_encaps(
   const std::vector<char>& ek );
inline std::array<unsigned char,32> aws_lc_mlkem1024_decaps(
   const std::vector<char>& dk, const std::vector<char>& ct );
#endif

#if defined(FC_PQ_BACKEND_LIBOQS)
// liboqs OQS_KEM_mlkem_1024.
inline bool liboqs_mlkem1024_available();
inline std::pair<std::vector<char>, std::vector<char>> liboqs_mlkem1024_keypair();
inline std::pair<std::vector<char>, std::array<unsigned char,32>> liboqs_mlkem1024_encaps(
   const std::vector<char>& ek );
inline std::array<unsigned char,32> liboqs_mlkem1024_decaps(
   const std::vector<char>& dk, const std::vector<char>& ct );
#endif

} // namespace detail

// ---------------------------------------------------------------------------
// mlkem_encapsulation_key
// ---------------------------------------------------------------------------

mlkem_encapsulation_key::mlkem_encapsulation_key()
   : _data( ML_KEM_1024_ENCAP_KEY_SIZE, 0 )
{}

mlkem_encapsulation_key::mlkem_encapsulation_key( const std::vector<char>& data )
{
   if ( data.size() != ML_KEM_1024_ENCAP_KEY_SIZE )
      FC_THROW_EXCEPTION( fc::exception,
                          "mlkem_encapsulation_key: size mismatch" );
   _data = data;
}

mlkem_encapsulation_key::mlkem_encapsulation_key( const char* data, size_t size )
{
   if ( size != ML_KEM_1024_ENCAP_KEY_SIZE )
      FC_THROW_EXCEPTION( fc::exception,
                          "mlkem_encapsulation_key: size mismatch" );
   _data.assign( data, data + size );
}

const std::vector<char>& mlkem_encapsulation_key::data() const
{
   return _data;
}

std::string mlkem_encapsulation_key::to_base58() const
{
   return fc::to_base58( _data );
}

mlkem_encapsulation_key mlkem_encapsulation_key::from_base58( const std::string& s )
{
   std::vector<char> data = fc::from_base58( s );
   if ( data.size() != ML_KEM_1024_ENCAP_KEY_SIZE )
      FC_THROW_EXCEPTION( fc::exception,
                          "mlkem_encapsulation_key::from_base58: size mismatch" );
   return mlkem_encapsulation_key( data );
}

// ---------------------------------------------------------------------------
// mlkem_decapsulation_key
// ---------------------------------------------------------------------------

mlkem_decapsulation_key::mlkem_decapsulation_key()
{}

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
   if ( dk.size() != ML_KEM_1024_DECAP_KEY_SIZE )
      FC_THROW_EXCEPTION( fc::exception,
                          "mlkem_decapsulation_key::from_data: size mismatch" );

   mlkem_decapsulation_key out;
   out._data = dk;
   // FIPS 203 Section 7.2 decapsulation key layout: dkPKE(1536) || ek(1568) || H(ek)(32) || z(32).
   // Total 3168 bytes. ek extracted at offset 1536 (3168 - 1568 - 64).
   // ASSUMPTION: imported dk follows this exact layout. Other encodings (e.g. OQS) differ.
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
#if defined(FC_PQ_BACKEND_OPENSSL)
   auto enc = detail::openssl_mlkem1024_encaps( ek.data() );
   result.ciphertext = std::move( enc.first );
   result.shared_secret = enc.second;
#elif defined(FC_PQ_BACKEND_AWSLC)
   auto enc = detail::aws_lc_mlkem1024_encaps( ek.data() );
   result.ciphertext = std::move( enc.first );
   result.shared_secret = enc.second;
#elif defined(FC_PQ_BACKEND_LIBOQS)
   auto enc = detail::liboqs_mlkem1024_encaps( ek.data() );
   result.ciphertext = std::move( enc.first );
   result.shared_secret = enc.second;
#else
   FC_THROW_EXCEPTION( fc::exception, "mlkem1024_encaps: no PQ backend enabled" );
#endif
   return result;
}

std::array<unsigned char, 32> mlkem1024_decaps( const mlkem_decapsulation_key& dk,
                                                const std::vector<char>&       ct )
{
   if ( ct.size() != ML_KEM_1024_CIPHERTEXT_SIZE )
      FC_THROW_EXCEPTION( fc::exception,
                          "mlkem1024_decaps: ciphertext size mismatch" );

#if defined(FC_PQ_BACKEND_OPENSSL)
   return detail::openssl_mlkem1024_decaps( dk.data(), ct );
#elif defined(FC_PQ_BACKEND_AWSLC)
   return detail::aws_lc_mlkem1024_decaps( dk.data(), ct );
#elif defined(FC_PQ_BACKEND_LIBOQS)
   return detail::liboqs_mlkem1024_decaps( dk.data(), ct );
#else
   FC_THROW_EXCEPTION( fc::exception, "mlkem1024_decaps: no PQ backend enabled" );
#endif
}

} // namespace fc
