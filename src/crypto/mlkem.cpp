#include <fc/crypto/mlkem.hpp>
#include <fc/fwd_impl.hpp>
#include <fc/exception/exception.hpp>
#include <fc/string.hpp>
#include <openssl/sha.h>
#include <cstring>
#include <cstdlib>
#include <ctime>

namespace fc {

// Backend selection macros (set by CMake per FC_PQ_IMPL switch):
#if !defined(FC_PQ_BACKEND_OPENSSL) && !defined(FC_PQ_BACKEND_AWSLC) && !defined(FC_PQ_BACKEND_LIBOQS)
#  define FC_PQ_BACKEND_OPENSSL 1
#endif

namespace detail {

#if defined(FC_PQ_BACKEND_OPENSSL)
// OpenSSL 3.5 ML-KEM KEM via EVP.
inline bool openssl_mlkem1024_available();
inline std::pair<std::vector<char>, std::vector<char>> openssl_mlkem1024_keypair();
inline std::pair<std::vector<char>, std::array<unsigned char,32>> openssl_mlkem1024_encaps(
   const std::vector<char>& ek );
inline std::array<unsigned char,32> openssl_mlkem1024_decaps(
   const std::vector<char>& dk, const std::vector<char>& ct );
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
                          "mlkem_encapsulation_key: expected %zu bytes, got %zu",
                          ML_KEM_1024_ENCAP_KEY_SIZE, data.size() );
   _data = data;
}

mlkem_encapsulation_key::mlkem_encapsulation_key( const char* data, size_t size )
{
   if ( size != ML_KEM_1024_ENCAP_KEY_SIZE )
      FC_THROW_EXCEPTION( fc::exception,
                          "mlkem_encapsulation_key: expected %zu bytes, got %zu",
                          ML_KEM_1024_ENCAP_KEY_SIZE, size );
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
                          "mlkem_encapsulation_key::from_base58: expected %zu bytes, got %zu",
                          ML_KEM_1024_ENCAP_KEY_SIZE, data.size() );
   return mlkem_encapsulation_key( data );
}

// ---------------------------------------------------------------------------
// mlkem_decapsulation_key
// ---------------------------------------------------------------------------

mlkem_decapsulation_key::mlkem_decapsulation_key()
   : my( new impl() )
{}

mlkem_decapsulation_key mlkem_decapsulation_key::generate()
{
   mlkem_decapsulation_key dk;
#if defined(FC_PQ_BACKEND_OPENSSL)
   auto kp = detail::openssl_mlkem1024_keypair();
   dk.my->ek = std::move( kp.first );
   dk.my->secret_key = std::move( kp.second );
#elif defined(FC_PQ_BACKEND_AWSLC)
   auto kp = detail::aws_lc_mlkem1024_keypair();
   dk.my->ek = std::move( kp.first );
   dk.my->secret_key = std::move( kp.second );
#elif defined(FC_PQ_BACKEND_LIBOQS)
   auto kp = detail::liboqs_mlkem1024_keypair();
   dk.my->ek = std::move( kp.first );
   dk.my->secret_key = std::move( kp.second );
#else
   FC_THROW_EXCEPTION( fc::exception,
                       "mlkem_decapsulation_key::generate: no PQ backend enabled" );
#endif
   return dk;
}

mlkem_decapsulation_key mlkem_decapsulation_key::from_seed( const std::array<unsigned char, 64>& seed )
{
   mlkem_decapsulation_key dk;
   dk.my->secret_key.assign( seed.begin(), seed.end() );
#if defined(FC_PQ_BACKEND_OPENSSL)
   auto kp = detail::openssl_mlkem1024_keypair();
   dk.my->ek = std::move( kp.first );
#elif defined(FC_PQ_BACKEND_AWSLC)
   auto kp = detail::aws_lc_mlkem1024_keypair();
   dk.my->ek = std::move( kp.first );
#elif defined(FC_PQ_BACKEND_LIBOQS)
   auto kp = detail::liboqs_mlkem1024_keypair();
   dk.my->ek = std::move( kp.first );
#else
   FC_THROW_EXCEPTION( fc::exception,
                       "mlkem_decapsulation_key::from_seed: no PQ backend enabled" );
#endif
   return dk;
}

const std::vector<char>& mlkem_decapsulation_key::data() const
{
   return my->secret_key;
}

mlkem_encapsulation_key mlkem_decapsulation_key::public_key() const
{
   return mlkem_encapsulation_key( my->ek );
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
                          "mlkem1024_decaps: expected %zu bytes ciphertext, got %zu",
                          ML_KEM_1024_CIPHERTEXT_SIZE, ct.size() );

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
