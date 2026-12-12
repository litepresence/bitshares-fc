#include <boost/test/unit_test.hpp>

#include <fc/crypto/mldsa.hpp>
#include <fc/crypto/mlkem.hpp>
#include <fc/exception/exception.hpp>

#ifdef FC_PQ_SLHDSA_AGILITY
#include <fc/crypto/slhdsa.hpp>
#endif

#include "pq_acvp_vectors.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>
#include <vector>

namespace {

int hex_nibble( char c )
{
   if ( c >= '0' && c <= '9' ) return c - '0';
   if ( c >= 'a' && c <= 'f' ) return c - 'a' + 10;
   if ( c >= 'A' && c <= 'F' ) return c - 'A' + 10;
   return -1;
}

std::vector<char> from_hex( const char* hex )
{
   const size_t len = std::strlen( hex );
   if ( len % 2 != 0 )
      throw std::runtime_error( "from_hex: odd-length input" );

   std::vector<char> out( len / 2 );
   for ( size_t i = 0; i < out.size(); ++i )
   {
      const int hi = hex_nibble( hex[ i * 2 ] );
      const int lo = hex_nibble( hex[ i * 2 + 1 ] );
      if ( hi < 0 || lo < 0 )
         throw std::runtime_error( "from_hex: non-hex character" );
      out[ i ] = static_cast<char>( ( hi << 4 ) | lo );
   }
   return out;
}

} // namespace

// ---------------------------------------------------------------------------
// ML-DSA-87 ACVP KATs
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE( acvp_ml_dsa_87_keygen_from_seed )
{
   auto seed_bytes = from_hex( fc_acvp::ML_DSA_87_KEYGEN_SEED );
   BOOST_REQUIRE_EQUAL( seed_bytes.size(), 32u );
   std::array<unsigned char, 32> seed;
   std::copy( seed_bytes.begin(), seed_bytes.end(), seed.begin() );

   auto sk = fc::mldsa87_private_key::from_seed( seed );
   auto pk = sk.public_key();
   auto expected_pk = from_hex( fc_acvp::ML_DSA_87_KEYGEN_PK );
   auto expected_sk = from_hex( fc_acvp::ML_DSA_87_KEYGEN_SK );

   BOOST_CHECK_EQUAL_COLLECTIONS( sk.data().begin(), sk.data().end(),
                                  expected_sk.begin(), expected_sk.end() );
   BOOST_CHECK_EQUAL_COLLECTIONS( pk.data().begin(), pk.data().end(),
                                  expected_pk.begin(), expected_pk.end() );

   auto sk2 = fc::mldsa87_private_key::from_seed( seed );
   BOOST_CHECK( sk.data() == sk2.data() );
   BOOST_CHECK( pk == sk2.public_key() );
}

BOOST_AUTO_TEST_CASE( acvp_ml_dsa_87_sign_verify_roundtrip )
{
   auto seed_bytes = from_hex( fc_acvp::ML_DSA_87_KEYGEN_SEED );
   std::array<unsigned char, 32> seed;
   std::copy( seed_bytes.begin(), seed_bytes.end(), seed.begin() );
   auto sk = fc::mldsa87_private_key::from_seed( seed );

   std::vector<char> message( { 'b', 't', 's', '-', 'p', 'q', '-', 'k', 'a', 't' } );
   auto sig = sk.sign( message );
   BOOST_CHECK_EQUAL( sig.size(), fc::ML_DSA_87_SIGNATURE_SIZE );
   BOOST_CHECK( fc::mldsa87_verify( sk.public_key(), message, sig ) );

   message[0] ^= 0x01;
   BOOST_CHECK( !fc::mldsa87_verify( sk.public_key(), message, sig ) );
}

BOOST_AUTO_TEST_CASE( acvp_ml_dsa_87_rejects_invalid_signature )
{
   auto pk_data = from_hex( fc_acvp::ML_DSA_87_SIGVER_PK );
   auto message = from_hex( fc_acvp::ML_DSA_87_SIGVER_MSG );
   auto signature = from_hex( fc_acvp::ML_DSA_87_SIGVER_SIG );
   fc::mldsa87_public_key pk( pk_data );
   BOOST_CHECK( !fc::mldsa87_verify( pk, message, signature ) );
}

// ---------------------------------------------------------------------------
// ML-KEM-1024 ACVP KATs
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE( acvp_ml_kem_1024_keygen_from_seed )
{
   auto seed_bytes = from_hex( fc_acvp::ML_KEM_1024_KEYGEN_SEED );
   BOOST_REQUIRE_EQUAL( seed_bytes.size(), 64u );
   std::array<unsigned char, 64> seed;
   std::copy( seed_bytes.begin(), seed_bytes.end(), seed.begin() );

   auto dk = fc::mlkem_decapsulation_key::from_seed( seed );
   auto expected_dk = from_hex( fc_acvp::ML_KEM_1024_KEYGEN_DK );
   auto expected_ek = from_hex( fc_acvp::ML_KEM_1024_KEYGEN_EK );
   BOOST_CHECK_EQUAL_COLLECTIONS( dk.data().begin(), dk.data().end(),
                                  expected_dk.begin(), expected_dk.end() );
   auto ek = dk.public_key();
   BOOST_CHECK_EQUAL_COLLECTIONS( ek.data().begin(), ek.data().end(),
                                  expected_ek.begin(), expected_ek.end() );

   auto dk2 = fc::mlkem_decapsulation_key::from_seed( seed );
   BOOST_CHECK( dk.data() == dk2.data() );
   BOOST_CHECK( ek == dk2.public_key() );
}

BOOST_AUTO_TEST_CASE( acvp_ml_kem_1024_decapsulates_known_ciphertext )
{
   auto dk_bytes = from_hex( fc_acvp::ML_KEM_1024_DECAPS_DK );
   auto ct = from_hex( fc_acvp::ML_KEM_1024_DECAPS_CT );
   auto expected_ss = from_hex( fc_acvp::ML_KEM_1024_DECAPS_SS );
   auto dk = fc::mlkem_decapsulation_key::from_data( dk_bytes );
   auto ss = fc::mlkem1024_decaps( dk, ct );
   BOOST_CHECK( std::equal( ss.begin(), ss.end(), expected_ss.begin(),
                            []( unsigned char a, char b ) {
                               return a == static_cast<unsigned char>( b );
                            } ) );
}

BOOST_AUTO_TEST_CASE( ml_kem_1024_encaps_decaps_roundtrip )
{
   auto kp = fc::mlkem1024_keypair();
   auto enc = fc::mlkem1024_encaps( kp.first );
   BOOST_CHECK_EQUAL( enc.ciphertext.size(), fc::ML_KEM_1024_CIPHERTEXT_SIZE );
   auto ss = fc::mlkem1024_decaps( kp.second, enc.ciphertext );
   BOOST_CHECK_EQUAL_COLLECTIONS( ss.begin(), ss.end(),
                                  enc.shared_secret.begin(), enc.shared_secret.end() );
}

BOOST_AUTO_TEST_CASE( ml_kem_1024_rejects_wrong_ciphertext_size )
{
   auto kp = fc::mlkem1024_keypair();
   std::vector<char> bad( fc::ML_KEM_1024_CIPHERTEXT_SIZE - 1, 0 );
   BOOST_CHECK_THROW( fc::mlkem1024_decaps( kp.second, bad ), fc::exception );
}

BOOST_AUTO_TEST_CASE( ml_kem_1024_implicit_rejection_differs )
{
   auto a = fc::mlkem1024_keypair();
   auto b = fc::mlkem1024_keypair();
   auto enc = fc::mlkem1024_encaps( a.first );
   auto ss = fc::mlkem1024_decaps( b.second, enc.ciphertext );
   BOOST_CHECK( ss != enc.shared_secret );
}

// ---------------------------------------------------------------------------
// SLH-DSA ACVP KATs
// ---------------------------------------------------------------------------

#ifdef FC_PQ_SLHDSA_AGILITY

BOOST_AUTO_TEST_CASE( acvp_slhdsa_128s_sign_verify_roundtrip )
{
   auto pk_data = from_hex( fc_acvp::SLH_DSA_128S_KEYGEN_PK );
   auto sk_data = from_hex( fc_acvp::SLH_DSA_128S_KEYGEN_SK );
   fc::slhdsa_public_key pk( fc::slhdsa_variant::slhdsa_128s, pk_data );
   fc::slhdsa_private_key sk( fc::slhdsa_variant::slhdsa_128s, sk_data );

   std::vector<char> message( { 'b', 't', 's', '-', 's', 'l', 'h' } );
   size_t context_slot = 0;
   auto sig = fc::slhdsa_sign( sk, message, context_slot );
   BOOST_CHECK_EQUAL( sig.size(), fc::SLH_DSA_128S_SIGNATURE_SIZE );
   BOOST_CHECK( fc::slhdsa_verify( pk, message, sig ) );

   message[0] ^= 0x01;
   BOOST_CHECK( !fc::slhdsa_verify( pk, message, sig ) );
}

BOOST_AUTO_TEST_CASE( acvp_slhdsa_128s_rejects_invalid_signature )
{
   auto pk_data = from_hex( fc_acvp::SLH_DSA_128S_SIGVER_PK );
   auto message = from_hex( fc_acvp::SLH_DSA_128S_SIGVER_MSG );
   auto signature = from_hex( fc_acvp::SLH_DSA_128S_SIGVER_SIG );
   fc::slhdsa_public_key pk( fc::slhdsa_variant::slhdsa_128s, pk_data );
   BOOST_CHECK( !fc::slhdsa_verify( pk, message, signature ) );
}

BOOST_AUTO_TEST_CASE( slhdsa_rejects_wrong_key_length )
{
   BOOST_CHECK_THROW(
      fc::slhdsa_public_key( fc::slhdsa_variant::slhdsa_128s,
                             std::vector<char>( 31, 0 ) ),
      fc::exception );
}

#endif // FC_PQ_SLHDSA_AGILITY
