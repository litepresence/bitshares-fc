#include <boost/test/unit_test.hpp>

#include <fc/crypto/mldsa.hpp>
#include <fc/crypto/mlkem.hpp>
#include <fc/crypto/slhdsa.hpp>
#include <fc/exception/exception.hpp>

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
