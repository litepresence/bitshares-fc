#include <boost/test/unit_test.hpp>

#include <fc/crypto/argon2id.hpp>
#include <fc/exception/exception.hpp>

#include <vector>
#include <string>
#include <stdexcept>

//------------------------------------------------------------------------------
// Task 3.7: Argon2id tiers and cross-language vectors
//------------------------------------------------------------------------------

inline bool vectors_equal( const std::vector<char>& a, const std::vector<char>& b )
{
   if( a.size() != b.size() ) return false;
   return std::equal( a.begin(), a.end(), b.begin() );
}

BOOST_AUTO_TEST_CASE( light_and_high_tiers_produce_different_salts )
{
   auto light_salt = std::string( fc::argon2_salt_prefix( fc::argon2_tier::light ) );
   auto high_salt  = std::string( fc::argon2_salt_prefix( fc::argon2_tier::high ) );

   BOOST_CHECK_EQUAL( light_salt, "BTS-PQ-LIGHT/v1/" );
   BOOST_CHECK_EQUAL( high_salt,  "BTS-PQ-HIGH/v1/" );
   BOOST_CHECK_NE( light_salt, high_salt );
}

BOOST_AUTO_TEST_CASE( same_password_different_accounts_produce_different_salts )
{
   auto salt_alice = std::string( fc::argon2_salt_prefix( fc::argon2_tier::light ) ) + "alice";
   auto salt_bob   = std::string( fc::argon2_salt_prefix( fc::argon2_tier::light ) ) + "bob";

   BOOST_CHECK_NE( salt_alice, salt_bob );
}

BOOST_AUTO_TEST_CASE( weak_password_is_rejected_for_high_tier )
{
   BOOST_CHECK( !fc::entropy_meets_floor( "password", fc::ARGON2ID_HIGH_TIER_ENTROPY_FLOOR_BITS ) );
   BOOST_CHECK( !fc::entropy_meets_floor( "12345678", fc::ARGON2ID_HIGH_TIER_ENTROPY_FLOOR_BITS ) );
   BOOST_CHECK( !fc::entropy_meets_floor( "abcdefgh", fc::ARGON2ID_HIGH_TIER_ENTROPY_FLOOR_BITS ) );
}

BOOST_AUTO_TEST_CASE( strong_password_meets_entropy_floor )
{
   BOOST_CHECK( fc::entropy_meets_floor( "CorrectHorseBatteryStaple123!", fc::ARGON2ID_HIGH_TIER_ENTROPY_FLOOR_BITS ) );
   BOOST_CHECK( fc::entropy_meets_floor( "sEcUr3P@ssw0rd2026!", fc::ARGON2ID_HIGH_TIER_ENTROPY_FLOOR_BITS ) );
}

BOOST_AUTO_TEST_CASE( eleven_char_password_is_rejected_by_twelve_char_floor )
{
   // Spec §7.2 light-tier minimum is 12 characters.
   BOOST_CHECK( !fc::entropy_meets_floor( "Abcdefgh123", fc::ARGON2ID_LIGHT_TIER_ENTROPY_FLOOR_BITS ) );
   BOOST_CHECK( fc::entropy_meets_floor( "Abcdefgh1234", fc::ARGON2ID_LIGHT_TIER_ENTROPY_FLOOR_BITS ) );
}

namespace {

std::vector<char> from_hex( const std::string& hex )
{
   std::vector<char> out;
   out.reserve( hex.size() / 2 );
   auto nib = []( char c ) -> int {
      if( c >= '0' && c <= '9' ) return c - '0';
      if( c >= 'a' && c <= 'f' ) return c - 'a' + 10;
      if( c >= 'A' && c <= 'F' ) return c - 'A' + 10;
      return -1;
   };
   for( size_t i = 0; i + 1 < hex.size(); i += 2 )
      out.push_back( static_cast<char>( ( nib( hex[i] ) << 4 ) | nib( hex[i+1] ) ) );
   return out;
}

std::string to_hex( const std::vector<char>& v )
{
   static const char* d = "0123456789abcdef";
   std::string s;
   s.reserve( v.size() * 2 );
   for( unsigned char c : v )
   {
      s.push_back( d[c >> 4] );
      s.push_back( d[c & 0x0f] );
   }
   return s;
}

} // namespace

// Cross-language vectors: generated independently with @noble/hashes 1.x
// (RFC 9106 Argon2id) so the C++ reference backend is pinned to a second
// implementation, not to itself.
BOOST_AUTO_TEST_CASE( argon2id_matches_noble_cross_language_vector_p1 )
{
   const std::vector<char> pw( "correct horse battery staple",
                               "correct horse battery staple" + 28 );
   const std::string salt_str = "BTS-PQ-LIGHT/v1/alice";
   const std::vector<char> salt( salt_str.begin(), salt_str.end() );

   auto out = fc::argon2id_derive( pw, salt, 32, 3, 256, 1 );

   BOOST_CHECK_EQUAL( to_hex( out ),
                      "94593e64bf8cfdb7d476e6e76677c6fb8450543338fe4543537363e24cbffc50" );
}

BOOST_AUTO_TEST_CASE( argon2id_matches_noble_cross_language_vector_p4 )
{
   const std::vector<char> pw( "correct horse battery staple",
                               "correct horse battery staple" + 28 );
   const std::string salt_str = "BTS-PQ-LIGHT/v1/alice";
   const std::vector<char> salt( salt_str.begin(), salt_str.end() );

   auto out = fc::argon2id_derive( pw, salt, 32, 3, 32, 4 );

   BOOST_CHECK_EQUAL( to_hex( out ),
                      "7fdf2ab2c226195061ccd030410a716f434812f829f1c1ad60ad0f91f32a84ae" );
}
