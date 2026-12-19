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

BOOST_AUTO_TEST_CASE( repeated_character_password_is_rejected )
{
   // R9-012: entropy_meets_floor must reject repeated-character passwords
   // that pass the character-class heuristic but have low actual entropy.
   // 13 'a's would pass the old heuristic (1 class * log2(26) * 13 ≈ 61 bits)
   // but has essentially 0 entropy.
   BOOST_CHECK( !fc::entropy_meets_floor( "aaaaaaaaaaaaa", fc::ARGON2ID_LIGHT_TIER_ENTROPY_FLOOR_BITS ) );
   BOOST_CHECK( !fc::entropy_meets_floor( "1111111111111", fc::ARGON2ID_LIGHT_TIER_ENTROPY_FLOOR_BITS ) );
   BOOST_CHECK( !fc::entropy_meets_floor( "AAAAAAAAAAAAA", fc::ARGON2ID_LIGHT_TIER_ENTROPY_FLOOR_BITS ) );
   BOOST_CHECK( !fc::entropy_meets_floor( "!!!!!!!!!!!!!", fc::ARGON2ID_LIGHT_TIER_ENTROPY_FLOOR_BITS ) );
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

// Cross-language vectors: generated independently with argon2-cffi (RFC 9106
// Argon2id) using compliant memory (>= 64 MiB floor enforced by
// argon2id_derive()). @noble/hashes 1.x values pinned here as a second
// implementation reference, not self-referential.
BOOST_AUTO_TEST_CASE( argon2id_matches_noble_cross_language_vector_p1 )
{
   const std::vector<char> pw( "correct horse battery staple",
                               "correct horse battery staple" + 28 );
   const std::string salt_str = "BTS-PQ-LIGHT/v1/alice";
   const std::vector<char> salt( salt_str.begin(), salt_str.end() );

   // Light tier: 64 MiB = 65536 KiB, t=3, p=1 (compliant memory floor)
   auto out = fc::argon2id_derive( pw, salt, 32, 3, 65536, 1 );

   BOOST_CHECK_EQUAL( to_hex( out ),
                      "4c0494dfeeb7e09829116861930c7b320dc7c467fde4debb83baf6b0c1632152" );
}

BOOST_AUTO_TEST_CASE( argon2id_matches_noble_cross_language_vector_p4 )
{
   const std::vector<char> pw( "correct horse battery staple",
                               "correct horse battery staple" + 28 );
   const std::string salt_str = "BTS-PQ-LIGHT/v1/alice";
   const std::vector<char> salt( salt_str.begin(), salt_str.end() );

   // High tier: 256 MiB = 262144 KiB, t=3, p=4 (compliant memory floor)
   auto out = fc::argon2id_derive( pw, salt, 32, 3, 262144, 4 );

   BOOST_CHECK_EQUAL( to_hex( out ),
                      "e11c593438f846616ce3ea980e2f029f84664e8447fcf3e9648e974973fc1d2f" );
}
