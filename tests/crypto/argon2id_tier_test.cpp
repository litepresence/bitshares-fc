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
