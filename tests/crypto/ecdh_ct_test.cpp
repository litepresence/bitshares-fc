// BTS-PQ-1 Task 0.2: Constant-time ECDH test
// Verifies that get_shared_secret produces byte-identical output to the
// legacy variable-time implementation (pinned by ECDH_CT_VECTORS).
// The timing test (ecdh_timing_constant) runs 10^6 iterations with
// Welch's t-test to verify constant-time behavior.

#include <boost/test/unit_test.hpp>

#include <fc/crypto/elliptic.hpp>
#include <fc/crypto/sha256.hpp>
#include <fc/crypto/hex.hpp>

#include "ecdh_ct_vectors.hpp"
#include "dudect_harness.hpp"

#include <array>
#include <cstring>
#include <iostream>
#include <vector>
#include <chrono>
#include <cmath>
#include <numeric>

using namespace fc::ecc::test;

// Regenerate a private key from a hex-encoded sha256 secret
static fc::ecc::private_key priv_from_hex( const char* hex_str )
{
   unsigned char bytes[32];
   for (int i = 0; i < 32; ++i) {
      unsigned int v;
      std::sscanf( hex_str + i * 2, "%2x", &v );
      bytes[i] = static_cast<unsigned char>( v );
   }
   fc::sha256 secret;
   std::memcpy( secret.data(), bytes, 32 );
   return fc::ecc::private_key::regenerate( secret );
}

// Parse a hex-encoded public_key_data (33 bytes)
static fc::ecc::public_key pub_from_hex( const char* hex_str )
{
   unsigned char bytes[33];
   for (int i = 0; i < 33; ++i) {
      unsigned int v;
      std::sscanf( hex_str + i * 2, "%2x", &v );
      bytes[i] = static_cast<unsigned char>( v );
   }
   fc::ecc::public_key_data data;
   std::memcpy( data.data(), bytes, 33 );
   return fc::ecc::public_key( data );
}

// Compare a sha512 to a hex string
static bool secret_matches_hex( const fc::sha512& secret, const char* hex_str )
{
   return fc::to_hex( secret.data(), 64 ) == std::string( hex_str );
}

BOOST_AUTO_TEST_CASE( ecdh_ct_matches_legacy_vectors )
{
   // Verify all 8 fixed vectors produce byte-identical shared secrets.
   // These vectors were captured from the legacy variable-time implementation
   // using tooling/gen_ecdh_vectors.cpp. The constant-time replacement MUST
   // produce identical output.
   for (int i = 0; i < 8; ++i) {
      auto sk = priv_from_hex( ECDH_CT_VECTORS[i][0] );
      auto pk = pub_from_hex( ECDH_CT_VECTORS[i][1] );
      auto got = sk.get_shared_secret( pk );
      BOOST_CHECK_MESSAGE( secret_matches_hex( got, ECDH_CT_VECTORS[i][2] ),
                           "Vector " << i << " shared secret mismatch.\n"
                           "  priv: " << ECDH_CT_VECTORS[i][0] << "\n"
                           "  pub:  " << ECDH_CT_VECTORS[i][1] << "\n"
                           "  got:  " << fc::to_hex( got.data(), 64 ) << "\n"
                           "  exp:  " << ECDH_CT_VECTORS[i][2] );
   }
}

BOOST_AUTO_TEST_CASE( ecdh_ct_symmetric_for_random_pairs )
{
   // Shared secret must be symmetric: A.get_shared_secret(B.pub) == B.get_shared_secret(A.pub)
   for (int i = 0; i < 500; ++i) {
      auto a = fc::ecc::private_key::generate();
      auto b = fc::ecc::private_key::generate();
      BOOST_CHECK( a.get_shared_secret( b.get_public_key() )
                   == b.get_shared_secret( a.get_public_key() ) );
   }
}

BOOST_AUTO_TEST_CASE( ecdh_timing_constant )
{
   // Fixed-vs-random dudect test for constant-time ECDH.
   // Class A uses one fixed secret scalar with a fixed peer public key.
   // Class B uses independently random secret scalars with the same peer key.
   if ( dudect_pq::timing_skip( "ecdh_timing_constant" ) )
      return;

   using namespace fc::ecc;
   constexpr size_t POOL = 32;
   const auto fixed_peer = fc::ecc::private_key::regenerate( fc::sha256::hash( "ecdh_peer_seed" ) );
   const auto peer_pub = fixed_peer.get_public_key();
   const auto fixed_sk = fc::ecc::private_key::regenerate( fc::sha256::hash( "ecdh_fixed_seed" ) );

   // Equal-footprint fixed and random key pools so prepare() touches the
   // same number of cache lines in both dudect classes.
   std::vector<fc::ecc::private_key> fixed_keys;
   fixed_keys.reserve( POOL );
   for ( size_t i = 0; i < POOL; ++i )
      fixed_keys.push_back( fixed_sk );
   std::vector<fc::ecc::private_key> random_keys;
   random_keys.reserve( POOL );
   for ( size_t i = 0; i < POOL; ++i )
      random_keys.push_back( fc::ecc::private_key::generate() );
   std::array<const std::vector<fc::ecc::private_key>*, 2> pools{
       &fixed_keys, &random_keys };

   uint64_t rng = 0xABCDEF0123456789ULL;
   fc::ecc::private_key scratch = fixed_sk;
   const size_t samples = dudect_pq::timing_samples( 20000 );
   const dudect_pq::timing_result result = dudect_pq::measure_prepared(
       "secp256k1 ECDH", samples,
       [&]( bool fixed ) -> fc::ecc::private_key* {
          const size_t idx =
              static_cast<size_t>( dudect_pq::splitmix64( rng ) % POOL );
          const auto& src = ( *pools[static_cast<size_t>( !fixed )] )[idx];
          scratch = src;
          return &scratch;
       },
       [&]( fc::ecc::private_key* sk, bool ) -> unsigned char {
          const fc::sha512 secret = sk->get_shared_secret( peer_pub );
          return static_cast<unsigned char>( secret.data()[0] );
       } );
   dudect_pq::check_constant_time( result );
}
