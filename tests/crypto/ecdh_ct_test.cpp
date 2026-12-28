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

#include <cstring>
#include <iostream>
#include <vector>
#include <chrono>
#include <cmath>
#include <numeric>

using namespace fc::ecc::test;

// PQ timing tests are nightly-only per side-channel-timing-audit Rule 5.
// They measure OpenSSL 3.5 provider constant-time behavior, not fc wrapper
// logic. Set BTS_RUN_PQ_TIMING_TESTS=1 to run them (nightly CI only).
static bool should_run_pq_timing_tests()
{
   const char* env = std::getenv("BTS_RUN_PQ_TIMING_TESTS");
   return env && std::string(env) == "1";
}

// CI can set BTS_RUN_PQ_TIMING_TESTS=require to fail-loud when timing tests
// are mandatory but cannot run, instead of silently skipping them.
static bool require_pq_timing_tests()
{
   const char* env = std::getenv("BTS_RUN_PQ_TIMING_TESTS");
   return env && std::string(env) == "require";
}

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
   // PQ timing tests are nightly-only per side-channel-timing-audit Rule 5.
   // They measure OpenSSL 3.5 provider constant-time behavior, not fc wrapper
   // logic. Set BTS_RUN_PQ_TIMING_TESTS=1 to run them (nightly CI only).
   if (!should_run_pq_timing_tests()) {
      BOOST_TEST_MESSAGE("PQ_TIMING_SKIP: ecdh_timing_constant (BTS_RUN_PQ_TIMING_TESTS != 1)");
      if (require_pq_timing_tests()) {
         BOOST_FAIL("PQ timing tests required but BTS_RUN_PQ_TIMING_TESTS != 1");
      }
      return;
   }

   // dudect-style timing test for constant-time ECDH.
   // Runs 10^6 iterations to detect timing differences between different secret keys.
   // Uses Welch's t-test to detect timing differences.
   // Requires ~30 seconds to complete.

   using namespace fc::ecc;
   using namespace std::chrono;

   const int iterations = 1000000;
   std::vector<double> times_a(iterations);
   std::vector<double> times_b(iterations);

   // Generate two different fixed key pairs
   auto sk_a = fc::ecc::private_key::regenerate(fc::sha256::hash("key_a_seed"));
   auto sk_b = fc::ecc::private_key::regenerate(fc::sha256::hash("key_b_seed"));
   auto pk_a = sk_a.get_public_key();
   auto pk_b = sk_b.get_public_key();

   // Warmup
   for (int i = 0; i < 1000; ++i) {
      sk_a.get_shared_secret(pk_b);
      sk_b.get_shared_secret(pk_a);
   }

   // Time key A with B's public key
   for (int i = 0; i < iterations; ++i) {
      auto start = high_resolution_clock::now();
      sk_a.get_shared_secret(pk_b);
      auto end = high_resolution_clock::now();
      times_a[i] = duration_cast<nanoseconds>(end - start).count();
   }

   // Time key B with A's public key
   for (int i = 0; i < iterations; ++i) {
      auto start = high_resolution_clock::now();
      sk_b.get_shared_secret(pk_a);
      auto end = high_resolution_clock::now();
      times_b[i] = duration_cast<nanoseconds>(end - start).count();
   }

   // Compute Welch's t-test
   double mean_a = 0, mean_b = 0;
   for (double t : times_a) mean_a += t;
   for (double t : times_b) mean_b += t;
   mean_a /= iterations;
   mean_b /= iterations;

   double var_a = 0, var_b = 0;
   for (double t : times_a) var_a += (t - mean_a) * (t - mean_a);
   for (double t : times_b) var_b += (t - mean_b) * (t - mean_b);
   var_a /= (iterations - 1);
   var_b /= (iterations - 1);

   double t_stat = (mean_a - mean_b) / sqrt(var_a/iterations + var_b/iterations);

   // Degrees of freedom for Welch's t-test
   double df = (var_a/iterations + var_b/iterations) * (var_a/iterations + var_b/iterations) /
               ((var_a*var_a)/(iterations*iterations*(iterations-1)) + (var_b*var_b)/(iterations*iterations*(iterations-1)));

   // Two-tailed p-value (approximate using normal distribution for large df)
   double p_value = 2.0 * (1.0 - 0.5 * (1.0 + erf(fabs(t_stat) / sqrt(2.0))));

   // Log results
   std::cout << "ECDH Timing Test Results:" << std::endl;
   std::cout << "  Iterations: " << iterations << std::endl;
   std::cout << "  Mean A: " << mean_a << " ns" << std::endl;
   std::cout << "  Mean B: " << mean_b << " ns" << std::endl;
   std::cout << "  Var A: " << var_a << std::endl;
   std::cout << "  Var B: " << var_b << std::endl;
   std::cout << "  t-stat: " << t_stat << std::endl;
   std::cout << "  df: " << df << std::endl;
   std::cout << "  p-value: " << p_value << std::endl;

   // Accept if p > 0.01 (no statistically significant timing difference at 1% level)
   // This is a strong requirement for constant-time code
   BOOST_CHECK_MESSAGE(p_value > 0.01,
      "ECDH timing test FAILED: p-value = " << p_value <<
      " (statistically significant timing difference detected)" <<
      " Mean A: " << mean_a << " ns, Mean B: " << mean_b << " ns" <<
      " t-stat: " << t_stat << ", p-value: " << p_value);
}
