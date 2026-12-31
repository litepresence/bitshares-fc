// Fixed-vs-random dudect timing tests for PQ primitives
// (ML-DSA-87 sign, ML-KEM-1024 encaps/decaps, hybrid SP 800-56C combiner).
//
// Earlier versions compared two random keys, which cancels secret-dependent
// signal. This version follows the dudect methodology: one fixed operand class
// vs a class of independently random operands, shuffled/interleaved, with
// warmup, tail cropping, and a Welch t-test. See dudect_harness.hpp.

#include <boost/test/unit_test.hpp>

#include <fc/crypto/mldsa.hpp>
#include <fc/crypto/mlkem.hpp>
#include <fc/crypto/hybrid.hpp>

#include "dudect_harness.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

using namespace fc;
using namespace dudect_pq;

namespace {

constexpr size_t RANDOM_POOL_SIZE = 32;

std::vector<char> make_bytes( uint64_t& rng, size_t n, unsigned char tag )
{
   std::vector<char> out( n );
   for ( size_t i = 0; i < n; ++i )
      out[i] = static_cast<char>( tag ^ static_cast<unsigned char>( splitmix64( rng ) ) );
   return out;
}

} // namespace

BOOST_AUTO_TEST_CASE( mldsa_sign_timing_constant )
{
   if ( timing_skip( "mldsa_sign_timing_constant" ) )
      return;

   std::vector<char> message( 100, 'x' );
   const mldsa87_private_key fixed_key = mldsa87_private_key::generate();
   // Equal-footprint fixed and random key pools so prepare() reads the same
   // amount of key material in both dudect classes.
   std::vector<mldsa87_private_key> fixed_keys;
   fixed_keys.reserve( RANDOM_POOL_SIZE );
   for ( size_t i = 0; i < RANDOM_POOL_SIZE; ++i )
      fixed_keys.push_back( fixed_key );
   std::vector<mldsa87_private_key> random_keys;
   random_keys.reserve( RANDOM_POOL_SIZE );
   for ( size_t i = 0; i < RANDOM_POOL_SIZE; ++i )
      random_keys.push_back( mldsa87_private_key::generate() );
   std::array<const std::vector<mldsa87_private_key>*, 2> pools{
       &fixed_keys, &random_keys };

   uint64_t rng = 0x1111222233334444ULL;
   mldsa87_private_key scratch = fixed_key;
   const size_t samples = timing_samples( 20000 );
   const timing_result result = measure_prepared(
       "ML-DSA-87 Sign", samples,
       [&]( bool fixed ) -> mldsa87_private_key* {
          const size_t idx = static_cast<size_t>(
              splitmix64( rng ) % RANDOM_POOL_SIZE );
          const auto& src = ( *pools[static_cast<size_t>( !fixed )] )[idx];
          scratch = src;
          // Warm the cached EVP_PKEY for the scratch object outside the timer.
          (void)scratch.sign( message );
          return &scratch;
       },
       [&]( mldsa87_private_key* sk, bool ) -> unsigned char {
          const std::vector<char> sig = sk->sign( message );
          return sig.empty() ? 0 : static_cast<unsigned char>( sig[0] );
       } );
   check_constant_time( result );
}

BOOST_AUTO_TEST_CASE( mlkem_encaps_timing_constant )
{
   if ( timing_skip( "mlkem_encaps_timing_constant" ) )
      return;

   const auto fixed_kp = mlkem1024_keypair();
   const mlkem_encapsulation_key fixed_ek = fixed_kp.first;
   // Equal-footprint fixed and random encapsulation-key pools.
   std::vector<mlkem_encapsulation_key> fixed_eks;
   fixed_eks.reserve( RANDOM_POOL_SIZE );
   for ( size_t i = 0; i < RANDOM_POOL_SIZE; ++i )
      fixed_eks.push_back( fixed_ek );
   std::vector<mlkem_encapsulation_key> random_eks;
   random_eks.reserve( RANDOM_POOL_SIZE );
   std::vector<std::pair<mlkem_encapsulation_key, mlkem_decapsulation_key>> keep_alive;
   keep_alive.reserve( RANDOM_POOL_SIZE );
   for ( size_t i = 0; i < RANDOM_POOL_SIZE; ++i )
   {
      keep_alive.push_back( mlkem1024_keypair() );
      random_eks.push_back( keep_alive.back().first );
   }
   std::array<const std::vector<mlkem_encapsulation_key>*, 2> pools{
       &fixed_eks, &random_eks };

   uint64_t rng = 0x5555666677778888ULL;
   mlkem_encapsulation_key scratch;
   const size_t samples = timing_samples( 30000 );
   const timing_result result = measure_prepared(
       "ML-KEM-1024 Encaps", samples,
       [&]( bool fixed ) -> mlkem_encapsulation_key* {
          const size_t idx = static_cast<size_t>(
              splitmix64( rng ) % RANDOM_POOL_SIZE );
          const auto& src = ( *pools[static_cast<size_t>( !fixed )] )[idx];
          scratch = src;
          // Warm the cached EVP_PKEY/EVP_PKEY_CTX outside the timer so the
          // timed call uses identical memory and cache state in both classes.
          (void)mlkem1024_encaps( scratch );
          return &scratch;
       },
       [&]( mlkem_encapsulation_key* ek, bool ) -> unsigned char {
          const auto enc = mlkem1024_encaps( *ek );
          return enc.ciphertext.empty() ? 0
                                        : static_cast<unsigned char>( enc.ciphertext[0] );
       } );
   check_constant_time( result );
}

BOOST_AUTO_TEST_CASE( mlkem_decaps_timing_constant )
{
   if ( timing_skip( "mlkem_decaps_timing_constant" ) )
      return;

   struct decaps_case
   {
      mlkem_decapsulation_key dk;
      std::vector<char>       ciphertext;
   };

   auto fixed_kp = mlkem1024_keypair();
   auto fixed_enc = mlkem1024_encaps( fixed_kp.first );
   const decaps_case fixed_case{ std::move( fixed_kp.second ),
                                 std::move( fixed_enc.ciphertext ) };

   // Equal-footprint fixed and random decapsulation-case pools.
   std::vector<decaps_case> fixed_cases;
   fixed_cases.reserve( RANDOM_POOL_SIZE );
   for ( size_t i = 0; i < RANDOM_POOL_SIZE; ++i )
      fixed_cases.push_back( fixed_case );
   std::vector<decaps_case> random_cases;
   random_cases.reserve( RANDOM_POOL_SIZE );
   for ( size_t i = 0; i < RANDOM_POOL_SIZE; ++i )
   {
      auto kp = mlkem1024_keypair();
      auto enc = mlkem1024_encaps( kp.first );
      random_cases.push_back( decaps_case{ std::move( kp.second ),
                                           std::move( enc.ciphertext ) } );
   }
   std::array<const std::vector<decaps_case>*, 2> pools{
       &fixed_cases, &random_cases };

   uint64_t rng = 0x9999AAAABBBBCCCCULL;
   mlkem_decapsulation_key scratch_dk = fixed_case.dk;
   std::vector<char> scratch_ct = fixed_case.ciphertext;
   const size_t samples = timing_samples( 30000 );
   const timing_result result = measure_prepared(
       "ML-KEM-1024 Decaps", samples,
       [&]( bool fixed ) -> int {
          const size_t idx = static_cast<size_t>(
              splitmix64( rng ) % RANDOM_POOL_SIZE );
          const decaps_case& c = ( *pools[static_cast<size_t>( !fixed )] )[idx];
          scratch_dk = c.dk;
          scratch_ct = c.ciphertext;
          // Warm the cached EVP_PKEY/EVP_PKEY_CTX outside the timer.
          (void)mlkem1024_decaps( scratch_dk, scratch_ct );
          return 0;
       },
       [&]( int&, bool ) -> unsigned char {
          const auto ss = mlkem1024_decaps( scratch_dk, scratch_ct );
          return static_cast<unsigned char>( ss[0] );
       } );
   check_constant_time( result );
}

BOOST_AUTO_TEST_CASE( hybrid_combiner_timing_constant )
{
   if ( timing_skip( "hybrid_combiner_timing_constant" ) )
      return;

   struct hybrid_case
   {
      std::vector<char> classical;
      std::vector<char> pq;
      std::vector<char> context;
      std::vector<char> party_u;
      std::vector<char> party_v;
   };

   const hybrid_case fixed_case{
       std::vector<char>( 32, 'a' ), std::vector<char>( 32, 'c' ),
       std::vector<char>( 16, 'i' ), std::vector<char>( 32, 'u' ),
       std::vector<char>( 32, 'v' ) };

   uint64_t material_rng = 0xDEADBEEFCAFEBABEULL;
   constexpr size_t RANDOM_HYBRID_CASES = 128;
   std::vector<hybrid_case> random_cases;
   random_cases.reserve( RANDOM_HYBRID_CASES );
   for ( size_t i = 0; i < RANDOM_HYBRID_CASES; ++i )
   {
      random_cases.push_back( hybrid_case{
          make_bytes( material_rng, 32, 0x11 ), make_bytes( material_rng, 32, 0x22 ),
          make_bytes( material_rng, 16, 0x33 ), make_bytes( material_rng, 32, 0x44 ),
          make_bytes( material_rng, 32, 0x55 ) } );
   }

   // Build a fixed pool of the same size and layout as the random pool.
   // Both classes then select a uniformly random slot and copy the same
   // number of bytes from the same cache footprint inside prepare(). A
   // single fixed case would keep only ~5 vectors hot in L1 while the
   // random class cycles through 128 cases, biasing the timed op's cache
   // state by class even though the timed inputs live in scratch buffers.
   std::vector<hybrid_case> fixed_cases;
   fixed_cases.reserve( RANDOM_HYBRID_CASES );
   for ( size_t i = 0; i < RANDOM_HYBRID_CASES; ++i )
      fixed_cases.push_back( fixed_case );

   std::array<const std::vector<hybrid_case>*, 2> pools{
       &fixed_cases, &random_cases };

   uint64_t rng = 0x0F0E0D0C0B0A0908ULL;
   std::vector<char> scratch_classical( 32 );
   std::vector<char> scratch_pq( 32 );
   std::vector<char> scratch_context( 16 );
   std::vector<char> scratch_party_u( 32 );
   std::vector<char> scratch_party_v( 32 );
   const size_t samples = timing_samples( 100000 );
   const timing_result result = measure_prepared(
       "Hybrid SP 800-56C Combiner", samples,
       [&]( bool fixed ) -> int {
          const size_t idx =
              static_cast<size_t>( splitmix64( rng ) % RANDOM_HYBRID_CASES );
          const hybrid_case& c = ( *pools[static_cast<size_t>( !fixed )] )[idx];
          // Copy into one reused set of buffers before the timer so both
          // classes hit the same cache lines during the combiner.
          std::copy( c.classical.begin(), c.classical.end(), scratch_classical.begin() );
          std::copy( c.pq.begin(), c.pq.end(), scratch_pq.begin() );
          std::copy( c.context.begin(), c.context.end(), scratch_context.begin() );
          std::copy( c.party_u.begin(), c.party_u.end(), scratch_party_u.begin() );
          std::copy( c.party_v.begin(), c.party_v.end(), scratch_party_v.begin() );
          return 0;
       },
       [&]( int&, bool ) -> unsigned char {
          const std::vector<char> out = hybrid_sp800_56c_combine(
              scratch_classical, scratch_pq, scratch_context,
              scratch_party_u, scratch_party_v, 48 );
          return out.empty() ? 0 : static_cast<unsigned char>( out[0] );
       } );
   check_constant_time( result );
}
