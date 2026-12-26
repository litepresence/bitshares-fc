#pragma once
// Shared fixed-vs-random dudect harness for PQ timing tests.
//
// Methodology (dudect, Reparaz et al.):
//   1. Two input classes: fixed operand vs independently random operands.
//   2. Class labels are balanced and shuffled, so execution order is
//      interleaved and system drift cancels.
//   3. Warmup runs both classes before recording.
//   4. The top and bottom 5% of each class are cropped to remove preemption
//      and interrupt outliers.
//   5. Welch two-sample t-test is computed on the trimmed samples and the
//      test fails when |t| >= 4.5 (dudect's standard leak threshold; this
//      corresponds to p ~ 7e-6 two-tailed).
//
// Timing tests are nightly-only per side-channel-timing-audit Rule 5.
// BTS_RUN_PQ_TIMING_TESTS=1 enables them.
// BTS_RUN_PQ_TIMING_TESTS=require fails loudly when timing is skipped.
// BTS_PQ_TIMING_SAMPLES overrides the per-case sample count (positive int).

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace dudect_pq {

inline bool should_run_timing_tests()
{
   const char* env = std::getenv( "BTS_RUN_PQ_TIMING_TESTS" );
   return env && std::string( env ) == "1";
}

inline bool require_timing_tests()
{
   const char* env = std::getenv( "BTS_RUN_PQ_TIMING_TESTS" );
   return env && std::string( env ) == "require";
}

// Returns true when the test should skip. Handles loud skip/require policy.
inline bool timing_skip( const char* name )
{
   if ( should_run_timing_tests() )
      return false;
   BOOST_TEST_MESSAGE( "PQ_TIMING_SKIP: " << name
                       << " (BTS_RUN_PQ_TIMING_TESTS != 1)" );
   if ( require_timing_tests() )
      BOOST_FAIL( "PQ timing tests required but BTS_RUN_PQ_TIMING_TESTS != 1" );
   return true;
}

inline size_t timing_samples( size_t fallback )
{
   const char* env = std::getenv( "BTS_PQ_TIMING_SAMPLES" );
   if ( !env || !*env )
      return fallback;
   char* end = nullptr;
   unsigned long long v = std::strtoull( env, &end, 10 );
   if ( end == env || *end != '\0' || v < 100 )
      return fallback;
   return static_cast<size_t>( v );
}

inline uint64_t splitmix64( uint64_t& state )
{
   uint64_t z = ( state += 0x9E3779B97F4A7C15ULL );
   z = ( z ^ ( z >> 30 ) ) * 0xBF58476D1CE4E5B9ULL;
   z = ( z ^ ( z >> 27 ) ) * 0x94D049BB133111EBULL;
   return z ^ ( z >> 31 );
}

struct timing_result
{
   std::string name;
   size_t      requested = 0;
   size_t      samples_fixed = 0;
   size_t      samples_random = 0;
   size_t      cropped_each_tail = 0;
   double      mean_fixed_ns = 0;
   double      mean_random_ns = 0;
   double      var_fixed_ns2 = 0;
   double      var_random_ns2 = 0;
   double      t_stat = 0;
   double      p_value = 1;
};

inline double welch_t( double mean_a, double var_a, size_t n_a,
                       double mean_b, double var_b, size_t n_b )
{
   const double denom = std::sqrt( var_a / static_cast<double>( n_a )
                                   + var_b / static_cast<double>( n_b ) );
   if ( denom == 0.0 )
      return mean_a == mean_b ? 0.0 : ( mean_a > mean_b ? 1e30 : -1e30 );
   return ( mean_a - mean_b ) / denom;
}

inline void trim_stats( std::vector<double>& v, size_t crop_each_tail,
                        double& mean, double& var )
{
   std::sort( v.begin(), v.end() );
   const size_t n = v.size();
   const size_t lo = std::min( crop_each_tail, n / 4 );
   const size_t hi = n - lo;
   const size_t m = hi - lo;
   double sum = 0;
   for ( size_t i = lo; i < hi; ++i )
      sum += v[i];
   mean = sum / static_cast<double>( m );
   double ss = 0;
   for ( size_t i = lo; i < hi; ++i )
   {
      const double d = v[i] - mean;
      ss += d * d;
   }
   var = m > 1 ? ss / static_cast<double>( m - 1 ) : 0.0;
   // Store trimmed range back so callers can see sample counts.
   std::vector<double> trimmed( v.begin() + lo, v.begin() + hi );
   v.swap( trimmed );
}

// op(bool fixed_class) performs one operation and returns a byte derived from
// the result so the compiler cannot elide the work.
// op(State&, bool fixed_class) performs one operation and returns a byte
// derived from the result so the compiler cannot elide the work.
//
// prepare(bool fixed_class) runs before the clock starts and returns the
// operand state for this iteration. Put operand selection/copying there so
// both classes execute the timed operation on data in the same memory region
// (removing cache-layout bias between a hot fixed key and a random key pool).
// Both classes must also use equal-footprint pools (same number of slots and
// bytes accessed by prepare): a single fixed case vs a large random pool
// leaves different cache state when the timed region starts and produces
// spurious fixed-vs-random differences.
template <typename Prepare, typename Op>
timing_result measure_prepared( const char* name, size_t iterations,
                                Prepare&& prepare, Op&& op,
                                uint64_t seed = 0x4455444543543230ULL )
{
   const size_t warmup = std::max<size_t>( 100, std::min<size_t>( iterations / 20, 2000 ) );
   volatile unsigned char sink = 0;
   for ( size_t i = 0; i < warmup; ++i )
   {
      for ( int c = 0; c < 2; ++c )
      {
         const bool fixed = c == 0;
         auto state = prepare( fixed );
         sink ^= op( state, fixed );
      }
   }

   // Balanced, shuffled class schedule: half fixed, half random.
   std::vector<unsigned char> is_fixed( iterations );
   const size_t half = iterations / 2;
   for ( size_t i = 0; i < half; ++i )
   {
      is_fixed[i] = 1;
      is_fixed[i + half] = 0;
   }
   if ( iterations % 2 )
      is_fixed.back() = static_cast<unsigned char>( splitmix64( seed ) & 1 );
   uint64_t rng = seed ^ 0xA5A5A5A5A5A5A5A5ULL;
   for ( size_t i = iterations; i > 1; --i )
   {
      const size_t j = static_cast<size_t>( splitmix64( rng ) % i );
      std::swap( is_fixed[i - 1], is_fixed[j] );
   }

   using clock = std::chrono::steady_clock;
   std::vector<double> times_fixed;
   std::vector<double> times_random;
   times_fixed.reserve( half + 1 );
   times_random.reserve( half + 1 );

   for ( size_t i = 0; i < iterations; ++i )
   {
      const bool fixed = is_fixed[i] != 0;
      auto state = prepare( fixed );
      const auto start = clock::now();
      const unsigned char out = op( state, fixed );
      const auto end = clock::now();
      sink ^= out;
      const double ns = static_cast<double>(
          std::chrono::duration_cast<std::chrono::nanoseconds>( end - start ).count() );
      if ( fixed )
         times_fixed.push_back( ns );
      else
         times_random.push_back( ns );
   }

   const size_t crop = std::min( times_fixed.size(), times_random.size() ) * 5 / 100;
   timing_result r;
   r.name = name;
   r.requested = iterations;
   r.cropped_each_tail = crop;
   trim_stats( times_fixed, crop, r.mean_fixed_ns, r.var_fixed_ns2 );
   trim_stats( times_random, crop, r.mean_random_ns, r.var_random_ns2 );
   // The trimmed vectors retain the post-crop samples.
   r.samples_fixed = times_fixed.size();
   r.samples_random = times_random.size();
   r.t_stat = welch_t( r.mean_fixed_ns, r.var_fixed_ns2, r.samples_fixed,
                       r.mean_random_ns, r.var_random_ns2, r.samples_random );
   r.p_value = std::erfc( std::fabs( r.t_stat ) / std::sqrt( 2.0 ) );
   (void)sink;
   return r;
}

template <typename Fn>
timing_result measure( const char* name, size_t iterations, Fn&& op,
                       uint64_t seed = 0x4455444543543230ULL )
{
   return measure_prepared(
       name, iterations,
       []( bool ) { return 0; },
       [&]( int&, bool fixed ) -> unsigned char { return op( fixed ); },
       seed );
}

inline void check_constant_time( const timing_result& r )
{
   BOOST_TEST_MESSAGE( "PQ_TIMING_RESULT name=" << r.name
                       << " samples_fixed=" << r.samples_fixed
                       << " samples_random=" << r.samples_random
                       << " cropped_each_tail=" << r.cropped_each_tail
                       << " mean_fixed_ns=" << r.mean_fixed_ns
                       << " mean_random_ns=" << r.mean_random_ns
                       << " var_fixed_ns2=" << r.var_fixed_ns2
                       << " var_random_ns2=" << r.var_random_ns2
                       << " t_stat=" << r.t_stat
                       << " p_value=" << r.p_value
                       << " threshold_abs_t=4.5" );
   std::cout << "PQ_TIMING_RESULT name=" << r.name
             << " samples_fixed=" << r.samples_fixed
             << " samples_random=" << r.samples_random
             << " cropped_each_tail=" << r.cropped_each_tail
             << " mean_fixed_ns=" << r.mean_fixed_ns
             << " mean_random_ns=" << r.mean_random_ns
             << " t_stat=" << r.t_stat
             << " p_value=" << r.p_value
             << std::endl;
   BOOST_CHECK_MESSAGE( std::fabs( r.t_stat ) < 4.5 && r.p_value > 1e-5,
       r.name << " timing test FAILED: fixed-vs-random |t|=" << std::fabs( r.t_stat )
              << " p=" << r.p_value
              << " (leak threshold |t| >= 4.5)" );
}

} // namespace dudect_pq
