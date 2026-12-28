// dudect-style timing tests for PQ primitives (ML-DSA, ML-KEM, Hybrid)
// Runs interleaved iterations with Welch's t-test to verify constant-time behavior.
// Proper dudect methodology: alternate between the two functions to cancel system noise.

#include <boost/test/unit_test.hpp>

#include <fc/crypto/mldsa.hpp>
#include <fc/crypto/mlkem.hpp>
#include <fc/crypto/hybrid.hpp>

#include <vector>
#include <chrono>
#include <cmath>
#include <numeric>
#include <iostream>
#include <array>
#include <cstdlib>
#include <string>

using namespace std::chrono;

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

static double welch_p_value(const std::vector<double>& a, const std::vector<double>& b) {
    size_t n = a.size();
    double mean_a = 0, mean_b = 0;
    for (double t : a) mean_a += t;
    for (double t : b) mean_b += t;
    mean_a /= a.size();
    mean_b /= b.size();

    double var_a = 0, var_b = 0;
    for (double t : a) var_a += (t - mean_a) * (t - mean_a);
    for (double t : b) var_b += (t - mean_b) * (t - mean_b);
    var_a /= (a.size() - 1);
    var_b /= (b.size() - 1);

    double t_stat = (mean_a - mean_b) / sqrt(var_a/a.size() + var_b/b.size());
    double p_value = 2.0 * (1.0 - 0.5 * (1.0 + erf(fabs(mean_a - mean_b) / sqrt(var_a/a.size() + var_b/b.size()) / sqrt(2.0))));

    return p_value;
}

template<typename FnA, typename FnB>
void run_timing_test(const char* name, FnA&& fn_a, FnB&& fn_b, int iterations = 200000) {
    std::vector<double> times_a;
    std::vector<double> times_b;
    times_a.reserve(iterations);
    times_b.reserve(iterations);

    // Warmup
    for (int i = 0; i < 1000; ++i) {
        fn_a();
        fn_b();
    }

    // Interleaved timing - proper dudect methodology
    // Alternate between fn_a and fn_b to cancel CPU frequency / system noise effects
    for (int i = 0; i < iterations; ++i) {
        auto start = high_resolution_clock::now();
        fn_a();
        auto end = high_resolution_clock::now();
        times_a.push_back(duration_cast<nanoseconds>(end - start).count());

        start = high_resolution_clock::now();
        fn_b();
        end = high_resolution_clock::now();
        times_b.push_back(duration_cast<nanoseconds>(end - start).count());
    }

    double p_value = welch_p_value(times_a, times_b);

    // Accept if p > 0.01 (no statistically significant timing difference at 1% level)
    BOOST_CHECK_MESSAGE(p_value > 0.01,
        name << " timing test FAILED: p-value = " << p_value <<
        " (statistically significant timing difference detected)" <<
        " p-value: " << p_value);
}

// ML-DSA-87 signing timing test
BOOST_AUTO_TEST_CASE( mldsa_sign_timing_constant ) {
    using namespace fc;
    if (!should_run_pq_timing_tests()) {
        BOOST_TEST_MESSAGE("PQ_TIMING_SKIP: mldsa_sign_timing_constant (BTS_RUN_PQ_TIMING_TESTS != 1)");
        if (require_pq_timing_tests()) {
            BOOST_FAIL("PQ timing tests required but BTS_RUN_PQ_TIMING_TESTS != 1");
        }
        return;
    }
    auto sk1 = mldsa87_private_key::generate();
    auto sk2 = mldsa87_private_key::generate();
    std::vector<char> msg(100, 'x');

    run_timing_test("ML-DSA-87 Sign",
        [&]() { sk1.sign( msg ); },
        [&]() { sk2.sign( msg ); },
        1000000);
}

// ML-KEM-1024 encapsulation timing test
BOOST_AUTO_TEST_CASE( mlkem_encaps_timing_constant ) {
    using namespace fc;
    if (!should_run_pq_timing_tests()) {
        BOOST_TEST_MESSAGE("PQ_TIMING_SKIP: mlkem_encaps_timing_constant (BTS_RUN_PQ_TIMING_TESTS != 1)");
        if (require_pq_timing_tests()) {
            BOOST_FAIL("PQ timing tests required but BTS_RUN_PQ_TIMING_TESTS != 1");
        }
        return;
    }
    auto kp1 = mlkem1024_keypair();
    auto kp2 = mlkem1024_keypair();

    run_timing_test("ML-KEM-1024 Encaps",
        [&]() { mlkem1024_encaps(kp1.first); },
        [&]() { mlkem1024_encaps(kp2.first); },
        1000000);
}

// ML-KEM-1024 decapsulation timing test
BOOST_AUTO_TEST_CASE( mlkem_decaps_timing_constant ) {
    using namespace fc;
    if (!should_run_pq_timing_tests()) {
        BOOST_TEST_MESSAGE("PQ_TIMING_SKIP: mlkem_decaps_timing_constant (BTS_RUN_PQ_TIMING_TESTS != 1)");
        if (require_pq_timing_tests()) {
            BOOST_FAIL("PQ timing tests required but BTS_RUN_PQ_TIMING_TESTS != 1");
        }
        return;
    }
    auto kp1 = mlkem1024_keypair();
    auto kp2 = mlkem1024_keypair();
    auto ek1 = kp1.first;
    auto ek2 = kp2.first;
    std::vector<char> ct1(ML_KEM_1024_CIPHERTEXT_SIZE, 'x');
    std::vector<char> ct2(ML_KEM_1024_CIPHERTEXT_SIZE, 'y');

    run_timing_test("ML-KEM-1024 Decaps",
        [&]() { mlkem1024_decaps(kp1.second, ct1); },
        [&]() { mlkem1024_decaps(kp2.second, ct2); },
        1000000);
}

// Hybrid SP 800-56C combiner timing test
BOOST_AUTO_TEST_CASE( hybrid_combiner_timing_constant ) {
    using namespace fc;
    if (!should_run_pq_timing_tests()) {
        BOOST_TEST_MESSAGE("PQ_TIMING_SKIP: hybrid_combiner_timing_constant (BTS_RUN_PQ_TIMING_TESTS != 1)");
        if (require_pq_timing_tests()) {
            BOOST_FAIL("PQ timing tests required but BTS_RUN_PQ_TIMING_TESTS != 1");
        }
        return;
    }
    std::vector<char> classical1(32, 'a'), classical2(32, 'b');
    std::vector<char> pq1(32, 'c'), pq2(32, 'd');
    std::vector<char> context1(16, 'i'), context2(16, 'j');
    std::vector<char> party_u1(32, 'u'), party_v1(32, 'v');
    std::vector<char> party_u2(32, 'x'), party_v2(32, 'y');

    run_timing_test("Hybrid Combiner",
        [&]() { hybrid_sp800_56c_combine(classical1, pq1, context1, party_u1, party_v1, 48); },
        [&]() { hybrid_sp800_56c_combine(classical2, pq2, context2, party_u2, party_v2, 48); },
        1000000);
}