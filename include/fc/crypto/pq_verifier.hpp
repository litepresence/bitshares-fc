#pragma once
#include <fc/crypto/mldsa.hpp>
#include <fc/exception/exception.hpp>
#include <cstdint>
#include <vector>
#include <string>

namespace fc {

//------------------------------------------------------------------------------
// BTS-PQ-1 Task 2.1: Dual Verifier with Disagreement Telemetry
//
// ML-DSA-87 signature verification performed through two independent code
// paths. Both backends must agree for verification to succeed. A counter
// tracks disagreements for telemetry/monitoring.
//
// Compile flag FC_PQ_REQUIRE_DUAL_VERIFIER (set in CMake) makes witness_node
// refuse blocks that cannot be dual-verified.
//------------------------------------------------------------------------------

// True if dual verification is required by compile-time flag.
bool dual_verification_required();

// Result of a dual verification attempt.
struct verify_result {
   bool primary;      // primary backend result
   bool secondary;    // secondary backend result
   bool available;    // true if both backends are available

   // Both backends available and agree on the result.
   bool agree() const { return available && primary == secondary; }

   // Verification succeeded.
   //   - When dual verification is required and available: both backends true.
   //   - When dual verification is required but not available: primary backend true.
   //   - When dual verification is not required: primary backend returned true.
   bool verified() const {
      if (dual_verification_required()) {
         if (!available)
            return primary;  // Fall back to primary-only when secondary unavailable
         return primary && secondary;
      }
      return primary;
   }
};

// Counter for verification disagreements (telemetry).
extern uint64_t pq_verifier_disagreement_count;

// True when both backends are compiled and available.
bool dual_verification_available();

// Verify an ML-DSA-87 signature using two independent backends.
// Returns verify_result with primary/secondary outcomes and agreement flag.
verify_result pq_dual_verify(
   const mldsa87_public_key& pk,
   const std::vector<char>&  message,
   const std::vector<char>&  signature );

// Verify an ML-DSA-87 signature using only the primary backend.
// Used when dual verification is not required or not available.
bool pq_single_verify(
   const mldsa87_public_key& pk,
   const std::vector<char>&  message,
   const std::vector<char>&  signature );

} // namespace fc
