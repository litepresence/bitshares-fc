#pragma once
#include <fc/crypto/mldsa.hpp>
#include <fc/crypto/hybrid.hpp>
#include <fc/exception/exception.hpp>
#include <cstdint>
#include <vector>
#include <string>
#include <map>
#include <functional>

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
   //   - When dual verification is required but not available: verification fails closed (false).
   //   - When dual verification is not required: primary backend returned true.
   bool verified() const {
      if (dual_verification_required()) {
         return available && primary && secondary;
      }
      return primary;
   }
};

// Counter for verification disagreements (telemetry).
extern uint64_t pq_verifier_disagreement_count;

// True when both backends are compiled and available.
bool dual_verification_available();

// Test-only override for dual_verification_available(). Compiled only when
// FC_PQ_REQUIRE_DUAL_VERIFIER is set; null unless a unit test assigns it.
// Production never assigns it, so the gate still fails closed.
#if defined(FC_PQ_REQUIRE_DUAL_VERIFIER)
extern bool ( *pq_dual_verification_available_test_hook )();
#endif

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

//------------------------------------------------------------------------------
// GOV-14: PQ signature codec registry
//
// A single source of truth for PQ signature sizes and verification entry
// points. All PQ signature verification in the consensus path routes through
// this registry instead of hand-rolled switch statements, preventing size-table
// drift between the codec registry and the verification path.
//
// A codec entry maps a PQ signature tag to:
//   - expected signature size (for cheap rejection before expensive verify)
//   - verify_leg function (verifies the PQ leg of a signature)
//------------------------------------------------------------------------------

// A single PQ signature codec entry.
struct pq_signature_codec {
   uint8_t  tag;                           // PQ signature tag (0=ML-DSA-87, 3=Hybrid, etc.)
   size_t   signature_size;                // Expected signature byte size
   // Verify a PQ signature leg. Returns true if the signature leg is valid.
   //   pk_data   - raw public key bytes
   //   message   - the message digest to verify against
   //   signature - raw signature bytes (for hybrid, the full hybrid envelope)
   bool (*verify_leg)( const std::vector<char>& pk_data,
                       const std::vector<char>& message,
                       const std::vector<char>& signature );
};

// Registry of PQ signature codecs. Single source of truth for PQ signature
// sizes and verification functions.
class pq_codec_registry {
   public:
      // Return the full registry (tag -> codec).
      static const std::map<uint8_t, pq_signature_codec>& registry();

      // Look up a codec by tag. Throws fc::exception if tag is not registered.
      static const pq_signature_codec& lookup( uint8_t tag );

      // Verify a PQ signature leg using the codec registered for the given tag.
      // Returns false if the tag is not registered or verification fails.
      static bool verify_leg( uint8_t tag,
                              const std::vector<char>& pk_data,
                              const std::vector<char>& message,
                              const std::vector<char>& signature );
};

// Compile-time codec table. Defined in fc/crypto/pq_verifier.cpp. Used for
// static_assert checks within that translation unit (GOV-14) and to build the
// runtime registry. This is the single source of truth for PQ signature sizes.
extern const pq_signature_codec pq_codec_table[];
extern const size_t pq_codec_table_size;

} // namespace fc
