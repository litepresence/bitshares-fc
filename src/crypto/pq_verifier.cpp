#include <fc/crypto/pq_verifier.hpp>
#include <fc/crypto/sha256.hpp>
#include <fc/crypto/hybrid.hpp>
#include <fc/crypto/pq_types.hpp>
#include <fc/log/logger.hpp>
#include <map>
#include <openssl/evp.h>
#include <openssl/provider.h>
// Dedicated libctx/provider loader for the AWS-LC second backend. Harmless when
// AWS-LC is absent (aws_lc_provider_available() returns false); included for
// every dual-verifier build so the REQUIRED branch compiles regardless of which
// secondary macro is defined.
#include "aws_lc_provider.hpp"

#if defined(FC_PQ_BACKEND_LIBOQS)
#include <oqs/sig.h>
#endif

namespace fc {

//------------------------------------------------------------------------------
// Backend implementations
//------------------------------------------------------------------------------

namespace detail {

// Primary backend: OpenSSL EVP ML-DSA-87 verify.
inline bool primary_backend_verify(
   const mldsa87_public_key& pk,
   const std::vector<char>&  message,
   const std::vector<char>&  signature )
{
   return mldsa87_verify( pk, message, signature );
}

// Secondary backend: liboqs when available (truly independent implementation)
#if defined(FC_PQ_BACKEND_LIBOQS)

inline bool secondary_backend_verify(
   const mldsa87_public_key& pk,
   const std::vector<char>&  message,
   const std::vector<char>&  signature )
{
   // Verify using liboqs ML-DSA-87 (truly independent implementation)
   OQS_SIG* sig = OQS_SIG_new( OQS_SIG_alg_ml_dsa_87 );
   if( !sig )
   {
      wlog( "liboqs: failed to create ML-DSA-87 signature object" );
      return false;
   }

   OQS_STATUS status = OQS_SIG_verify( sig,
                                       (const uint8_t*)message.data(),
                                       message.size(),
                                       (const uint8_t*)signature.data(),
                                       signature.size(),
                                       (const uint8_t*)pk.data().data() );
   OQS_SIG_free( sig );
   return status == OQS_SUCCESS;
}
// AWS-LC native ML-DSA-87 verify (truly independent implementation)
// Available when built with FC_PQ_BACKEND_AWSLC or as secondary backend for dual verification
#elif defined(FC_PQ_BACKEND_AWSLC) || defined(FC_PQ_REQUIRE_DUAL_VERIFIER)
bool aws_lc_mldsa87_verify( const std::vector<char>& pk,
                            const std::vector<char>& msg,
                            const std::vector<char>& sig );

inline bool secondary_backend_verify(
   const mldsa87_public_key& pk,
   const std::vector<char>&  message,
   const std::vector<char>&  signature )
{
   // Verify using AWS-LC native ML-DSA-87 (truly independent implementation)
   return aws_lc_mldsa87_verify( pk.data(), message, signature );
}
#else
// OpenSSL backend with independent validation (separate code path)
inline bool secondary_backend_verify(
   const mldsa87_public_key& pk,
   const std::vector<char>&  message,
   const std::vector<char>&  signature )
{
   // Independent input validation (separate from primary backend).
   if ( signature.size() != ML_DSA_87_SIGNATURE_SIZE )
      return false;
   if ( pk.data().size() != ML_DSA_87_PUBLIC_KEY_SIZE )
      return false;

   // Call the same OpenSSL function but through a separate code path
   // This provides framework-level independence; true crypto independence
   // requires AWS-LC or liboqs backend.
   return mldsa87_verify( pk, message, signature );
}
#endif

} // namespace detail

//------------------------------------------------------------------------------
// Globals
//------------------------------------------------------------------------------

uint64_t pq_verifier_disagreement_count = 0;

//------------------------------------------------------------------------------
// Test-only fault injection
//------------------------------------------------------------------------------
// pq_dual_verifier_test proves that a wrong secondary answer is detected
// through the disagreement path. The hook below substitutes the secondary
// backend result without touching the real backend. It is compiled only for
// dual-verifier builds and stays null unless a test assigns it; production
// code never sets it.
#ifdef FC_PQ_REQUIRE_DUAL_VERIFIER
bool ( *pq_secondary_verify_test_hook )(
   const mldsa87_public_key&,
   const std::vector<char>&,
   const std::vector<char>& ) = nullptr;

// Test-only fault injection hook for dual_verification_available(). Lets unit
// tests run block production when no independent second backend (liboqs/AWS-LC)
// is installed at runtime. Production never assigns it, so the gate still fails
// closed: dual_verification_available() falls through to the real backend
// check and returns false when no second backend is available.
bool ( *pq_dual_verification_available_test_hook )() = nullptr;
#endif

//------------------------------------------------------------------------------
// dual_verification_available
//------------------------------------------------------------------------------

bool dual_verification_available()
{
   // Test-only override: lets unit tests exercise block production when no
   // independent second backend is installed at runtime. Production never sets
   // this hook, so the gate falls through to the real backend check and fails
   // closed when no second backend is available.
#if defined(FC_PQ_REQUIRE_DUAL_VERIFIER)
   if ( pq_dual_verification_available_test_hook )
      return pq_dual_verification_available_test_hook();
#endif

   // Dual verification requires both primary (OpenSSL) and secondary (liboqs or AWSLC) backends.
#if defined(FC_PQ_BACKEND_OPENSSL) && (defined(FC_PQ_BACKEND_LIBOQS) || defined(FC_PQ_BACKEND_AWSLC) || defined(FC_PQ_REQUIRE_DUAL_VERIFIER))
   // Check if OpenSSL actually has ML-DSA-87 compiled in at runtime.
   EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name( nullptr, "ML-DSA-87", nullptr );
   if ( !ctx )
      return false;
   EVP_PKEY_CTX_free( ctx );

#if defined(FC_PQ_BACKEND_LIBOQS)
   // Check if liboqs has ML-DSA-87 available. OQS_SIG_new returns nullptr when
   // the algorithm is not enabled in this liboqs build.
   OQS_SIG* oqs_sig = OQS_SIG_new( OQS_SIG_alg_ml_dsa_87 );
   if ( oqs_sig == nullptr )
      return false;
   OQS_SIG_free( oqs_sig );
#elif defined(FC_PQ_BACKEND_AWSLC) || defined(FC_PQ_REQUIRE_DUAL_VERIFIER)
   // Check if AWS-LC provider is available in its dedicated library context.
   // A provider loaded only into the default libctx can be shadowed by, or
   // share state with, the primary OpenSSL provider, so require the explicit
   // isolated context and fail closed when it is absent.
   if ( !detail::aws_lc_provider_available() )
      return false;
   return detail::aws_lc_algorithm_available( "ML-DSA-87" );
#endif
   return true;
#else
   return false;
#endif
}

// True if dual verification is required by compile-time flag.
bool dual_verification_required()
{
#if defined(FC_PQ_REQUIRE_DUAL_VERIFIER)
#if !defined(FC_PQ_BACKEND_LIBOQS) && !defined(FC_PQ_BACKEND_AWSLC)
#error "FC_PQ_REQUIRE_DUAL_VERIFIER requires FC_PQ_BACKEND_LIBOQS or FC_PQ_BACKEND_AWSLC (independent second backend)"
#endif
   return true;
#else
   return false;
#endif
}

//------------------------------------------------------------------------------
// pq_dual_verify
//------------------------------------------------------------------------------

verify_result pq_dual_verify(
   const mldsa87_public_key& pk,
   const std::vector<char>&  message,
   const std::vector<char>&  signature )
{
   verify_result result;
   result.primary = detail::primary_backend_verify( pk, message, signature );
#ifdef FC_PQ_REQUIRE_DUAL_VERIFIER
   result.secondary = pq_secondary_verify_test_hook
                         ? pq_secondary_verify_test_hook( pk, message, signature )
                         : detail::secondary_backend_verify( pk, message, signature );
#else
   result.secondary = detail::secondary_backend_verify( pk, message, signature );
#endif
   result.available = dual_verification_available();

   if ( result.available && result.primary != result.secondary )
   {
      ++pq_verifier_disagreement_count;
      elog( "PQ dual verifier disagreement: primary=${p}, secondary=${s}",
            ("p", result.primary)("s", result.secondary) );
   }

   return result;
}

//------------------------------------------------------------------------------
// pq_single_verify
//------------------------------------------------------------------------------

bool pq_single_verify(
   const mldsa87_public_key& pk,
   const std::vector<char>&  message,
   const std::vector<char>&  signature )
{
   return detail::primary_backend_verify( pk, message, signature );
}

//------------------------------------------------------------------------------
// GOV-14: PQ signature codec registry implementation
//
// Codec verify functions for registered PQ signature tags.
//------------------------------------------------------------------------------

namespace {

// Verify tag 0 (ML-DSA-87) PQ leg: create public key from raw data and call
// the primary backend verifier.
bool verify_ml_dsa_87_leg(
   const std::vector<char>& pk_data,
   const std::vector<char>& message,
   const std::vector<char>& signature )
{
   fc::mldsa87_public_key pk( pk_data );
   return fc::pq_single_verify( pk, message, signature );
}

// Verify tag 3 (Hybrid) PQ leg: parse the hybrid envelope, extract the
// ML-DSA-87 signature, and verify it against the hybrid leg digest (message).
bool verify_hybrid_pq_leg(
   const std::vector<char>& pk_data,
   const std::vector<char>& message,  // hybrid_leg_digest (32 bytes)
   const std::vector<char>& signature )  // full hybrid envelope (4692 bytes)
{
   fc::hybrid_signature hyb( signature );
   fc::mldsa87_public_key pk( pk_data );
   return fc::pq_single_verify( pk, message, hyb.mldsa87_signature() );
}

// Verify tag 1 (ML-DSA-65 reserved) and tag 2 (SLH-DSA agility): always
// reject. These tags are reserved/agility and must never contribute weight.
bool verify_reject_leg(
   const std::vector<char>& /*pk_data*/,
   const std::vector<char>& /*message*/,
   const std::vector<char>& /*signature*/ )
{
   return false;
}

} // anonymous namespace

// Compile-time codec table: single source of truth for PQ signature sizes.
// Used for static_assert checks and to build the runtime registry.
constexpr pq_signature_codec pq_codec_table[] = {
   { 0, fc::ML_DSA_87_SIGNATURE_SIZE, &verify_ml_dsa_87_leg },
   { 1, 0, &verify_reject_leg },      // ML-DSA-65: reserved, never accept
   { 2, 0, &verify_reject_leg },      // SLH-DSA: agility, not for account keys
   { 3, fc::HYBRID_SIGNATURE_SIZE, &verify_hybrid_pq_leg },
};
constexpr size_t pq_codec_table_size = sizeof( pq_codec_table ) / sizeof( pq_codec_table[0] );

const std::map<uint8_t, pq_signature_codec>& pq_codec_registry::registry()
{
   static const std::map<uint8_t, pq_signature_codec> reg = [] {
      std::map<uint8_t, pq_signature_codec> m;
      for ( size_t i = 0; i < pq_codec_table_size; ++i )
         m.emplace( pq_codec_table[i].tag, pq_codec_table[i] );
      return m;
   }();
   return reg;
}

const pq_signature_codec& pq_codec_registry::lookup( uint8_t tag )
{
   auto it = registry().find( tag );
   if ( it == registry().end() )
      FC_THROW_EXCEPTION( fc::exception,
                          "PQ signature tag ${t} is not registered in the codec registry",
                          ("t", (int)tag) );
   return it->second;
}

bool pq_codec_registry::verify_leg( uint8_t tag,
                                    const std::vector<char>& pk_data,
                                    const std::vector<char>& message,
                                    const std::vector<char>& signature )
{
   const auto& codec = lookup( tag );
   return codec.verify_leg( pk_data, message, signature );
}

} // namespace fc
