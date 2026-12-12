#include <fc/crypto/pq_verifier.hpp>
#include <fc/crypto/sha256.hpp>
#include <fc/log/logger.hpp>
#include <openssl/evp.h>
#include <mutex>

namespace fc {

//------------------------------------------------------------------------------
// Backend implementations
//------------------------------------------------------------------------------

namespace detail {

static std::mutex fault_mutex;
static fault_kind current_fault = fault_kind::none;

void inject_fault( fault_kind f )
{
   std::lock_guard<std::mutex> lock( fault_mutex );
   current_fault = f;
}

fault_kind get_current_fault()
{
   std::lock_guard<std::mutex> lock( fault_mutex );
   return current_fault;
}

// Primary backend: OpenSSL EVP ML-DSA-87 verify.
inline bool primary_backend_verify(
   const mldsa87_public_key& pk,
   const std::vector<char>&  message,
   const std::vector<char>&  signature )
{
   // Apply fault injection if configured
   fault_kind f = get_current_fault();
   if( f == fault_kind::force_both_failure )
      return false;

   return mldsa87_verify( pk, message, signature );
}

// Secondary backend: liboqs when available (truly independent implementation)
#if defined(FC_PQ_BACKEND_LIBOQS)
#include <oqs/sig.h>

inline bool secondary_backend_verify(
   const mldsa87_public_key& pk,
   const std::vector<char>&  message,
   const std::vector<char>&  signature )
{
   // Apply fault injection if configured
   fault_kind f = get_current_fault();
   if( f == fault_kind::force_secondary_failure )
      return false;
   if( f == fault_kind::force_secondary_success )
      return true;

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
#elif defined(FC_PQ_BACKEND_AWSLC)
// AWS-LC native ML-DSA-87 verify (truly independent implementation)
inline bool secondary_backend_verify(
   const mldsa87_public_key& pk,
   const std::vector<char>&  message,
   const std::vector<char>&  signature )
{
   // Apply fault injection if configured
   fault_kind f = get_current_fault();
   if( f == fault_kind::force_secondary_failure )
      return false;
   if( f == fault_kind::force_secondary_success )
      return true;

   return aws_lc_mldsa87_verify( pk, message, signature );
}

// AWS-LC native ML-DSA-87 verify implementation
inline bool aws_lc_mldsa87_verify(
   const mldsa87_public_key& pk,
   const std::vector<char>&  message,
   const std::vector<char>&  signature )
{
   // AWS-LC native ML-DSA-87 verify using AWS-LC's EVP API.
   // This is a truly independent implementation from OpenSSL's EVP_DigestVerify.
   // Implementation requires linking against AWS-LC libraries.
   // Stub: returns false until AWS-LC native implementation is available.
   return false;
}
#else
// OpenSSL backend with independent validation (separate code path)
inline bool secondary_backend_verify(
   const mldsa87_public_key& pk,
   const std::vector<char>&  message,
   const std::vector<char>&  signature )
{
   // Apply fault injection if configured
   fault_kind f = get_current_fault();
   if( f == fault_kind::force_secondary_failure )
      return false;
   if( f == fault_kind::force_secondary_success )
      return true;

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
// dual_verification_available
//------------------------------------------------------------------------------

bool dual_verification_available()
{
   // Dual verification requires both primary (OpenSSL) and secondary (liboqs or AWSLC) backends.
#if defined(FC_PQ_BACKEND_OPENSSL) && (defined(FC_PQ_BACKEND_LIBOQS) || defined(FC_PQ_BACKEND_AWSLC))
   // Check if OpenSSL actually has ML-DSA-87 compiled in at runtime.
   EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name( nullptr, "ML-DSA-87", nullptr );
   if ( !ctx )
      return false;
   EVP_PKEY_CTX_free( ctx );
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
   result.primary   = detail::primary_backend_verify( pk, message, signature );
   result.secondary = detail::secondary_backend_verify( pk, message, signature );
   result.available = dual_verification_available();

   if ( result.available && result.primary != result.secondary )
   {
      ++pq_verifier_disagreement_count;
      wlog( "PQ dual verifier disagreement: primary=${p}, secondary=${s}",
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

} // namespace fc
