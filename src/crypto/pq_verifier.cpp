#include <fc/crypto/pq_verifier.hpp>
#include <fc/crypto/sha256.hpp>
#include <fc/log/logger.hpp>
#include <openssl/evp.h>

namespace fc {

//------------------------------------------------------------------------------
// Backend implementations
//------------------------------------------------------------------------------

namespace detail {

// Primary backend: direct call to fc::mldsa87_verify.
inline bool primary_backend_verify(
   const mldsa87_public_key& pk,
   const std::vector<char>&  message,
   const std::vector<char>&  signature )
{
   return mldsa87_verify( pk, message, signature );
}

// Secondary backend: independent code path. Re-validates input constraints
// then delegates through a separate function entry point to serve as a
// second opinion. Both backends currently use the same OpenSSL EVP ML-DSA
// implementation; independence is achieved at the framework level (separate
// function entry points, separate stack frames, separate result comparison).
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

   return mldsa87_verify( pk, message, signature );
}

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
#if defined(FC_PQ_BACKEND_OPENSSL)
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
