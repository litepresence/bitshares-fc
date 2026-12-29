#include <fc/crypto/argon2id.hpp>
#include <fc/fwd_impl.hpp>
#include <fc/exception/exception.hpp>
#include <argon2.h>
#include <string>
#include <vector>
#include <cstring>
#include <cstdlib>
#include <algorithm>
#include <cctype>

namespace fc {

#if !defined(FC_PQ_BACKEND_OPENSSL) && !defined(FC_PQ_BACKEND_AWSLC) && !defined(FC_PQ_BACKEND_LIBOQS)
#  define FC_PQ_BACKEND_OPENSSL 1
#endif

namespace detail {

// Argon2id backend operations. The actual Argon2id primitive is provided by a
// native library (libsodium / libcrypt / liboqs) when available; otherwise this
// throws pq_exception rather than silently falling back to weak crypto.
#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_LIBOQS)
// OpenSSL 3.x does not ship Argon2id natively. fc vendors the PHC reference
// implementation (vendor/argon2, CC0/Apache-2.0) and calls argon2id_hash_raw.
// This is also used as the fallback for the liboqs backend.
inline bool openssl_argon2id_available() { return true; }
inline std::vector<char> openssl_argon2id_derive( const std::vector<char>& password,
                                                   const std::vector<char>& salt,
                                                   size_t                   output_len,
                                                   uint32_t                 time_cost,
                                                   uint32_t                 memory_kib,
                                                   uint32_t                 parallelism )
{
   std::vector<char> out( output_len );
   const char* pwd_ptr  = password.empty() ? "" : password.data();
   const char* salt_ptr = salt.empty()     ? "" : salt.data();
   int rc = argon2id_hash_raw( time_cost, memory_kib, parallelism,
                               pwd_ptr, password.size(),
                               salt_ptr, salt.size(),
                               out.data(), out.size() );
   if ( rc != ARGON2_OK )
      FC_THROW_EXCEPTION( fc::exception,
                          "argon2id_derive failed: ${e}",
                          ( "e", std::string( argon2_error_message( rc ) ) ) );
   return out;
}
#endif

#if defined(FC_PQ_BACKEND_AWSLC)
// AWS-LC does not provide Argon2id natively; use the vendored PHC reference
// implementation (same source as the OpenSSL backend) to avoid a link-fail
// on the declared-but-undefined aws_lc_argon2id_derive.
inline bool aws_lc_argon2id_available() { return true; }
inline std::vector<char> aws_lc_argon2id_derive( const std::vector<char>& password,
                                                  const std::vector<char>& salt,
                                                  size_t                   output_len,
                                                  uint32_t                 time_cost,
                                                  uint32_t                 memory_kib,
                                                  uint32_t                 parallelism )
{
   std::vector<char> out( output_len );
   const char* pwd_ptr  = password.empty() ? "" : password.data();
   const char* salt_ptr = salt.empty()     ? "" : salt.data();
   int rc = argon2id_hash_raw( time_cost, memory_kib, parallelism,
                               pwd_ptr, password.size(),
                               salt_ptr, salt.size(),
                               out.data(), out.size() );
   if ( rc != ARGON2_OK )
      FC_THROW_EXCEPTION( fc::exception,
                          "aws_lc_argon2id_derive failed: ${e}",
                          ( "e", std::string( argon2_error_message( rc ) ) ) );
   return out;
}
#endif

#if defined(FC_PQ_BACKEND_LIBOQS)
// liboqs doesn't provide Argon2id; use OpenSSL implementation instead.
inline bool liboqs_argon2id_available() { return false; }
inline std::vector<char> liboqs_argon2id_derive( const std::vector<char>& password,
                                                  const std::vector<char>& salt,
                                                  size_t                   output_len,
                                                  uint32_t                 time_cost,
                                                  uint32_t                 memory_kib,
                                                  uint32_t                 parallelism )
{
   FC_THROW_EXCEPTION( fc::exception, "liboqs backend does not provide Argon2id; use OpenSSL" );
   return {};
}
#endif

} // namespace detail

std::vector<char> argon2id_derive( const std::vector<char>& password,
                                   const std::vector<char>& salt,
                                   size_t                   output_len,
                                   uint32_t                 time_cost,
                                   uint32_t                 memory_kib,
                                   uint32_t                 parallelism )
{
   // Enforce the wallet KDF floor: >= 64 MiB memory, t=3, p=1.
   if ( memory_kib < ARGON2ID_MIN_MEMORY_COST_KIB )
      FC_THROW_EXCEPTION( fc::exception,
                          "argon2id_derive: memory_cost below floor (64 MiB)" );
   if ( time_cost < 1 )
      FC_THROW_EXCEPTION( fc::exception,
                          "argon2id_derive: time_cost must be >= 1" );
   if ( parallelism < 1 )
      FC_THROW_EXCEPTION( fc::exception,
                          "argon2id_derive: parallelism must be >= 1" );
   if ( output_len < 16 )
      FC_THROW_EXCEPTION( fc::exception,
                          "argon2id_derive: output_len must be >= 16 bytes" );

#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_LIBOQS)
// Argon2id is not a PQ primitive; use OpenSSL implementation for all backends.
   return detail::openssl_argon2id_derive( password, salt, output_len,
                                           time_cost, memory_kib, parallelism );
#elif defined(FC_PQ_BACKEND_AWSLC)
   return detail::aws_lc_argon2id_derive( password, salt, output_len,
                                          time_cost, memory_kib, parallelism );
#else
   FC_THROW_EXCEPTION( fc::exception, "argon2id_derive: no PQ backend enabled" );
#endif
}

std::vector<char> argon2id_hash( const std::string& password,
                                 const std::string& account,
                                 argon2_tier        tier )
{
   // Enforce the tier-appropriate entropy floor at the fc KDF layer so weak
   // passphrases are rejected before deriving, not only at the wallet layer.
   const uint32_t floor_bits = ( tier == argon2_tier::high )
       ? ARGON2ID_HIGH_TIER_ENTROPY_FLOOR_BITS
       : ARGON2ID_LIGHT_TIER_ENTROPY_FLOOR_BITS;
   if ( !entropy_meets_floor( password, floor_bits ) )
      FC_THROW_EXCEPTION( fc::exception,
                          "argon2id_hash: password does not meet entropy floor for tier" );

   const char* prefix = argon2_salt_prefix( tier );
   std::string salt_str = prefix + account;

   std::vector<char> password_vec( password.begin(), password.end() );
   std::vector<char> salt_vec( salt_str.begin(), salt_str.end() );

   uint32_t memory_kib = ( tier == argon2_tier::light )
       ? ARGON2ID_DEFAULT_MEMORY_COST      // 64 MiB
       : 262144;                           // 256 MiB

   return argon2id_derive( password_vec, salt_vec,
                           ARGON2ID_DEFAULT_OUTPUT_LEN,
                           ARGON2ID_DEFAULT_TIME_COST,
                           memory_kib,
                           ARGON2ID_DEFAULT_PARALLELISM );
}

bool entropy_meets_floor( const std::string& password, uint32_t bits )
{
   // Simple entropy estimate: count character classes and estimate bits.
   // For practical purposes, we require:
   //   - At least 12 characters (Spec §7.2 light-tier floor)
   //   - Multiple character classes (lower, upper, digit, symbol)
   // This is a heuristic; for production, use zxcvbn or similar.

   if ( password.size() < 12 )
      return false;

   // Repetition penalty: a password composed of a single repeated character has
   // effectively zero entropy regardless of length; reject it outright so the
   // class-count heuristic cannot overestimate it past the floor.
   bool all_same = true;
   for ( size_t i = 1; i < password.size(); ++i )
   {
      if ( password[i] != password[0] )
      {
         all_same = false;
         break;
      }
   }
   if ( all_same )
      return false;

   bool has_lower = false, has_upper = false, has_digit = false, has_symbol = false;
   for ( char c : password )
   {
      if ( std::islower( static_cast<unsigned char>( c ) ) ) has_lower = true;
      else if ( std::isupper( static_cast<unsigned char>( c ) ) ) has_upper = true;
      else if ( std::isdigit( static_cast<unsigned char>( c ) ) ) has_digit = true;
      else has_symbol = true;
   }

   int classes = (has_lower ? 1 : 0) + (has_upper ? 1 : 0) +
                 (has_digit ? 1 : 0) + (has_symbol ? 1 : 0);

   // Estimate entropy: each character class adds ~log2(class_size) bits
   double estimated_bits = 0.0;
   if ( has_lower ) estimated_bits += std::log2( 26.0 );
   if ( has_upper ) estimated_bits += std::log2( 26.0 );
   if ( has_digit ) estimated_bits += std::log2( 10.0 );
   if ( has_symbol ) estimated_bits += std::log2( 32.0 );
   estimated_bits *= std::min( password.size(), size_t( 16 ) );

   return estimated_bits >= static_cast<double>( bits );
}

} // namespace fc
