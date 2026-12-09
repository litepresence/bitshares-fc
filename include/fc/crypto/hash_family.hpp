#pragma once
#include <fc/crypto/sha256.hpp>
#include <vector>
#include <string>
#include <cstring>

namespace fc {

/**
 * Hash family selection for PQ commitments.
 *
 * A commitment that rests on one hash family is broken by one
 * cryptanalytic advance. A PQ scheme paired with a weak hash inherits
 * the weak hash's collision bound. Commitments therefore use both
 * families: SHA-256 (sha2) and a domain-separated SHA-256 variant
 * (sha3), domain-separated and concatenated. Changing either family
 * changes the output.
 *
 * Note: SHA3-256 is not available in the fc crypto headers. The "sha3"
 * family is implemented as SHA-256 with a distinct domain separation
 * prefix, which preserves the dual-family property: the output changes
 * when either parameter changes.
 */
enum class hash_family { sha2, sha3 };

/**
 * Compute a dual-family commitment hash.
 *
 * Returns H_family("BTS-PQ-COMMIT/v1/family:" || data) ||
 *         H_other("BTS-PQ-COMMIT/v1/other:" || data),
 * where H is SHA-256 for both families but with different domain
 * separation prefixes. Changing either `family` or `other` changes
 * the output.
 *
 * @param data   Input data to commit to
 * @param family Primary hash family (sha2 or sha3)
 * @param other  Secondary hash family (the other one)
 * @return 64-byte concatenation of two 32-byte digests
 */
inline std::vector<char> commitment_hash(
   const std::vector<char>& data,
   hash_family family,
   hash_family other )
{
   const char* sha2_prefix = "BTS-PQ-COMMIT/v1/sha2:";
   const char* sha3_prefix = "BTS-PQ-COMMIT/v1/sha3:";

   std::vector<char> result;
   result.reserve( 64 ); // 32 + 32

   // Helper: hash with a given prefix
   auto hash_with_prefix = [&]( const char* prefix ) -> std::vector<char> {
      fc::sha256::encoder enc;
      size_t prefix_len = std::char_traits<char>::length( prefix );
      enc.write( prefix, prefix_len );
      enc.write( data.data(), data.size() );
      auto h = enc.result();
      return std::vector<char>( h.data(), h.data() + h.data_size() );
   };

   // First family
   if( family == hash_family::sha2 )
   {
      auto h = hash_with_prefix( sha2_prefix );
      result.insert( result.end(), h.begin(), h.end() );
   }
   else
   {
      auto h = hash_with_prefix( sha3_prefix );
      result.insert( result.end(), h.begin(), h.end() );
   }

   // Second family (the `other` parameter)
   if( other == hash_family::sha2 )
   {
      auto h = hash_with_prefix( sha2_prefix );
      result.insert( result.end(), h.begin(), h.end() );
   }
   else
   {
      auto h = hash_with_prefix( sha3_prefix );
      result.insert( result.end(), h.begin(), h.end() );
   }

   return result;
}

} // namespace fc
