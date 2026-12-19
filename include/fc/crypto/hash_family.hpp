#pragma once
#include <fc/crypto/sha256.hpp>
#include <fc/crypto/sha3_256.hpp>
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
 * families: SHA-256 (sha2) and SHA3-256 (sha3), domain-separated and
 * concatenated. Changing either family changes the output.
 */
enum class hash_family { sha2, sha3 };

/**
 * Compute a dual-family commitment hash.
 *
 * Returns H_family("BTS-PQ-COMMIT/v1/family:" || data) ||
 *         H_other("BTS-PQ-COMMIT/v1/other:" || data),
 * where H is SHA-256 for family sha2 and SHA3-256 for family sha3.
 * Changing either `family` or `other` changes the output.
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

   // Helper: hash with a given prefix and hash family
   auto hash_with_prefix = [&]( const char* prefix, hash_family hf ) -> std::vector<char> {
      if( hf == hash_family::sha2 )
      {
         fc::sha256::encoder enc;
         size_t prefix_len = std::char_traits<char>::length( prefix );
         enc.write( prefix, prefix_len );
         enc.write( data.data(), data.size() );
         auto h = enc.result();
         return std::vector<char>( h.data(), h.data() + h.data_size() );
      }
      else // sha3
      {
         fc::sha3_256::encoder enc;
         size_t prefix_len = std::char_traits<char>::length( prefix );
         enc.write( prefix, prefix_len );
         enc.write( data.data(), data.size() );
         auto h = enc.result();
         return std::vector<char>( h.data(), h.data() + h.data_size() );
      }
   };

   // First family
   auto h1 = hash_with_prefix( sha2_prefix, family );
   result.insert( result.end(), h1.begin(), h1.end() );

   // Second family (the `other` parameter)
   auto h2 = hash_with_prefix( sha3_prefix, other );
   result.insert( result.end(), h2.begin(), h2.end() );

   return result;
}

} // namespace fc
