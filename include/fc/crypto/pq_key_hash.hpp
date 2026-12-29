#pragma once
#include <array>
#include <cstdint>
#include <cstddef>
#include <vector>
#include <functional>
#include <fc/io/raw_fwd.hpp>
#include <fc/fwd.hpp>

namespace fc
{

/**
 * pq_key_hash_type is a fixed-size 20-byte identifier for a post-quantum
 * public key. It equals the leading 20 bytes of SHA-384 over the canonical
 * serialization input [tag][canonical key bytes] (BSIP-147, canonical
 * serialization input rule R4.1.1).
 *
 * This mirrors core's key_id() (libraries/protocol/pq_key.cpp lines 117-125):
 * pack [tag][data], hash with fc::sha384, keep the leading bytes. Core keeps
 * the first 32 bytes as fc::sha256; G17's pq_key_hash keeps the first 20
 * bytes instead.
 *
 * Serialization is exactly 20 bytes with no length prefix (BSIP-147 R4.1.1).
 */
struct pq_key_hash_type
{
   std::array<unsigned char, 20> data{};

   pq_key_hash_type() = default;

   /// True when every byte is zero.
   bool is_null() const;

   bool operator==( const pq_key_hash_type& o ) const;
   bool operator!=( const pq_key_hash_type& o ) const;
   bool operator<( const pq_key_hash_type& o ) const;
};

namespace raw {

   /// Write the 20 identifier bytes directly, no length prefix.
   template<typename Stream>
   inline void pack( Stream& s, const fc::pq_key_hash_type& v,
                     uint32_t _max_depth = FC_PACK_MAX_DEPTH )
   {
      s.write( reinterpret_cast<const char*>( v.data.data() ), v.data.size() );
   }

   /// Read exactly 20 identifier bytes directly, no length prefix.
   template<typename Stream>
   inline void unpack( Stream& s, fc::pq_key_hash_type& v,
                       uint32_t _max_depth = FC_PACK_MAX_DEPTH )
   {
      s.read( reinterpret_cast<char*>( v.data.data() ), v.data.size() );
   }

   /// Fixed-size: exactly 20 bytes.
   inline size_t pack_size( const fc::pq_key_hash_type& v )
   {
      return v.data.size();
   }

} // namespace raw

/// Packs [tag][data], hashes with fc::sha384, keeps the first 20 bytes.
/// Throws fc::exception when data is empty.
pq_key_hash_type pq_key_hash_raw( uint8_t tag, const std::vector<char>& data );

void to_variant( const pq_key_hash_type& bi, variant& v, uint32_t max_depth );
void from_variant( const variant& v, pq_key_hash_type& bi, uint32_t max_depth );

} // namespace fc

namespace std
{
   template<>
   struct hash<fc::pq_key_hash_type>
   {
      /// Hash all 20 bytes of the identifier.
      size_t operator()( const fc::pq_key_hash_type& k ) const
      {
         size_t result = 0;
         for( unsigned char c : k.data )
            result = ( result << 5 ) + result + c;
         return result;
      }
   };
}

#include <fc/reflect/reflect.hpp>
FC_REFLECT_TYPENAME( fc::pq_key_hash_type )
