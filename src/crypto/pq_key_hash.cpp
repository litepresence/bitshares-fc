#include <fc/crypto/pq_key_hash.hpp>
#include <fc/crypto/sha384.hpp>
#include <fc/exception/exception.hpp>
#include <fc/fwd_impl.hpp>
#include <fc/crypto/hex.hpp>
#include <fc/variant.hpp>
#include <cstring>

namespace fc
{

pq_key_hash_type pq_key_hash_raw( uint8_t tag, const std::vector<char>& data )
{
   if( data.empty() )
      FC_THROW_EXCEPTION( fc::exception, "pq_key_hash_raw: data must not be empty" );

   // Canonical serialization input per BSIP-147 R4.1.1: [tag (1 byte)][data].
   std::vector<char> buf;
   buf.reserve( data.size() + 1 );
   buf.push_back( static_cast<char>( tag ) );
   buf.insert( buf.end(), data.begin(), data.end() );

   fc::sha384 h = fc::sha384::hash( buf.data(), static_cast<uint32_t>( buf.size() ) );

   pq_key_hash_type result;
   std::memcpy( result.data.data(), h.data(), 20 );
   return result;
}

bool pq_key_hash_type::is_null() const
{
   for( unsigned char c : data )
      if( c != 0 )
         return false;
   return true;
}

bool pq_key_hash_type::operator==( const pq_key_hash_type& o ) const
{
   return std::memcmp( data.data(), o.data.data(), data.size() ) == 0;
}

bool pq_key_hash_type::operator!=( const pq_key_hash_type& o ) const
{
   return !(*this == o);
}

bool pq_key_hash_type::operator<( const pq_key_hash_type& o ) const
{
   return std::memcmp( data.data(), o.data.data(), data.size() ) < 0;
}

void to_variant( const pq_key_hash_type& bi, variant& v, uint32_t max_depth )
{
   (void)max_depth;
   v = fc::to_hex( reinterpret_cast<const char*>( bi.data.data() ),
                   static_cast<uint32_t>( bi.data.size() ) );
}

void from_variant( const variant& v, pq_key_hash_type& bi, uint32_t max_depth )
{
   (void)max_depth;
   std::memset( bi.data.data(), 0, bi.data.size() );
   std::string hex = v.as_string();
   if( !hex.empty() )
      fc::from_hex( hex, reinterpret_cast<char*>( bi.data.data() ), bi.data.size() );
}

} // namespace fc
