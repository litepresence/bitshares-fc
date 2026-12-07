#include <fc/crypto/pq_types.hpp>
#include <fc/fwd_impl.hpp>
#include <fc/exception/exception.hpp>
#include <fc/string.hpp>
#include <cstring>

namespace fc {

hybrid_signature::hybrid_signature()
   : _data( HYBRID_SIGNATURE_SIZE, 0 )
{}

hybrid_signature::hybrid_signature( const std::vector<char>& data )
{
   if ( data.size() != HYBRID_SIGNATURE_SIZE )
      FC_THROW_EXCEPTION( fc::exception,
                          "hybrid_signature: expected %zu bytes, got %zu",
                          HYBRID_SIGNATURE_SIZE, data.size() );
   _data = data;
}

hybrid_signature::hybrid_signature( const char* data, size_t size )
{
   if ( size != HYBRID_SIGNATURE_SIZE )
      FC_THROW_EXCEPTION( fc::exception,
                          "hybrid_signature: expected %zu bytes, got %zu",
                          HYBRID_SIGNATURE_SIZE, size );
   _data.assign( data, data + size );
}

const std::vector<char>& hybrid_signature::data() const
{
   return _data;
}

std::vector<char> hybrid_signature::classical_signature() const
{
   // First 65 bytes: compact secp256k1 signature.
   return std::vector<char>( _data.begin(), _data.begin() + 65 );
}

std::vector<char> hybrid_signature::mldsa87_signature() const
{
   // Remaining 4627 bytes: ML-DSA-87 signature.
   return std::vector<char>( _data.begin() + 65, _data.end() );
}

} // namespace fc
