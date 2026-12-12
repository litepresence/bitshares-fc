#include <fc/crypto/hex.hpp>
#include <fc/crypto/hmac.hpp>
#include <fc/fwd_impl.hpp>
#include <openssl/sha.h>
#include <string.h>
#include <fc/crypto/sha384.hpp>
#include <fc/variant.hpp>
#include "_digest_common.hpp"

namespace fc {

    sha384::sha384() { memset( _hash, 0, sizeof(_hash) ); }
    sha384::sha384( const std::string& hex_str ) {
      fc::from_hex( hex_str, (char*)_hash, sizeof(_hash) );  
    }

    string sha384::str()const {
      return fc::to_hex( (char*)_hash, sizeof(_hash) );
    }
    sha384::operator std::string()const { return  str(); }

    char* sha384::data()const { return (char*)&_hash[0]; }


    struct sha384::encoder::impl {
       SHA512_CTX ctx;
    };

    sha384::encoder::~encoder() {}
    sha384::encoder::encoder() {
      reset();
    }

    sha384 sha384::hash( const char* d, uint32_t dlen ) {
      encoder e;
      e.write(d,dlen);
      return e.result();
    }
    sha384 sha384::hash( const std::string& s ) {
      return hash( s.c_str(), s.size() );
    }

    void sha384::encoder::write( const char* d, uint32_t dlen ) {
      SHA384_Update( &my->ctx, d, dlen); 
    }
    sha384 sha384::encoder::result() {
      sha384 h;
      SHA384_Final((uint8_t*)h.data(), &my->ctx );
      return h;
    }
    void sha384::encoder::reset() {
      SHA384_Init( &my->ctx);  
    }

    sha384 operator << ( const sha384& h1, uint32_t i ) {
      sha384 result;
      fc::detail::shift_l( h1.data(), result.data(), result.data_size(), i );
      return result;
    }
    sha384 operator ^ ( const sha384& h1, const sha384& h2 ) {
      sha384 result;
      for( uint32_t i = 0; i < 6; ++i )
         result._hash[i] = h1._hash[i].value() ^ h2._hash[i].value();
      return result;
    }
    bool operator >= ( const sha384& h1, const sha384& h2 ) {
      return memcmp( h1._hash, h2._hash, sizeof(sha384) ) >= 0;
    }
    bool operator > ( const sha384& h1, const sha384& h2 ) {
      return memcmp( h1._hash, h2._hash, sizeof(sha384) ) > 0;
    }
    bool operator < ( const sha384& h1, const sha384& h2 ) {
      return memcmp( h1._hash, h2._hash, sizeof(sha384) ) < 0;
    }
    bool operator != ( const sha384& h1, const sha384& h2 ) {
      return memcmp( h1._hash, h2._hash, sizeof(sha384) ) != 0;
    }
    bool operator == ( const sha384& h1, const sha384& h2 ) {
      return memcmp( h1._hash, h2._hash, sizeof(sha384) ) == 0;
    }

   void to_variant( const sha384& bi, variant& v, uint32_t max_depth )
   {
      to_variant( std::vector<char>( (const char*)&bi, ((const char*)&bi) + sizeof(bi) ), v, max_depth );
   }
   void from_variant( const variant& v, sha384& bi, uint32_t max_depth )
   {
      std::vector<char> ve = v.as< std::vector<char> >( max_depth );
      memset( &bi, char(0), sizeof(bi) );
      if( ve.size() )
         memcpy( &bi, ve.data(), std::min<size_t>(ve.size(),sizeof(bi)) );
  }

    template<>
    unsigned int hmac<sha384>::internal_block_size() const { return 128; }
}
