#include <fc/crypto/hex.hpp>
#include <fc/fwd_impl.hpp>
#include <openssl/evp.h>
#include <string.h>
#include <cmath>
#include <fc/crypto/sha3_256.hpp>
#include <fc/variant.hpp>
#include <fc/exception/exception.hpp>
#include "_digest_common.hpp"

namespace fc {

    sha3_256::sha3_256() { memset( _hash, 0, sizeof(_hash) ); }
    sha3_256::sha3_256( const char *data, size_t size ) { 
       if (size != sizeof(_hash))	 
         FC_THROW_EXCEPTION( exception, "sha3_256: size mismatch" );
       memcpy(_hash, data, size );
    }
    sha3_256::sha3_256( const string& hex_str ) {
      fc::from_hex( hex_str, (char*)_hash, sizeof(_hash) );  
    }

    string sha3_256::str()const {
      return fc::to_hex( (char*)_hash, sizeof(_hash) );
    }
    sha3_256::operator string()const { return  str(); }

    char* sha3_256::data()const { return (char*)&_hash[0]; }


    struct sha3_256::encoder::impl {
       EVP_MD_CTX* ctx;
    };

    sha3_256::encoder::~encoder() {
       if (my->ctx) EVP_MD_CTX_free(my->ctx);
    }
    sha3_256::encoder::encoder() {
      my->ctx = nullptr;
      reset();
    }

    sha3_256 sha3_256::hash( const char* d, uint32_t dlen ) {
      encoder e;
      e.write(d,dlen);
      return e.result();
    }

    sha3_256 sha3_256::hash( const string& s ) {
      return hash( s.c_str(), s.size() );
    }

    sha3_256 sha3_256::hash( const sha3_256& s )
    {
        return hash( s.data(), sizeof( s._hash ) );
    }

    void sha3_256::encoder::write( const char* d, uint32_t dlen ) {
      EVP_DigestUpdate( my->ctx, d, dlen); 
    }
    sha3_256 sha3_256::encoder::result() {
      sha3_256 h;
      unsigned int md_len = 0;
      EVP_DigestFinal_ex( my->ctx, (uint8_t*)h.data(), &md_len );
      return h;
    }
    void sha3_256::encoder::reset() {
      if (my->ctx) EVP_MD_CTX_free(my->ctx);
      my->ctx = EVP_MD_CTX_new();
      if (!my->ctx) FC_THROW_EXCEPTION( fc::exception, "sha3_256: EVP_MD_CTX_new failed" );
      EVP_DigestInit_ex( my->ctx, EVP_sha3_256(), nullptr );  
    }

    sha3_256 operator << ( const sha3_256& h1, uint32_t i ) {
      sha3_256 result;
      fc::detail::shift_l( h1.data(), result.data(), result.data_size(), i );
      return result;
    }
    sha3_256 operator >> ( const sha3_256& h1, uint32_t i ) {
      sha3_256 result;
      fc::detail::shift_r( h1.data(), result.data(), result.data_size(), i );
      return result;
    }
    sha3_256 operator ^ ( const sha3_256& h1, const sha3_256& h2 ) {
      sha3_256 result;
      result._hash[0] = h1._hash[0].value() ^ h2._hash[0].value();
      result._hash[1] = h1._hash[1].value() ^ h2._hash[1].value();
      result._hash[2] = h1._hash[2].value() ^ h2._hash[2].value();
      result._hash[3] = h1._hash[3].value() ^ h2._hash[3].value();
      return result;
    }
    bool operator >= ( const sha3_256& h1, const sha3_256& h2 ) {
      return memcmp( h1._hash, h2._hash, sizeof(h1._hash) ) >= 0;
    }
    bool operator > ( const sha3_256& h1, const sha3_256& h2 ) {
      return memcmp( h1._hash, h2._hash, sizeof(h1._hash) ) > 0;
    }
    bool operator < ( const sha3_256& h1, const sha3_256& h2 ) {
      return memcmp( h1._hash, h2._hash, sizeof(h1._hash) ) < 0;
    }
    bool operator != ( const sha3_256& h1, const sha3_256& h2 ) {
      return memcmp( h1._hash, h2._hash, sizeof(h1._hash) ) != 0;
    }
    bool operator == ( const sha3_256& h1, const sha3_256& h2 ) {
      return memcmp( h1._hash, h2._hash, sizeof(h1._hash) ) == 0;
    }

   void to_variant( const sha3_256& bi, variant& v, uint32_t max_depth )
   {
      to_variant( std::vector<char>( (const char*)&bi, ((const char*)&bi) + sizeof(bi) ), v, max_depth );
   }
   void from_variant( const variant& v, sha3_256& bi, uint32_t max_depth )
   {
      std::vector<char> ve = v.as< std::vector<char> >( max_depth );
      bi = sha3_256(); // zero-initialize
      if( ve.size() )
         memcpy( &bi, ve.data(), std::min<size_t>(ve.size(),sizeof(bi)) );
   }

} //end namespace fc
