#pragma once
#include <boost/endian/buffers.hpp>
#include <fc/fwd.hpp>
#include <fc/io/raw_fwd.hpp>

namespace fc
{

class sha384 
{
  public:
    sha384();
    explicit sha384( const string& hex_str );

    string str()const;
    operator string()const;

    char*    data()const;
    static constexpr size_t data_size() { return 384 / 8; }

    static sha384 hash( const char* d, uint32_t dlen );
    static sha384 hash( const std::string& );

    template<typename T>
    static sha384 hash( const T& t ) 
    { 
      sha384::encoder e; 
      // For trivially copyable types, write directly to encoder
      // For other types, use fc::raw::pack (which uses reflection)
      if constexpr (std::is_trivially_copyable_v<T>) {
         e.write( reinterpret_cast<const char*>(&t), sizeof(T) );
      } else {
         fc::raw::pack(e, t);
      }
      return e.result(); 
    } 

    class encoder 
    {
      public:
        encoder();
        ~encoder();

        void write( const char* d, uint32_t dlen );
        void put( char c ) { write( &c, 1 ); }
        void reset();
        sha384 result();

      private:
        struct      impl;
        fc::fwd<impl,216> my;
    };

    template<typename T>
    inline friend T& operator<<( T& ds, const sha384& ep ) {
      ds.write( ep.data(), sizeof(ep) );
      return ds;
    }

    template<typename T>
    inline friend T& operator>>( T& ds, sha384& ep ) {
      ds.read( ep.data(), sizeof(ep) );
      return ds;
    }
    friend sha384 operator << ( const sha384& h1, uint32_t i       );
    friend sha384 operator >> ( const sha384& h1, uint32_t i       );
    friend bool   operator == ( const sha384& h1, const sha384& h2 );
    friend bool   operator != ( const sha384& h1, const sha384& h2 );
    friend sha384 operator ^  ( const sha384& h1, const sha384& h2 );
    friend bool   operator >= ( const sha384& h1, const sha384& h2 );
    friend bool   operator >  ( const sha384& h1, const sha384& h2 ); 
    friend bool   operator <  ( const sha384& h1, const sha384& h2 ); 
                             
    boost::endian::little_uint64_buf_t _hash[6];
};

namespace raw {

   template<typename T>
   inline void pack( T& ds, const sha384& ep, uint32_t _max_depth ) {
      ds << ep;
   }

   template<typename T>
   inline void unpack( T& ds, sha384& ep, uint32_t _max_depth ) {
      ds >> ep;
   }

}

  typedef sha384 uint384;

  class variant;
  void to_variant( const sha384& bi, variant& v, uint32_t max_depth );
  void from_variant( const variant& v, sha384& bi, uint32_t max_depth );

} // fc
namespace std
{
    template<>
    struct hash<fc::sha384>
    {
       size_t operator()( const fc::sha384& s )const
       {
          return  *((size_t*)&s);
       }
    };
}
#include <fc/reflect/reflect.hpp>
FC_REFLECT_TYPENAME( fc::sha384 )
