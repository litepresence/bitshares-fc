#include <boost/test/unit_test.hpp>

#include <fc/io/raw.hpp>
#include <fc/io/pq_format.hpp>

#include <cstdint>
#include <vector>

using namespace fc;
using namespace fc::raw;

BOOST_AUTO_TEST_CASE( pq_format_legacy_emits_zero_bytes )
{
   scoped_pq_format f( pq_format::legacy );

   pq_gated<uint32_t> g;
   g.value = 42;

   datastream<char*> buffer;
   char buf[8];
   ds.write( buffer.data(), buffer.size() );  // not used, just for sizing

   // Use a fixed-size buffer
   char raw_buf[8] = {0};
   datastream<char*> ds2( raw_buf, sizeof(raw_buf) );
   fc::raw::pack( ds2, g );
   BOOST_CHECK_EQUAL( ds2.tellp(), 0u );  // zero bytes emitted in legacy

   // Verify the buffer is all zeros
   for ( size_t i = 0; i < sizeof(raw_buf); ++i )
      BOOST_CHECK_EQUAL( raw_buf[i], 0 );
}

BOOST_AUTO_TEST_CASE( pq_format_current_emits_value )
{
   scoped_pq_format f( pq_format::current );

   pq_gated<uint32_t> g( 42 );

   char raw_buf[8] = {0};
   datastream<char*> ds( raw_buf, sizeof(raw_buf) );
   fc::raw::pack( ds, g );
   BOOST_CHECK_EQUAL( ds.tellp(), 4u );  // 4 bytes for uint32_t

   // Verify the value was written
   uint32_t read_back;
   datastream<char*> ds2( raw_buf, sizeof(raw_buf) );
   fc::raw::unpack( ds2, read_back );
   BOOST_CHECK_EQUAL( read_back, 42u );
}

BOOST_AUTO_TEST_CASE( pq_format_scope_restores_prior_format )
{
   // Save original format
   auto original = fc::raw::get_pq_format();

   {
      scoped_pq_format f( pq_format::current );
      BOOST_CHECK( fc::raw::get_pq_format() == pq_format::current );
   }

   // Format should be restored
   BOOST_CHECK( fc::raw::get_pq_format() == original );
}

BOOST_AUTO_TEST_CASE( pq_format_thread_local )
{
   // Each thread has its own format - just verify we can set/get without crash
   scoped_pq_format f( pq_format::current );
   BOOST_CHECK( fc::raw::get_pq_format() == pq_format::current );

   scoped_pq_format g( pq_format::legacy );
   BOOST_CHECK( fc::raw::get_pq_format() == pq_format::legacy );
}