#include <boost/test/unit_test.hpp>

#include <fc/io/raw.hpp>
#include <fc/io/pq_format.hpp>
#include <fc/io/datastream.hpp>

#include <cstdint>
#include <vector>

using namespace fc;
using namespace fc::raw;

// Value 1 encoded as an overlong varint (5 bytes instead of the canonical 0x01).
// Bytes: 0x80 0x00 0x00 0x00 0x01
static std::vector<char> OVERLONG_VARINT_ONE = {
   char(0x80), char(0x00), char(0x00), char(0x00), char(0x01)
};

// Canonical encoding of value 1 (single byte 0x01), accepted in both formats.
static std::vector<char> CANONICAL_VARINT_ONE = { char(0x01) };

namespace {

fc::unsigned_int unpack_varint( const std::vector<char>& bytes, uint32_t max_depth )
{
   datastream<const char*> ds( bytes.data(), bytes.size() );
   fc::unsigned_int v;
   fc::raw::unpack( ds, v, max_depth );
   return v;
}

} // namespace

BOOST_AUTO_TEST_SUITE(varint_encoding_tests)

BOOST_AUTO_TEST_CASE( overlong_varint_accepted_in_legacy_format )
{
   scoped_pq_format f( pq_format::legacy );

   // Legacy format accepts overlong varints for replay compatibility.
   BOOST_CHECK_NO_THROW( unpack_varint( OVERLONG_VARINT_ONE, 3 ) );
}

BOOST_AUTO_TEST_CASE( overlong_varint_rejected_in_current_format )
{
   scoped_pq_format f( pq_format::current );

   // Current format rejects overlong varints.
   BOOST_CHECK_THROW( unpack_varint( OVERLONG_VARINT_ONE, 3 ), fc::overflow_exception );
}

BOOST_AUTO_TEST_CASE( canonical_varint_accepted_in_both_formats )
{
   {
      scoped_pq_format f( pq_format::legacy );
      fc::unsigned_int v = unpack_varint( CANONICAL_VARINT_ONE, 3 );
      BOOST_CHECK_EQUAL( v.value, 1u );
   }
   {
      scoped_pq_format f( pq_format::current );
      fc::unsigned_int v = unpack_varint( CANONICAL_VARINT_ONE, 3 );
      BOOST_CHECK_EQUAL( v.value, 1u );
   }
}

BOOST_AUTO_TEST_SUITE_END()
