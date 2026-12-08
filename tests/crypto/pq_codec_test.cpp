#include <boost/test/unit_test.hpp>

#include <fc/crypto/mldsa.hpp>
#include <fc/crypto/mlkem.hpp>
#include <fc/crypto/pq_types.hpp>
#include <fc/io/raw.hpp>
#include <fc/io/pq_codec.hpp>

#include <cstring>
#include <iostream>
#include <algorithm>
#include <iterator>

using namespace fc;

BOOST_AUTO_TEST_CASE( pq_codec_has_no_length_prefix )
{
   auto kp = fc::mldsa87_private_key::generate();
   std::vector<char> buffer(8000);

   fc::datastream<char*> ds(buffer.data(), buffer.size());
   fc::raw::pack( ds, kp.public_key() );
   BOOST_CHECK( ds.tellp() == 2592u );

   auto sig = kp.sign( { 'x' } );
   fc::mldsa87_signature sig_obj( sig );
   fc::datastream<char*> ds2(buffer.data(), buffer.size());
   fc::raw::pack( ds2, sig_obj );
   BOOST_CHECK( ds2.tellp() == 4627u );
}

BOOST_AUTO_TEST_CASE( pq_codec_rejects_truncated_input )
{
   std::vector<char> in( 100, 0 );
   fc::datastream<const char*> ds( in.data(), in.size() );
   fc::mldsa87_public_key pk;
   BOOST_CHECK_THROW( fc::raw::unpack( ds, pk ), fc::exception );
}

BOOST_AUTO_TEST_CASE( pq_codec_round_trips_every_type )
{
   auto kp = fc::mldsa87_private_key::generate();
   auto pk_packed = fc::raw::pack( kp.public_key() );
   auto pk2 = fc::raw::unpack<fc::mldsa87_public_key>( pk_packed );
   auto pk2_packed = fc::raw::pack( pk2 );
   BOOST_CHECK( pk_packed.size() == pk2_packed.size() );
   BOOST_CHECK( std::equal( pk_packed.begin(), pk_packed.end(), pk2_packed.begin() ) );

   auto sig = kp.sign( { 'x' } );
   fc::mldsa87_signature sig_obj( sig );
   auto sig_packed = fc::raw::pack( sig_obj );
   auto sig_obj2 = fc::raw::unpack<fc::mldsa87_signature>( sig_packed );
   auto sig_packed2 = fc::raw::pack( sig_obj2 );
   BOOST_CHECK( sig_packed.size() == sig_packed2.size() );
   BOOST_CHECK( std::equal( sig_packed.begin(), sig_packed.end(), sig_packed2.begin() ) );
}
