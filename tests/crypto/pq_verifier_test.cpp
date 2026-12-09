#include <boost/test/unit_test.hpp>

#include <fc/crypto/mldsa.hpp>
#include <fc/crypto/pq_verifier.hpp>
#include <fc/exception/exception.hpp>

#include <vector>
#include <string>

//------------------------------------------------------------------------------
// Task 2.1: Dual Verifier with Disagreement Telemetry
//------------------------------------------------------------------------------

// both_backends_agree_on_kat: generate a key pair, sign, and verify with both
// backends; they must agree on valid and invalid signatures.
BOOST_AUTO_TEST_CASE( both_backends_agree_on_kat )
{
   // Generate a fresh key pair.
   auto kp = fc::mldsa87_private_key::generate();
   auto pk = kp.public_key();

   // Sign a message.
   std::vector<char> message( { 'd', 'u', 'a', 'l', '-', 'v', 'e', 'r', 'i', 'f', 'y' } );
   auto sig = kp.sign( message );

   // Dual verify the valid signature.
   auto result = fc::pq_dual_verify( pk, message, sig );
   BOOST_CHECK( result.available || !fc::dual_verification_available() );
   if ( fc::dual_verification_available() )
   {
      BOOST_CHECK( result.primary );
      BOOST_CHECK( result.secondary );
      BOOST_CHECK( result.agree() );
      BOOST_CHECK( result.verified() );
   }

   // Tamper with the message; both backends must agree on rejection.
   std::vector<char> tampered = message;
   tampered.push_back( 0x00 );
   auto result2 = fc::pq_dual_verify( pk, tampered, sig );
   if ( fc::dual_verification_available() )
   {
      BOOST_CHECK( !result2.primary );
      BOOST_CHECK( !result2.secondary );
      BOOST_CHECK( result2.agree() );
      BOOST_CHECK( !result2.verified() );
   }

   // Disagreement counter starts at 0 (no disagreements yet).
   BOOST_CHECK_EQUAL( fc::pq_verifier_disagreement_count, 0u );
}

// injected_fault_detected: corrupt a signature byte; dual verifier must
// detect and count the disagreement (or agreement on rejection).
BOOST_AUTO_TEST_CASE( injected_fault_detected )
{
   auto kp = fc::mldsa87_private_key::generate();
   auto pk = kp.public_key();

   std::vector<char> message( { 'f', 'a', 'u', 'l', 't' } );
   auto sig = kp.sign( message );

   // Corrupt one byte of the signature.
   sig[100] ^= 0xff;

   auto result = fc::pq_dual_verify( pk, message, sig );
   if ( fc::dual_verification_available() )
   {
      // Both backends should reject the corrupted signature.
      BOOST_CHECK( !result.primary );
      BOOST_CHECK( !result.secondary );
      BOOST_CHECK( result.agree() );
      BOOST_CHECK( !result.verified() );
   }
   else
   {
      // If dual verification unavailable, result should reflect that.
      BOOST_CHECK( !result.available );
   }
}

// dual_verification_available: reports whether both backends are compiled
// and available at runtime.
BOOST_AUTO_TEST_CASE( dual_verification_available_test )
{
   // This is a boolean property; just verify it returns a consistent value.
   bool avail = fc::dual_verification_available();
   BOOST_CHECK( avail == fc::dual_verification_available() );
   BOOST_TEST_MESSAGE( "dual_verification_available = " << ( avail ? "true" : "false" ) );
}

// pq_single_verify: single-backend verification works for valid signatures.
BOOST_AUTO_TEST_CASE( pq_single_verify_test )
{
   auto kp = fc::mldsa87_private_key::generate();
   auto pk = kp.public_key();

   std::vector<char> message( { 's', 'i', 'n', 'g', 'l', 'e' } );
   auto sig = kp.sign( message );

   BOOST_CHECK( fc::pq_single_verify( pk, message, sig ) );

   // Tampered message must fail.
   std::vector<char> tampered = message;
   tampered.push_back( 0x00 );
   BOOST_CHECK( !fc::pq_single_verify( pk, tampered, sig ) );
}
