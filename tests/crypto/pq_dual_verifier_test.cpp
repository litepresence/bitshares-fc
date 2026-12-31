#include <boost/test/unit_test.hpp>

#include <fc/crypto/mldsa.hpp>
#include <fc/crypto/pq_verifier.hpp>

#include <vector>
#include <string>

using namespace fc;

#ifdef FC_PQ_REQUIRE_DUAL_VERIFIER
// Test-only fault injection hook defined in pq_verifier.cpp. It is compiled
// only for dual-verifier builds and is null unless a test assigns it.
namespace fc {
extern bool ( *pq_secondary_verify_test_hook )(
   const mldsa87_public_key&,
   const std::vector<char>&,
   const std::vector<char>& );
} // namespace fc
#endif

BOOST_AUTO_TEST_SUITE( pq_dual_verifier_test )

namespace {

struct kat_material
{
   mldsa87_private_key sk = mldsa87_private_key::generate();
   mldsa87_public_key  pk = sk.public_key();
   std::vector<char>   message{ 'd', 'u', 'a', 'l', '-', 'v', 'e', 'r', 'i', 'f', 'y' };
   std::vector<char>   signature = sk.sign( message );
};

} // namespace

BOOST_AUTO_TEST_CASE( both_backends_agree_on_kat )
{
   kat_material kat;
   uint64_t disagreements_before = pq_verifier_disagreement_count;

   // Valid FIPS 204 signature: the OpenSSL (primary) backend must accept it.
   auto valid = pq_dual_verify( kat.pk, kat.message, kat.signature );
   BOOST_CHECK( valid.primary );
   if( valid.available )
   {
      if( valid.secondary )
      {
         // Both backends accept: they must agree and verify.
         BOOST_CHECK( valid.agree() );
         BOOST_CHECK( valid.verified() );
         BOOST_CHECK_EQUAL( pq_verifier_disagreement_count, disagreements_before );
      }
      else
      {
         // A secondary that rejects a valid signature is a broken backend.
         // With liboqs >= 0.12 (FIPS 204 final) and FC_PQ_REQUIRE_DUAL_VERIFIER
         // this branch must not be taken; without dual-required it is only
         // telemetry and must be counted, never silently accepted.
         BOOST_TEST_MESSAGE( "secondary backend rejected a valid FIPS 204 signature" );
         BOOST_CHECK( !valid.agree() );
#if defined(FC_PQ_REQUIRE_DUAL_VERIFIER) && defined(FC_PQ_BACKEND_LIBOQS)
         BOOST_FAIL( "legacy liboqs backend rejected a valid FIPS 204 signature" );
#endif
         BOOST_CHECK( !valid.verified() );
         BOOST_CHECK_EQUAL( pq_verifier_disagreement_count, disagreements_before + 1 );
      }
   }

   // Wrong message: every backend must reject it and agree on rejection.
   std::vector<char> tampered = kat.message;
   tampered.push_back( 0x00 );
   auto rejected = pq_dual_verify( kat.pk, tampered, kat.signature );
   BOOST_CHECK( !rejected.primary );
   if( rejected.available )
   {
      BOOST_CHECK( !rejected.secondary );
      BOOST_CHECK( rejected.agree() );
      BOOST_CHECK( !rejected.verified() );
   }

   // Corrupted signature byte: every backend must reject it.
   std::vector<char> corrupted_sig = kat.signature;
   corrupted_sig[100] ^= 0xff;
   auto corrupted = pq_dual_verify( kat.pk, kat.message, corrupted_sig );
   BOOST_CHECK( !corrupted.primary );
   if( corrupted.available )
   {
      BOOST_CHECK( !corrupted.secondary );
      BOOST_CHECK( corrupted.agree() );
      BOOST_CHECK( !corrupted.verified() );
   }
}

BOOST_AUTO_TEST_CASE( consensus_build_requires_two_backends )
{
   // When FC_PQ_REQUIRE_DUAL_VERIFIER is ON, dual_verification_available()
   // must be true in a correctly configured build.
#ifdef FC_PQ_REQUIRE_DUAL_VERIFIER
   BOOST_CHECK( dual_verification_required() );
   BOOST_CHECK( dual_verification_available() );
#else
   BOOST_CHECK( !dual_verification_required() );
#endif
}

BOOST_AUTO_TEST_CASE( verify_result_agree_and_verified )
{
   verify_result r1{ true, true, true };
   BOOST_CHECK( r1.agree() );
   BOOST_CHECK( r1.verified() );

   verify_result r2{ true, false, true };
   BOOST_CHECK( !r2.agree() );
#ifdef FC_PQ_REQUIRE_DUAL_VERIFIER
   BOOST_CHECK( !r2.verified() ); // dual required: secondary must accept too
#else
   BOOST_CHECK( r2.verified() ); // primary only
#endif

   verify_result r3{ false, false, true };
   BOOST_CHECK( r3.agree() );
   BOOST_CHECK( !r3.verified() );

   verify_result r4{ true, true, false };
   BOOST_CHECK( !r4.agree() );
#ifdef FC_PQ_REQUIRE_DUAL_VERIFIER
   BOOST_CHECK( !r4.verified() );
#else
   BOOST_CHECK( r4.verified() ); // primary only
#endif
}

#ifdef FC_PQ_REQUIRE_DUAL_VERIFIER

namespace {

bool stub_secondary_always_accept( const mldsa87_public_key&,
                                   const std::vector<char>&,
                                   const std::vector<char>& )
{
   return true;
}

bool stub_secondary_always_reject( const mldsa87_public_key&,
                                   const std::vector<char>&,
                                   const std::vector<char>& )
{
   return false;
}

// Installs a secondary-backend stub for the scope and restores the real
// backend on destruction.
struct secondary_hook_scope
{
   explicit secondary_hook_scope( decltype( pq_secondary_verify_test_hook ) hook )
   {
      pq_secondary_verify_test_hook = hook;
   }
   ~secondary_hook_scope() { pq_secondary_verify_test_hook = nullptr; }
};

} // namespace

// A secondary backend that wrongly accepts a known-bad signature must be
// detected through the disagreement path (counter, agree(), verified()).
BOOST_AUTO_TEST_CASE( broken_secondary_that_always_accepts_is_detected )
{
   BOOST_REQUIRE( dual_verification_available() );

   auto sk = mldsa87_private_key::generate();
   auto pk = sk.public_key();
   std::vector<char> message{ 'k', 'n', 'o', 'w', 'n', '-', 'b', 'a', 'd' };
   auto sig = sk.sign( message );
   sig[100] ^= 0xff; // invalid signature both real backends reject

   // Sanity check with the real backends: agreement on rejection.
   uint64_t before = pq_verifier_disagreement_count;
   auto honest = pq_dual_verify( pk, message, sig );
   BOOST_REQUIRE( !honest.primary );
   BOOST_REQUIRE( !honest.secondary );
   BOOST_REQUIRE_EQUAL( pq_verifier_disagreement_count, before );

   // Stub the secondary to accept everything. The verifier must notice.
   {
      secondary_hook_scope hook( &stub_secondary_always_accept );
      auto stubbed = pq_dual_verify( pk, message, sig );
      BOOST_CHECK( !stubbed.primary );
      BOOST_CHECK( stubbed.secondary );
      BOOST_CHECK( !stubbed.agree() );
      BOOST_CHECK( !stubbed.verified() );
   }
   BOOST_CHECK_EQUAL( pq_verifier_disagreement_count, before + 1 );

   // Hook restored: the real backends agree again and the counter is stable.
   auto restored = pq_dual_verify( pk, message, sig );
   BOOST_CHECK( restored.agree() );
   BOOST_CHECK_EQUAL( pq_verifier_disagreement_count, before + 1 );
}

// The mirror case: a secondary that wrongly rejects a valid signature is also
// detected.
BOOST_AUTO_TEST_CASE( broken_secondary_that_always_rejects_is_detected )
{
   BOOST_REQUIRE( dual_verification_available() );

   auto sk = mldsa87_private_key::generate();
   auto pk = sk.public_key();
   std::vector<char> message{ 'v', 'a', 'l', 'i', 'd' };
   auto sig = sk.sign( message );

   uint64_t before = pq_verifier_disagreement_count;
   {
      secondary_hook_scope hook( &stub_secondary_always_reject );
      auto stubbed = pq_dual_verify( pk, message, sig );
      BOOST_CHECK( stubbed.primary );
      BOOST_CHECK( !stubbed.secondary );
      BOOST_CHECK( !stubbed.agree() );
      BOOST_CHECK( !stubbed.verified() );
   }
   BOOST_CHECK_EQUAL( pq_verifier_disagreement_count, before + 1 );
}

#endif // FC_PQ_REQUIRE_DUAL_VERIFIER

BOOST_AUTO_TEST_CASE( pq_single_verify_works )
{
   auto sk = mldsa87_private_key::generate();
   auto pk = sk.public_key();

   std::vector<char> message = { 's', 'i', 'n', 'g', 'l', 'e', ' ', 't', 'e', 's', 't' };
   auto sig = sk.sign( message );

   BOOST_CHECK( pq_single_verify( pk, message, sig ) );

   // Wrong message must fail.
   std::vector<char> wrong_msg = { 'w', 'r', 'o', 'n', 'g' };
   BOOST_CHECK( !pq_single_verify( pk, wrong_msg, sig ) );
}

BOOST_AUTO_TEST_CASE( from_seed_works_on_openssl_backend )
{
#if defined(FC_PQ_BACKEND_OPENSSL)
   std::array<unsigned char, 32> seed = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                                          0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
                                          0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
                                          0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20 };

   auto sk = mldsa87_private_key::from_seed( seed );
   auto pk = sk.public_key();

   std::vector<char> msg = { 's', 'e', 'e', 'd', ' ', 't', 'e', 's', 't' };
   auto sig = sk.sign( msg );
   BOOST_CHECK( mldsa87_verify( pk, msg, sig ) );
#else
   // F7 policy: seed-based keygen is explicitly unsupported on non-OpenSSL
   // backends (mldsa87_private_key::from_seed throws). No runtime assertion
   // here; compile-only coverage of the F7 throw guard lives in the backend
   // source files themselves.
   BOOST_TEST_MESSAGE( "from_seed: explicit-unsupported on this backend (F7), skipping" );
#endif
}

BOOST_AUTO_TEST_CASE( copy_move_assignment_preserves_signing )
{
   auto sk1 = mldsa87_private_key::generate();

   // Copy assignment.
   mldsa87_private_key sk2 = sk1;
   auto pk2 = sk2.public_key();
   auto pk1 = sk1.public_key();
   BOOST_CHECK( pk1 == pk2 );

   // Move assignment.
   mldsa87_private_key sk3;
   sk3 = std::move( sk2 );
   auto pk3 = sk3.public_key();
   BOOST_CHECK( pk1 == pk3 );

   // Signing still works after copy/move.
   std::vector<char> msg = { 'm', 'o', 'v', 'e', ' ', 't', 'e', 's', 't' };
   auto sig = sk3.sign( msg );
   BOOST_CHECK( mldsa87_verify( pk3, msg, sig ) );

   // Reassign into an already-used key: the cached EVP_PKEY and once_flag
   // must be rebuilt for the new key material, not left stale.
   auto sk4 = mldsa87_private_key::generate();
   (void)sk4.sign( msg ); // initialize cache on sk4
   sk4 = sk1;
   BOOST_CHECK( sk4.public_key() == pk1 );
   auto sig4 = sk4.sign( msg );
   BOOST_CHECK( mldsa87_verify( pk1, msg, sig4 ) );
   auto other = mldsa87_private_key::generate();
   BOOST_CHECK( !mldsa87_verify( other.public_key(), msg, sig4 ) );

   // Same for ML-KEM keys: reuse caches after assignment without throwing or
   // using the previous key.
   auto k1 = mlkem1024_keypair();
   auto k2 = mlkem1024_keypair();
   auto enc1 = mlkem1024_encaps( k1.first );
   auto used_ek = k2.first;
   (void)mlkem1024_encaps( used_ek );
   used_ek = k1.first;
   auto enc_after = mlkem1024_encaps( used_ek );
   auto ss_after = mlkem1024_decaps( k1.second, enc_after.ciphertext );
   BOOST_CHECK_EQUAL_COLLECTIONS( ss_after.begin(), ss_after.end(),
                                  enc_after.shared_secret.begin(),
                                  enc_after.shared_secret.end() );

   auto used_dk = k2.second;
   (void)mlkem1024_decaps( used_dk, enc1.ciphertext ); // initialize cache
   used_dk = k1.second;
   auto ss1 = mlkem1024_decaps( k1.second, enc1.ciphertext );
   auto ss2 = mlkem1024_decaps( used_dk, enc1.ciphertext );
   BOOST_CHECK_EQUAL_COLLECTIONS( ss2.begin(), ss2.end(), ss1.begin(), ss1.end() );
}

BOOST_AUTO_TEST_SUITE_END()
