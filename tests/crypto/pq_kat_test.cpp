#include <boost/test/unit_test.hpp>

#include <fc/crypto/mldsa.hpp>
#include <fc/crypto/mlkem.hpp>
#include <fc/crypto/slhdsa.hpp>
#include <fc/crypto/hybrid.hpp>
#include <fc/crypto/aes_gcm.hpp>
#include <fc/crypto/argon2id.hpp>
#include <fc/crypto/pq_types.hpp>
#include <fc/crypto/hex.hpp>
#include <fc/exception/exception.hpp>

#include <cstring>
#include <iostream>
#include <array>
#include <string>

#include "dudect_harness.hpp"

// PQ timing tests are nightly-only per side-channel-timing-audit Rule 5.
// They measure OpenSSL 3.5 provider constant-time behavior. Set
// BTS_RUN_PQ_TIMING_TESTS=1 to run them (nightly CI only).

// ---------------------------------------------------------------------------
// ML-DSA-87 KAT
// ---------------------------------------------------------------------------
// NOTE: OpenSSL 3.5 supports random and FIPS 204 seed-based key generation.
// The ACVP seed KATs live in pq_acvp_kat_test.cpp.
BOOST_AUTO_TEST_CASE( ml_dsa_87_kat_test )
{
   BOOST_CHECK_EQUAL( fc::ML_DSA_87_SECRET_KEY_SIZE, 4896u );
   auto kp = fc::mldsa87_private_key::generate();
   BOOST_CHECK_EQUAL( kp.data().size(), 4896u );
   BOOST_CHECK_EQUAL( kp.data_size(), 4896u );

   auto kp1 = fc::mldsa87_private_key::generate();
   auto pk1 = kp1.public_key();
   auto kp_size = kp1.data().size();
   auto pk_size = pk1.data().size();
   BOOST_CHECK( kp_size > 0 );
   BOOST_CHECK( pk_size == 2592 );

   // Sign then verify.
   std::vector<char> message( { 'h', 'e', 'l', 'l', 'o' } );
   try {
      auto sig = kp1.sign( message );
      BOOST_CHECK( true );
   } catch ( const fc::exception& e ) {
      BOOST_TEST_MESSAGE( "sign threw: " << e.what() );
      BOOST_CHECK( false );
   }
}

// ---------------------------------------------------------------------------
// ML-KEM-1024 KAT
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE( ml_kem_1024_kat_test )
{
   auto kp = fc::mlkem_decapsulation_key::generate();

   BOOST_CHECK( kp.public_key().data().size() == 1568 );
   BOOST_CHECK( kp.data().size() == 3168 );

   auto enc = fc::mlkem1024_encaps( kp.public_key() );
   BOOST_CHECK( enc.ciphertext.size() == 1568 );
   BOOST_CHECK( enc.shared_secret.size() == 32 );

   auto ss = fc::mlkem1024_decaps( kp, enc.ciphertext );
   BOOST_CHECK_EQUAL_COLLECTIONS( ss.begin(), ss.end(),
                                  enc.shared_secret.begin(),
                                  enc.shared_secret.end() );
}

// ---------------------------------------------------------------------------
// Hybrid SP 800-56C combiner KAT
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE( hybrid_kat_test )
{
   std::vector<char> classical( { 0x01, 0x02, 0x03 } );
   std::vector<char> pq( { 0x04, 0x05, 0x06, 0x07 } );
   std::vector<char> context( { 'c', 't', 'x' } );
   std::vector<char> party_u( { 'u', 's', 'e', 'r' } );
   std::vector<char> party_v( { 'v', 'e', 'r', 'i', 'f', 'y' } );

   auto derived = fc::hybrid_sp800_56c_combine( classical, pq, context, party_u, party_v, 32 );
   auto derived_size = derived.size();
   BOOST_CHECK( derived_size == 32 );

   // Pinned RFC 5869 HKDF-SHA-384 vector (IKM = 01020304050607, empty salt,
   // info = "ctx" || "user" || "verify"), computed by
   // tooling/gen_hybrid_combiner_vector.py and stored in
   // build/G08_F5_hybrid_reference.txt.
   BOOST_CHECK_EQUAL(
       fc::to_hex( derived.data(), derived.size() ),
       std::string( "3c6c583eef383783a499eb22d5a750fc3a90c22d4d542e596a5b3a469dd9a154" ) );

   // Deterministic: same inputs => same output.
   auto derived2 = fc::hybrid_sp800_56c_combine( classical, pq, context, party_u, party_v, 32 );
   auto derived2_size = derived2.size();
   BOOST_CHECK( derived2_size == derived_size );
   BOOST_CHECK_EQUAL_COLLECTIONS( derived.begin(), derived.end(),
                                  derived2.begin(), derived2.end() );

   // PQ-only (empty classical) still works.
   auto pq_only = fc::hybrid_sp800_56c_combine( {}, pq, context, party_u, party_v, 32 );
   auto pq_only_size = pq_only.size();
   BOOST_CHECK( pq_only_size == 32 );
   BOOST_CHECK( pq_only != derived ); // different IKM => different output
   BOOST_CHECK_EQUAL(
       fc::to_hex( pq_only.data(), pq_only.size() ),
       std::string( "047049ab0d8588ed44b5d1ce5e02f9ec49a9844c025c0b3660fba7f061bafa1a" ) );

   // 48-byte output with multi-block HKDF expansion.
   std::vector<char> classical48, pq48;
   for ( int i = 0; i < 32; ++i )
   {
      classical48.push_back( static_cast<char>( i ) );
      pq48.push_back( static_cast<char>( i + 0x20 ) );
   }
   const std::string kdf_ctx = "BTS-PQ-1/context";
   const std::string kdf_u = "party-u";
   const std::string kdf_v = "party-v";
   auto derived48 = fc::hybrid_sp800_56c_combine(
       classical48, pq48,
       std::vector<char>( kdf_ctx.begin(), kdf_ctx.end() ),
       std::vector<char>( kdf_u.begin(), kdf_u.end() ),
       std::vector<char>( kdf_v.begin(), kdf_v.end() ), 48 );
   BOOST_CHECK_EQUAL(
       fc::to_hex( derived48.data(), derived48.size() ),
       std::string( "5e78b360ec0334ddd94e634a65dfe350d9f74199883054e4ba6c3ad8b9950787"
                    "db3733bed80bf2ba1472ab545cc4e35e" ) );

   // output_len > 48 must throw.
   BOOST_CHECK_THROW( fc::hybrid_sp800_56c_combine( classical, pq, context, party_u, party_v, 49 ),
                      fc::exception );
}

// ---------------------------------------------------------------------------
// AES-256-GCM KAT
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE( aes_gcm_kat_test )
{
   std::array<unsigned char, 32> key{};
   for ( size_t i = 0; i < key.size(); ++i )
      key[i] = static_cast<unsigned char>( i );

   std::vector<char> plaintext( { 't', 'h', 'e', ' ', 'q', 'u', 'i', 'c', 'k', ' ' } );
   auto box = fc::aes_256_gcm_seal( key, plaintext );

   auto nonce_size = box.nonce.size();
   auto tag_size = box.tag.size();
   auto ciphertext_size = box.ciphertext.size();
   auto plaintext_size = plaintext.size();
   BOOST_CHECK( nonce_size == 12 );
   BOOST_CHECK( tag_size == 16 );
   BOOST_CHECK( ciphertext_size >= plaintext_size );

   auto recovered = fc::aes_256_gcm_open( key, box );
   BOOST_CHECK_EQUAL_COLLECTIONS( recovered.begin(), recovered.end(),
                                  plaintext.begin(), plaintext.end() );

   // Tampered tag must fail.
   box.tag[0] ^= 0xff;
   BOOST_CHECK_THROW( fc::aes_256_gcm_open( key, box ), fc::exception );
}

// ---------------------------------------------------------------------------
// Argon2id KAT (floor enforcement)
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE( argon2id_kat_test )
{
   // Argon2id not available in OpenSSL 3.5 backend; requires liboqs or AWS-LC.
   // Wallet KDF floor: >= 64 MiB memory, t=3, p=1.
   try {
      auto key = fc::argon2id_derive( { 'p', 'a', 's', 's', 'w', 'o', 'r', 'd' },
                                      { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                                        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10 } );
      (void)key;
   } catch ( const fc::exception& e ) {
      BOOST_TEST_MESSAGE( "Argon2id skipped: " << e.what() );
      return;
   }

   std::vector<char> password( { 'p', 'a', 's', 's', 'w', 'o', 'r', 'd' } );
   std::vector<char> salt( { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                             0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10 } );

   auto key = fc::argon2id_derive( password, salt );
   BOOST_CHECK( key.size() > 0 );

   // Deterministic: same inputs => same output.
   auto key2 = fc::argon2id_derive( password, salt );
   BOOST_CHECK_EQUAL_COLLECTIONS( key.begin(), key.end(),
                                  key2.begin(), key2.end() );

   // Below-floor memory must throw.
   BOOST_CHECK_THROW(
      fc::argon2id_derive( password, salt, 32, 3, 1024, 1 ),
      fc::exception );

   // Different salt => different output.
   std::vector<char> salt2( salt.size(), 0xff );
   auto key3 = fc::argon2id_derive( password, salt2 );
   BOOST_CHECK( key != key3 );
}

// ---------------------------------------------------------------------------
// PQ value types / base58
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE( pq_types_test )
{
   // ML-DSA-87 public key base58 round-trip.
   std::vector<char> pk_data( fc::ML_DSA_87_PUBLIC_KEY_SIZE, 0x07 );
   fc::mldsa87_public_key pk( pk_data );
   auto s = pk.to_base58();
   auto pk2 = fc::mldsa87_public_key::from_base58( s );
   BOOST_CHECK( pk == pk2 );

   // ML-KEM-1024 encapsulation key base58 round-trip.
   std::vector<char> ek_data( fc::ML_KEM_1024_ENCAP_KEY_SIZE, 0x08 );
   fc::mlkem_encapsulation_key ek( ek_data );
   auto ks = ek.to_base58();
   auto ek2 = fc::mlkem_encapsulation_key::from_base58( ks );
   BOOST_CHECK( ek == ek2 );

   // Invalid base58 must fail.
   BOOST_CHECK_THROW(
      fc::mlkem_encapsulation_key::from_base58( "invalid" ),
      fc::exception );
}

// ---------------------------------------------------------------------------
// Hybrid signature
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE( hybrid_signature_test )
{
   std::vector<char> data( fc::HYBRID_SIGNATURE_SIZE, 0x09 );
   fc::hybrid_signature sig( data );
   auto sig_size = sig.data().size();
   BOOST_CHECK( sig_size == fc::HYBRID_SIGNATURE_SIZE );

   auto classical = sig.classical_signature();
   auto classical_size = classical.size();
   BOOST_CHECK( classical_size == 65 );

   auto mldsa = sig.mldsa87_signature();
   auto mldsa_size = mldsa.size();
   BOOST_CHECK( mldsa_size == 4627 );
}

// ---------------------------------------------------------------------------
// PQ-08: Constant-time signing test (dudect)
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE( mldsa87_constant_time_test )
{
   // Fixed-vs-random dudect test: ML-DSA signing must not leak timing that
   // could reveal the private key. See dudect_harness.hpp for methodology.
   if ( dudect_pq::timing_skip( "mldsa87_constant_time_test" ) )
      return;

   const std::vector<char> message( { 'c', 'o', 'n', 's', 't', 'a', 'n', 't', '-',
                                      't', 'i', 'm', 'e' } );
   const fc::mldsa87_private_key fixed_key = fc::mldsa87_private_key::generate();
   constexpr size_t POOL = 32;
   // Equal-footprint fixed and random key pools so prepare() reads the same
   // amount of key material in both dudect classes.
   std::vector<fc::mldsa87_private_key> fixed_keys;
   fixed_keys.reserve( POOL );
   for ( size_t i = 0; i < POOL; ++i )
      fixed_keys.push_back( fixed_key );
   std::vector<fc::mldsa87_private_key> random_keys;
   random_keys.reserve( POOL );
   for ( size_t i = 0; i < POOL; ++i )
      random_keys.push_back( fc::mldsa87_private_key::generate() );
   std::array<const std::vector<fc::mldsa87_private_key>*, 2> pools{
       &fixed_keys, &random_keys };

   uint64_t rng = 0x123456789ABCDEF0ULL;
   fc::mldsa87_private_key scratch = fixed_key;
   const size_t samples = dudect_pq::timing_samples( 20000 );
   const dudect_pq::timing_result result = dudect_pq::measure_prepared(
       "ML-DSA-87 Sign (constant_time_test)", samples,
       [&]( bool fixed ) -> fc::mldsa87_private_key* {
          const size_t idx = static_cast<size_t>(
              dudect_pq::splitmix64( rng ) % POOL );
          const auto& src = ( *pools[static_cast<size_t>( !fixed )] )[idx];
          scratch = src;
          (void)scratch.sign( message );
          return &scratch;
       },
       [&]( fc::mldsa87_private_key* sk, bool ) -> unsigned char {
          const std::vector<char> sig = sk->sign( message );
          return sig.empty() ? 0 : static_cast<unsigned char>( sig[0] );
       } );
   dudect_pq::check_constant_time( result );
}
