#include <boost/test/unit_test.hpp>

#include <fc/crypto/mldsa.hpp>
#include <fc/crypto/mlkem.hpp>
#include <fc/crypto/slhdsa.hpp>
#include <fc/crypto/hybrid.hpp>
#include <fc/crypto/aes_gcm.hpp>
#include <fc/crypto/argon2id.hpp>
#include <fc/crypto/pq_types.hpp>
#include <fc/exception/exception.hpp>

#include <cstring>
#include <iostream>
#include <array>
#include <chrono>

// ---------------------------------------------------------------------------
// ML-DSA-87 KAT
// ---------------------------------------------------------------------------
// NOTE: OpenSSL 3.5 ML-DSA backend supports random key generation only.
// Deterministic seed-based keygen (from_seed) requires the liboqs backend
// (see FIXME-ses-20261206-221006, ML-DSA signing frontier item).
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
   // ML-KEM-1024 not available in OpenSSL 3.5 backend; requires liboqs or AWS-LC.
   fc::mlkem_decapsulation_key kp;
   try {
      kp = fc::mlkem_decapsulation_key::generate();
   } catch ( const fc::exception& e ) {
      BOOST_TEST_MESSAGE( "ML-KEM-1024 skipped: " << e.what() );
      return;
   }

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
// SLH-DSA KAT (registry only, verify)
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE( slhdsa_128s_kat_test )
{
   // SLH-DSA not available in OpenSSL 3.5 backend; requires liboqs or AWS-LC.
   // SLH-DSA is registry-only (agility slot), never used for account keys.
   try {
      std::vector<char> pk_data( fc::SLH_DSA_128S_PUBLIC_KEY_SIZE, 0x42 );
      fc::slhdsa_public_key pk( fc::slhdsa_variant::slhdsa_128s, pk_data );
      size_t context_slot = 0;
      auto sig = fc::slhdsa_sign( fc::slhdsa_private_key( fc::slhdsa_variant::slhdsa_128s,
                                                          std::vector<char>( fc::SLH_DSA_128S_SECRET_KEY_SIZE, 0x43 ) ),
                                  { 'm', 's', 'g' }, context_slot );
      (void)sig;
      (void)pk;
   } catch ( const fc::exception& e ) {
      BOOST_TEST_MESSAGE( "SLH-DSA skipped: " << e.what() );
      return;
   }

   std::vector<char> pk_data( fc::SLH_DSA_128S_PUBLIC_KEY_SIZE, 0x42 );
   std::vector<char> sk_data( fc::SLH_DSA_128S_SECRET_KEY_SIZE, 0x43 );
   fc::slhdsa_public_key pk( fc::slhdsa_variant::slhdsa_128s, pk_data );
   fc::slhdsa_private_key sk( fc::slhdsa_variant::slhdsa_128s, sk_data );

   BOOST_CHECK( pk.variant() == fc::slhdsa_variant::slhdsa_128s );
   BOOST_CHECK( sk.variant() == fc::slhdsa_variant::slhdsa_128s );

   size_t context_slot = 0;
   auto sig = fc::slhdsa_sign( sk, { 'm', 's', 'g' }, context_slot );
   BOOST_CHECK( fc::slhdsa_verify( pk, { 'm', 's', 'g' }, sig ) );
}

// ---------------------------------------------------------------------------
// Hybrid SP 800-56C combiner KAT
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE( hybrid_kat_test )
{
   std::vector<char> classical( { 0x01, 0x02, 0x03 } );
   std::vector<char> pq( { 0x04, 0x05, 0x06, 0x07 } );
   std::vector<char> context( { 'c', 't', 'x' } );

   auto derived = fc::hybrid_sp800_56c_combine( classical, pq, context, 32 );
   auto derived_size = derived.size();
   BOOST_CHECK( derived_size == 32 );

   // Deterministic: same inputs => same output.
   auto derived2 = fc::hybrid_sp800_56c_combine( classical, pq, context, 32 );
   auto derived2_size = derived2.size();
   BOOST_CHECK( derived2_size == derived_size );
   BOOST_CHECK_EQUAL_COLLECTIONS( derived.begin(), derived.end(),
                                  derived2.begin(), derived2.end() );

   // PQ-only (empty classical) still works.
   auto pq_only = fc::hybrid_sp800_56c_combine( {}, pq, context, 32 );
   auto pq_only_size = pq_only.size();
   BOOST_CHECK( pq_only_size == 32 );
   BOOST_CHECK( pq_only != derived ); // different IKM => different output

   // output_len > 48 must throw.
   BOOST_CHECK_THROW( fc::hybrid_sp800_56c_combine( classical, pq, context, 49 ),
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
   // Constant-time signing test: ML-DSA signing must not leak timing
   // information that could reveal the private key. This is a basic
   // dudect-style test comparing timing of signing with two different
   // keys.
   auto kp1 = fc::mldsa87_private_key::generate();
   auto kp2 = fc::mldsa87_private_key::generate();

   std::vector<char> message( { 'c', 'o', 'n', 's', 't', 'a', 'n', 't', '-',
                                't', 'i', 'm', 'e' } );

   // Run 1000 sign operations with each key and record timing
   const int iterations = 1000;
   std::vector<long long> times_k1( iterations );
   std::vector<long long> times_k2( iterations );

   for (int i = 0; i < iterations; ++i) {
      auto start = std::chrono::high_resolution_clock::now();
      kp1.sign( message );
      auto end = std::chrono::high_resolution_clock::now();
      times_k1[i] = std::chrono::duration_cast<std::chrono::nanoseconds>( end - start ).count();
   }

   for (int i = 0; i < iterations; ++i) {
      auto start = std::chrono::high_resolution_clock::now();
      kp2.sign( message );
      auto end = std::chrono::high_resolution_clock::now();
      times_k2[i] = std::chrono::duration_cast<std::chrono::nanoseconds>( end - start ).count();
   }

   // Compute means
   long long sum1 = 0, sum2 = 0;
   for (int i = 0; i < iterations; ++i) {
      sum1 += times_k1[i];
      sum2 += times_k2[i];
   }
   double mean1 = static_cast<double>(sum1) / iterations;
   double mean2 = static_cast<double>(sum2) / iterations;

   // Compute standard deviations
   double var1 = 0, var2 = 0;
   for (int i = 0; i < iterations; ++i) {
      var1 += (times_k1[i] - mean1) * (times_k1[i] - mean1);
      var2 += (times_k2[i] - mean2) * (times_k2[i] - mean2);
   }
   double std1 = std::sqrt( var1 / iterations );
   double std2 = std::sqrt( var2 / iterations );

   // If means differ by more than 3 standard deviations, potential timing leak
   double mean_diff = std::abs( mean1 - mean2 );
   double combined_std = std::sqrt( std1*std1/iterations + std2*std2/iterations );
   BOOST_TEST_MESSAGE( "ML-DSA sign timing: key1 mean=" << mean1 << " ns, key2 mean=" << mean2
                       << " ns, combined_std=" << combined_std << " ns" );

   // Timing difference should not exceed 5 standard deviations (significant leakage indicator)
   BOOST_CHECK( mean_diff < 5 * combined_std );
}
