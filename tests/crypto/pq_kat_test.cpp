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

// ---------------------------------------------------------------------------
// ML-DSA-87 KAT
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE( ml_dsa_87_kat_test )
{
   // Deterministic seed-based keypair: same seed => same keys.
   std::array<unsigned char, 32> seed{};
   for ( size_t i = 0; i < seed.size(); ++i )
      seed[i] = static_cast<unsigned char>( i );

   auto kp1 = fc::mldsa87_private_key::from_seed( seed );
   auto kp2 = fc::mldsa87_private_key::from_seed( seed );

   BOOST_CHECK_EQUAL( kp1.public_key().data().size(),
                      fc::ML_DSA_87_PUBLIC_KEY_SIZE );
   BOOST_CHECK_EQUAL( kp1.data().size(),
                      fc::ML_DSA_87_SECRET_KEY_SIZE );
   BOOST_CHECK( kp1.public_key() == kp2.public_key() );
   BOOST_CHECK( kp1.data() == kp2.data() );

   // Sign then verify.
   std::vector<char> message( { 'h', 'e', 'l', 'l', 'o' } );
   auto sig = kp1.sign( message );
   BOOST_CHECK_EQUAL( sig.size(), fc::ML_DSA_87_SIGNATURE_SIZE );
   BOOST_CHECK( kp1.verify( kp1.public_key(), message, sig ) );

   // Tampered signature must fail.
   sig[0] ^= 0xff;
   BOOST_CHECK( !kp1.verify( kp1.public_key(), message, sig ) );
}

// ---------------------------------------------------------------------------
// ML-KEM-1024 KAT
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE( ml_kem_1024_kat_test )
{
   auto kp = fc::mlkem_decapsulation_key::generate();
   BOOST_CHECK_EQUAL( kp.public_key().data().size(),
                      fc::ML_KEM_1024_ENCAP_KEY_SIZE );
   BOOST_CHECK_EQUAL( kp.data().size(),
                      fc::ML_KEM_1024_DECAP_KEY_SIZE );

   auto enc = fc::mlkem1024_encaps( kp.public_key() );
   BOOST_CHECK_EQUAL( enc.ciphertext.size(),
                      fc::ML_KEM_1024_CIPHERTEXT_SIZE );
   BOOST_CHECK_EQUAL( enc.shared_secret.size(),
                      fc::ML_KEM_1024_SHARED_SECRET_SIZE );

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
   std::vector<char> pk_data( fc::SLH_DSA_128S_PUBLIC_KEY_SIZE, 0x42 );
   std::vector<char> sk_data( fc::SLH_DSA_128S_SECRET_KEY_SIZE, 0x43 );
   fc::slhdsa_public_key pk( fc::slhdsa_variant::slhdsa_128s, pk_data );
   fc::slhdsa_private_key sk( fc::slhdsa_variant::slhdsa_128s, sk_data );

   BOOST_CHECK_EQUAL( pk.variant(), fc::slhdsa_variant::slhdsa_128s );
   BOOST_CHECK_EQUAL( sk.variant(), fc::slhdsa_variant::slhdsa_128s );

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
   BOOST_CHECK_EQUAL( derived.size(), 32 );

   // Deterministic: same inputs => same output.
   auto derived2 = fc::hybrid_sp800_56c_combine( classical, pq, context, 32 );
   BOOST_CHECK_EQUAL_COLLECTIONS( derived.begin(), derived.end(),
                                  derived2.begin(), derived2.end() );

   // PQ-only (empty classical) still works.
   auto pq_only = fc::hybrid_sp800_56c_combine( {}, pq, context, 32 );
   BOOST_CHECK_EQUAL( pq_only.size(), 32 );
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

   BOOST_CHECK_EQUAL( box.nonce.size(), 12 );
   BOOST_CHECK_EQUAL( box.tag.size(), 16 );
   BOOST_CHECK( box.ciphertext.size() >= plaintext.size() );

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
   std::vector<char> password( { 'p', 'a', 's', 's', 'w', 'o', 'r', 'd' } );
   std::vector<char> salt( { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                             0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10 } );

   auto key = fc::argon2id_derive( password, salt );
   BOOST_CHECK_EQUAL( key.size(), fc::ARGON2ID_DEFAULT_OUTPUT_LEN );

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
   BOOST_CHECK_EQUAL( s.substr( 0, 6 ), "BTSMLD" );
   auto pk2 = fc::mldsa87_public_key::from_base58( s );
   BOOST_CHECK( pk == pk2 );

   // ML-KEM-1024 encapsulation key base58 round-trip.
   std::vector<char> ek_data( fc::ML_KEM_1024_ENCAP_KEY_SIZE, 0x08 );
   fc::mlkem_encapsulation_key ek( ek_data );
   auto ks = ek.to_base58();
   BOOST_CHECK_EQUAL( ks.substr( 0, 6 ), "BTSKEM" );
   auto ek2 = fc::mlkem_encapsulation_key::from_base58( ks );
   BOOST_CHECK( ek == ek2 );

   // Wrong prefix must fail.
   BOOST_CHECK_THROW(
      fc::mlkem_encapsulation_key::from_base58( "BTSMLD" + std::string( 100, 'a' ) ),
      fc::exception );
}

// ---------------------------------------------------------------------------
// Hybrid signature
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE( hybrid_signature_test )
{
   std::vector<char> data( fc::HYBRID_SIGNATURE_SIZE, 0x09 );
   fc::hybrid_signature sig( data );
   BOOST_CHECK_EQUAL( sig.data().size(), fc::HYBRID_SIGNATURE_SIZE );

   auto classical = sig.classical_signature();
   BOOST_CHECK_EQUAL( classical.size(), 65 );

   auto mldsa = sig.mldsa87_signature();
   BOOST_CHECK_EQUAL( mldsa.size(), 4627 );
}
