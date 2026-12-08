#pragma once
#include <fc/io/raw_fwd.hpp>
#include <fc/crypto/mldsa.hpp>
#include <fc/crypto/mlkem.hpp>
#include <fc/crypto/slhdsa.hpp>
#include <fc/crypto/pq_types.hpp>
#include <fc/exception/exception.hpp>

namespace fc { namespace raw {

//------------------------------------------------------------------------------
// Exact-size canonical codecs for PQ key and signature types.
// Each type reads/writes a fixed byte count with NO length prefix.
// Variable-length SLH-DSA reads its parameter-set byte first, then the exact
// size implied by that byte.
//------------------------------------------------------------------------------

// ML-DSA-87 public key: exactly 2592 bytes
template<typename Stream>
inline void pack( Stream& s, const fc::mldsa87_public_key& v, uint32_t _max_depth = FC_PACK_MAX_DEPTH )
{
   FC_ASSERT( _max_depth > 0 );
   s.write( v.data().data(), fc::ML_DSA_87_PUBLIC_KEY_SIZE );
}
template<typename Stream>
inline void unpack( Stream& s, fc::mldsa87_public_key& v, uint32_t _max_depth = FC_PACK_MAX_DEPTH )
{
   FC_ASSERT( _max_depth > 0 );
   FC_ASSERT( s.remaining() >= fc::ML_DSA_87_PUBLIC_KEY_SIZE,
              "insufficient bytes for mldsa87_public_key" );
   std::vector<char> data( fc::ML_DSA_87_PUBLIC_KEY_SIZE );
   s.read( data.data(), fc::ML_DSA_87_PUBLIC_KEY_SIZE );
   v = fc::mldsa87_public_key( data );
}

// ML-DSA-87 signature: exactly 4627 bytes
template<typename Stream>
inline void pack( Stream& s, const fc::mldsa87_signature& v, uint32_t _max_depth = FC_PACK_MAX_DEPTH )
{
   FC_ASSERT( _max_depth > 0 );
   s.write( v.data().data(), fc::ML_DSA_87_SIGNATURE_SIZE );
}
template<typename Stream>
inline void unpack( Stream& s, fc::mldsa87_signature& v, uint32_t _max_depth = FC_PACK_MAX_DEPTH )
{
   FC_ASSERT( _max_depth > 0 );
   FC_ASSERT( s.remaining() >= fc::ML_DSA_87_SIGNATURE_SIZE,
              "insufficient bytes for mldsa87_signature" );
   std::vector<char> data( fc::ML_DSA_87_SIGNATURE_SIZE );
   s.read( data.data(), fc::ML_DSA_87_SIGNATURE_SIZE );
   v = fc::mldsa87_signature( data );
}

// ML-KEM-1024 encapsulation key: exactly 1568 bytes
template<typename Stream>
inline void pack( Stream& s, const fc::mlkem_encapsulation_key& v, uint32_t _max_depth = FC_PACK_MAX_DEPTH )
{
   FC_ASSERT( _max_depth > 0 );
   s.write( v.data().data(), fc::ML_KEM_1024_ENCAP_KEY_SIZE );
}
template<typename Stream>
inline void unpack( Stream& s, fc::mlkem_encapsulation_key& v, uint32_t _max_depth = FC_PACK_MAX_DEPTH )
{
   FC_ASSERT( _max_depth > 0 );
   FC_ASSERT( s.remaining() >= fc::ML_KEM_1024_ENCAP_KEY_SIZE,
              "insufficient bytes for mlkem_encapsulation_key" );
   std::vector<char> data( fc::ML_KEM_1024_ENCAP_KEY_SIZE );
   s.read( data.data(), fc::ML_KEM_1024_ENCAP_KEY_SIZE );
   v = fc::mlkem_encapsulation_key( data );
}

// Hybrid signature: exactly 4692 bytes
template<typename Stream>
inline void pack( Stream& s, const fc::hybrid_signature& v, uint32_t _max_depth = FC_PACK_MAX_DEPTH )
{
   FC_ASSERT( _max_depth > 0 );
   s.write( v.data().data(), fc::HYBRID_SIGNATURE_SIZE );
}
template<typename Stream>
inline void unpack( Stream& s, fc::hybrid_signature& v, uint32_t _max_depth = FC_PACK_MAX_DEPTH )
{
   FC_ASSERT( _max_depth > 0 );
   FC_ASSERT( s.remaining() >= fc::HYBRID_SIGNATURE_SIZE,
              "insufficient bytes for hybrid_signature" );
   std::vector<char> data( fc::HYBRID_SIGNATURE_SIZE );
   s.read( data.data(), fc::HYBRID_SIGNATURE_SIZE );
   v = fc::hybrid_signature( data );
}

// SLH-DSA public key: variable by parameter-set byte (32 or 64 bytes)
template<typename Stream>
inline void pack( Stream& s, const fc::slhdsa_public_key& v, uint32_t _max_depth = FC_PACK_MAX_DEPTH )
{
   FC_ASSERT( _max_depth > 0 );
   auto vt = v.variant();
   uint8_t pset = ( vt == fc::slhdsa_variant::slhdsa_128s ) ? 0x00 : 0x01;
   s.write( (const char*)&pset, 1 );
   s.write( v.data().data(), v.data_size() );
}
template<typename Stream>
inline void unpack( Stream& s, fc::slhdsa_public_key& v, uint32_t _max_depth = FC_PACK_MAX_DEPTH )
{
   FC_ASSERT( _max_depth > 0 );
   uint8_t pset = 0;
   s.read( (char*)&pset, 1 );
   size_t key_size = ( pset == 0x00 )
       ? fc::SLH_DSA_128S_PUBLIC_KEY_SIZE
       : fc::SLH_DSA_256S_PUBLIC_KEY_SIZE;
   FC_ASSERT( s.remaining() >= key_size,
              "insufficient bytes for slhdsa_public_key" );
   std::vector<char> data( key_size );
   s.read( data.data(), key_size );
   v = fc::slhdsa_public_key( pset == 0x00 ? fc::slhdsa_variant::slhdsa_128s
                                            : fc::slhdsa_variant::slhdsa_256s,
                              data );
}

// pack_size: exact-size return (no runtime stream needed)
inline size_t pack_size( const fc::mldsa87_public_key&  v )
{ return fc::ML_DSA_87_PUBLIC_KEY_SIZE; }
inline size_t pack_size( const fc::mldsa87_signature& v )
{ return fc::ML_DSA_87_SIGNATURE_SIZE; }
inline size_t pack_size( const fc::mlkem_encapsulation_key& v )
{ return fc::ML_KEM_1024_ENCAP_KEY_SIZE; }
inline size_t pack_size( const fc::hybrid_signature& v )
{ return fc::HYBRID_SIGNATURE_SIZE; }

// SLH-DSA: pack_size depends on variant
inline size_t pack_size( const fc::slhdsa_public_key& v )
{
   return 1 + ( v.variant() == fc::slhdsa_variant::slhdsa_128s
                ? fc::SLH_DSA_128S_PUBLIC_KEY_SIZE
                : fc::SLH_DSA_256S_PUBLIC_KEY_SIZE );
}

}} // namespace fc::raw
