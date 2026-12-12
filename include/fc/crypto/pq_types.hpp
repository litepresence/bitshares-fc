#pragma once
#include <fc/fwd.hpp>
#include <fc/string.hpp>
#include <fc/io/raw_fwd.hpp>
#include <fc/crypto/base58.hpp>
#include <fc/crypto/mldsa.hpp>
#include <fc/crypto/mlkem.hpp>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace fc
{

// Hybrid signature: classical secp256k1 signature (65 B compact) + ML-DSA-87
// signature (4627 B), both verified during the transition window
// (Section 3.1). 65 + 4627 = 4692 bytes.
constexpr size_t HYBRID_SIGNATURE_SIZE = 4692;

// PQ-WIF prefix for PQ private key serialization (e.g., "PQ-WIF:base58data").
// Used consistently across witness plugin, wallet, and wallet_voting.
constexpr const char* PQ_WIF_PREFIX = "PQ-WIF:";

// Error message for malformed PQ private keys.
constexpr const char* PQ_INVALID_KEY_FORMAT =
    "Invalid PQ private key format. Expected PQ-WIF:base58data format or native FC variant.";

/**
 * Hybrid signature carrying both a classical secp256k1 signature and an
 * ML-DSA-87 signature. Data layout: [65-byte compact sig][4627-byte ML-DSA sig].
 * Both legs must verify during the hybrid transition.
 */
class hybrid_signature
{
   public:
      hybrid_signature();
      explicit hybrid_signature( const std::vector<char>& data ); // 4692 bytes
      explicit hybrid_signature( const char* data, size_t size );

      const std::vector<char>& data() const;
      size_t                   data_size() const { return HYBRID_SIGNATURE_SIZE; }

      bool operator==( const hybrid_signature& o ) const { return _data == o._data; }
      bool operator!=( const hybrid_signature& o ) const { return !(*this == o); }

      // Split accessors into the two legs.
      std::vector<char> classical_signature() const;   // first 65 bytes
      std::vector<char> mldsa87_signature() const;     // remaining 4627 bytes

   private:
      friend struct reflector<hybrid_signature>;
      std::vector<char> _data;
};

} // namespace fc

#include <fc/reflect/reflect.hpp>
FC_REFLECT( fc::hybrid_signature, (_data) )
