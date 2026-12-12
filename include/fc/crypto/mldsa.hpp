#pragma once
#include <fc/fwd.hpp>
#include <fc/string.hpp>
#include <fc/io/raw_fwd.hpp>
#include <fc/crypto/base58.hpp>
#include <openssl/evp.h>
#include <mutex>
#include <cstddef>
#include <cstdint>
#include <vector>
#include <array>

namespace fc
{

// Key material sizes (FIPS 204 Table 3 for ML-DSA-87).
constexpr size_t ML_DSA_87_PUBLIC_KEY_SIZE  = 2592;
constexpr size_t ML_DSA_87_SECRET_KEY_SIZE  = 4896;
constexpr size_t ML_DSA_87_SIGNATURE_SIZE   = 4627;
constexpr size_t ML_DSA_87_SEED_SIZE        = 32;

// Base58 prefix for ML-DSA public keys (BTSMLD, SHA-384-truncated checksum).
constexpr char ML_DSA_87_BASE58_PREFIX[] = "BTSMLD";

/**
 * ML-DSA-87 public key (verification key).
 *
 * Mirrors the JS PublicKeyVariant tag 1 and the python-bitshares ML-DSA-87
 * public key. Raw data is 2592 bytes per FIPS 204.
 */
class mldsa87_public_key
{
   public:
      mldsa87_public_key();
      explicit mldsa87_public_key( const std::vector<char>& data ); // 2592 bytes
      explicit mldsa87_public_key( const char* data, size_t size );

      const std::vector<char>& data() const;
      size_t                   data_size() const { return ML_DSA_87_PUBLIC_KEY_SIZE; }

      bool operator==( const mldsa87_public_key& o ) const { return _data == o._data; }
      bool operator!=( const mldsa87_public_key& o ) const { return !(*this == o); }

      std::string to_base58() const;          // BTSMLD prefix, SHA-384-truncated checksum
      static mldsa87_public_key from_base58( const std::string& s );

   private:
      friend struct reflector<mldsa87_public_key>;
      std::vector<char> _data;
};

/**
 * ML-DSA-87 private key (signing key).
 *
 * Secret key data is 4896 bytes per FIPS 204. The OpenSSL provider applies
 * FIPS 204 hedged signing with its internal DRBG. Caller-supplied entropy is
 * reserved by the API but cannot be injected through EVP.
 */
class mldsa87_private_key
{
   public:
      mldsa87_private_key();
      mldsa87_private_key( const mldsa87_private_key& other );
      mldsa87_private_key( mldsa87_private_key&& other ) noexcept;
      mldsa87_private_key& operator=( const mldsa87_private_key& other );
      mldsa87_private_key& operator=( mldsa87_private_key&& other ) noexcept;
      static mldsa87_private_key generate();                                                  // hedged keygen from OS entropy
      static mldsa87_private_key from_seed( const std::array<unsigned char, 32>& seed );      // deterministic (FIPS 204)

      const std::vector<char>& data() const;            // OpenSSL-native secret key (4896 bytes with OpenSSL backend)
      size_t                   data_size() const { return ML_DSA_87_SECRET_KEY_SIZE; }  // FIPS 204 spec size: 4896 bytes

      mldsa87_public_key public_key() const;

      std::vector<char> sign( const std::vector<char>& message ) const; // hedged signing
      bool verify( const mldsa87_public_key& pk,
                   const std::vector<char>& message,
                   const std::vector<char>& signature ) const; // static-style verify

   private:
      friend struct reflector<mldsa87_private_key>;
      std::vector<char> _data;           // 4896-byte secret key
      std::vector<char> _pk_data;        // 2592-byte public key data

#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
      // Cached EVP_PKEY for constant-time signing (avoids key loading in timing loop)
      mutable std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> _pkey_cache;
      mutable std::once_flag _pkey_init_flag;
      void _init_pkey_cache() const;
#endif
};

// Hedged signing per FIPS 204. The OpenSSL backend uses its provider DRBG;
// extra_entropy is reserved and currently ignored.
std::vector<char> mldsa87_sign_hedged( const mldsa87_private_key& sk,
                                       const std::vector<char>&   message,
                                       const std::vector<char>&   extra_entropy );

bool mldsa87_verify( const mldsa87_public_key& pk,
                     const std::vector<char>&  message,
                     const std::vector<char>&  signature );

// AWS-LC native ML-DSA-87 verify (independent backend)
#if defined(FC_PQ_BACKEND_AWSLC)
bool aws_lc_mldsa87_verify( const mldsa87_public_key& pk,
                            const std::vector<char>&  message,
                            const std::vector<char>&  signature );
#endif

/**
 * ML-DSA-87 signature. Raw data is 4627 bytes per FIPS 204.
 */
class mldsa87_signature
{
   public:
      mldsa87_signature();
      explicit mldsa87_signature( const std::vector<char>& data ); // 4627 bytes
      explicit mldsa87_signature( const char* data, size_t size );

      const std::vector<char>& data() const;
      size_t                   data_size() const { return ML_DSA_87_SIGNATURE_SIZE; }

      bool operator==( const mldsa87_signature& o ) const { return _data == o._data; }
      bool operator!=( const mldsa87_signature& o ) const { return !(*this == o); }

   private:
      friend struct reflector<mldsa87_signature>;
      std::vector<char> _data;
};

} // namespace fc

#include <fc/reflect/reflect.hpp>
FC_REFLECT( fc::mldsa87_public_key, (_data) )
FC_REFLECT( fc::mldsa87_private_key, (_data)(_pk_data) )
FC_REFLECT( fc::mldsa87_signature, (_data) )
