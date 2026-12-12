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

// Key material sizes (FIPS 203 for ML-KEM-1024).
constexpr size_t ML_KEM_1024_ENCAP_KEY_SIZE      = 1568;
constexpr size_t ML_KEM_1024_DECAP_KEY_SIZE      = 3168;
constexpr size_t ML_KEM_1024_CIPHERTEXT_SIZE     = 1568;
constexpr size_t ML_KEM_1024_SHARED_SECRET_SIZE  = 32;
constexpr size_t ML_KEM_1024_SEED_SIZE           = 64;

// Base58 prefix for ML-KEM encapsulation keys (BTSKEM, SHA-384-truncated checksum).
constexpr char ML_KEM_1024_BASE58_PREFIX[] = "BTSKEM";

struct mlkem_encaps_result
{
   mlkem_encaps_result() = default;
   std::vector<char> ciphertext;   // 1568 bytes
   std::array<unsigned char, 32> shared_secret;
};

/**
 * ML-KEM-1024 encapsulation key (public key for key establishment).
 * Raw data is 1568 bytes per FIPS 203.
 */
class mlkem_encapsulation_key
{
   public:
      mlkem_encapsulation_key();
      explicit mlkem_encapsulation_key( const std::vector<char>& data ); // 1568 bytes
      explicit mlkem_encapsulation_key( const char* data, size_t size );
      mlkem_encapsulation_key( const mlkem_encapsulation_key& other );
      mlkem_encapsulation_key( mlkem_encapsulation_key&& other ) noexcept;
      mlkem_encapsulation_key& operator=( const mlkem_encapsulation_key& other );
      mlkem_encapsulation_key& operator=( mlkem_encapsulation_key&& other ) noexcept;

      const std::vector<char>& data() const;
      size_t                   data_size() const { return ML_KEM_1024_ENCAP_KEY_SIZE; }

      bool operator==( const mlkem_encapsulation_key& o ) const { return _data == o._data; }
      bool operator!=( const mlkem_encapsulation_key& o ) const { return !(*this == o); }

      std::string to_base58() const;          // BTSKEM prefix, SHA-384-truncated checksum
      static mlkem_encapsulation_key from_base58( const std::string& s );

#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
      // Cached EVP_PKEY for constant-time encapsulation
      mutable std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> _pkey_cache;
      mutable std::once_flag _pkey_init_flag;
      // Cached EVP_PKEY_CTX for constant-time encapsulation (avoids ctx creation in timing loop)
      mutable std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> _pctx_encaps_cache;
      mutable std::once_flag _pctx_encaps_init_flag;
      void _init_pkey_cache() const;
      EVP_PKEY* _get_pkey() const;
      void _init_pctx_encaps() const;
      EVP_PKEY_CTX* _get_pctx_encaps() const;
#endif

   private:
      friend struct reflector<mlkem_encapsulation_key>;
      std::vector<char> _data;
};

/**
 * ML-KEM-1024 decapsulation key (secret key).
 * Raw data is 3168 bytes per FIPS 203.
 */
class mlkem_decapsulation_key
{
   public:
      mlkem_decapsulation_key();
      mlkem_decapsulation_key( const mlkem_decapsulation_key& other );
      mlkem_decapsulation_key( mlkem_decapsulation_key&& other ) noexcept;
      mlkem_decapsulation_key& operator=( const mlkem_decapsulation_key& other );
      mlkem_decapsulation_key& operator=( mlkem_decapsulation_key&& other ) noexcept;
      static mlkem_decapsulation_key generate();                                                // from OS entropy
      static mlkem_decapsulation_key from_seed( const std::array<unsigned char, 64>& seed );  // deterministic
      static mlkem_decapsulation_key from_data( const std::vector<char>& dk );                 // 3168-byte dk, FIPS 203 layout: dkPKE||ek||H(ek)||z

      const std::vector<char>& data() const;            // 3168 bytes
      size_t                   data_size() const { return ML_KEM_1024_DECAP_KEY_SIZE; }

      mlkem_encapsulation_key public_key() const;

#if defined(FC_PQ_BACKEND_OPENSSL) || defined(FC_PQ_BACKEND_AWSLC)
      // Cached EVP_PKEY for constant-time decapsulation
      mutable std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> _pkey_cache;
      mutable std::once_flag _pkey_init_flag;
      // Cached EVP_PKEY_CTX for constant-time decapsulation (avoids ctx creation in timing loop)
      mutable std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> _pctx_decaps_cache;
      mutable std::once_flag _pctx_decaps_init_flag;
      void _init_pkey_cache() const;
      EVP_PKEY* _get_pkey() const;
      void _init_pctx_decaps() const;
      EVP_PKEY_CTX* _get_pctx_decaps() const;
#endif

   private:
      friend struct reflector<mlkem_decapsulation_key>;
      std::vector<char> _data;   // 3168-byte decapsulation key
      std::vector<char> _ek;     // 1568-byte encapsulation key (public key)
};

// Key generation.
std::pair< mlkem_encapsulation_key, mlkem_decapsulation_key > mlkem1024_keypair();
std::pair< mlkem_encapsulation_key, mlkem_decapsulation_key > mlkem1024_keypair_from_seed(
   const std::array<unsigned char, 64>& seed );

// Encapsulation: returns ciphertext + shared secret.
mlkem_encaps_result mlkem1024_encaps( const mlkem_encapsulation_key& ek );

// Decapsulation: returns shared secret.
std::array<unsigned char, 32> mlkem1024_decaps( const mlkem_decapsulation_key& dk,
                                                const std::vector<char>&       ct );

} // namespace fc

#include <fc/reflect/reflect.hpp>
FC_REFLECT( fc::mlkem_encapsulation_key, (_data) )
FC_REFLECT( fc::mlkem_decapsulation_key, (_data)(_ek) )
