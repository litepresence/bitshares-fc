#pragma once
#include <fc/fwd.hpp>
#include <fc/string.hpp>
#include <cstddef>
#include <cstdint>
#include <ostream>
#include <vector>
#include <array>

namespace fc
{

// SLH-DSA agility variants (FIPS 205). Registry-only; never used for account keys.
// SLH-DSA is stateless. The registry-only restriction is policy: this program
// limits SLH-DSA to the agility slot and release signing.
enum class slhdsa_variant
{
   slhdsa_128s,
   slhdsa_256s
};

inline std::ostream& operator<<( std::ostream& os, slhdsa_variant v )
{
   switch ( v )
   {
      case slhdsa_variant::slhdsa_128s: return os << "slhdsa_128s";
      case slhdsa_variant::slhdsa_256s: return os << "slhdsa_256s";
   }
   return os << "slhdsa_variant_unknown";
}

constexpr size_t SLH_DSA_128S_PUBLIC_KEY_SIZE  = 32;
constexpr size_t SLH_DSA_128S_SECRET_KEY_SIZE  = 64;
constexpr size_t SLH_DSA_128S_SIGNATURE_SIZE   = 7856;   // exact; FIPS 205 table 2

constexpr size_t SLH_DSA_256S_PUBLIC_KEY_SIZE  = 64;
constexpr size_t SLH_DSA_256S_SECRET_KEY_SIZE  = 128;
constexpr size_t SLH_DSA_256S_SIGNATURE_SIZE   = 29792;  // exact; FIPS 205 table 2

/**
 * SLH-DSA public key. Agility registry entry only — not for account authority keys.
 */
class slhdsa_public_key
{
   public:
      slhdsa_public_key() : _variant( slhdsa_variant::slhdsa_128s ), _data() {}
      explicit slhdsa_public_key( slhdsa_variant v, const std::vector<char>& data );
      explicit slhdsa_public_key( slhdsa_variant v, const char* data, size_t size );

      const std::vector<char>& data() const;
      size_t                   data_size() const;
      slhdsa_variant           variant() const;

      bool operator==( const slhdsa_public_key& o ) const { return _variant == o._variant && _data == o._data; }
      bool operator!=( const slhdsa_public_key& o ) const { return !(*this == o); }

   private:
      friend struct reflector<slhdsa_public_key>;
      slhdsa_variant _variant;
      std::vector<char> _data;
};

/**
 * SLH-DSA private key. Agility registry entry only — not for account authority keys.
 */
class slhdsa_private_key
{
   public:
      explicit slhdsa_private_key( slhdsa_variant v, const std::vector<char>& data );
      explicit slhdsa_private_key( slhdsa_variant v, const char* data, size_t size );

      const std::vector<char>& data() const;
      size_t                   data_size() const;
      slhdsa_variant           variant() const;

      bool operator==( const slhdsa_private_key& o ) const { return _variant == o._variant && _data == o._data; }
      bool operator!=( const slhdsa_private_key& o ) const { return !(*this == o); }

   private:
      friend struct reflector<slhdsa_private_key>;
      slhdsa_variant _variant;
      std::vector<char> _data;
};

// Sign a message. context_slot is reserved for API compatibility and is not used
// (SLH-DSA is stateless).
std::vector<char> slhdsa_sign( const slhdsa_private_key& sk,
                               const std::vector<char>&  message,
                               [[maybe_unused]] size_t&  context_slot );

bool slhdsa_verify( const slhdsa_public_key& pk,
                    const std::vector<char>& message,
                    const std::vector<char>& signature );

} // namespace fc

#include <fc/reflect/reflect.hpp>
FC_REFLECT( fc::slhdsa_public_key, (_variant)(_data) )
FC_REFLECT( fc::slhdsa_private_key, (_variant)(_data) )
FC_REFLECT_ENUM( fc::slhdsa_variant, (slhdsa_128s)(slhdsa_256s) )
