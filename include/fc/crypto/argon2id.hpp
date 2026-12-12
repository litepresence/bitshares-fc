#pragma once
#include <fc/fwd.hpp>
#include <fc/string.hpp>
#include <cstddef>
#include <cstdint>
#include <vector>
#include <string>

namespace fc
{

// Argon2id password KDF parameters (Section 3.4 / wallet KDF floor).
// memory_cost is expressed in KiB: 64 MiB = 65536 KiB.
constexpr uint32_t ARGON2ID_DEFAULT_TIME_COST   = 3;
constexpr uint32_t ARGON2ID_DEFAULT_MEMORY_COST = 65536; // KiB (64 MiB)
constexpr uint32_t ARGON2ID_DEFAULT_PARALLELISM = 1;
constexpr size_t   ARGON2ID_DEFAULT_OUTPUT_LEN  = 32;
constexpr size_t   ARGON2ID_MIN_MEMORY_COST_KIB = 65536; // >= 64 MiB floor

// Argon2id tiers for wallet v2 and PQ key derivation.
enum class argon2_tier
{
   light,  // 64 MiB, t=3, p=1 — browser and low value
   high,   // 256 MiB, t=3, p=1 — high value and protected profile
};

// Account-bound salt prefixes per tier.
inline const char* argon2_salt_prefix( argon2_tier tier )
{
   return tier == argon2_tier::light ? "BTS-PQ-LIGHT/v1/" : "BTS-PQ-HIGH/v1/";
}

// Entropy floor: 60 bits for the light tier, 80 bits for the high tier.
// Spec §7.2 also sets a 12-character minimum for the light tier, enforced in
// entropy_meets_floor().
constexpr uint32_t ARGON2ID_LIGHT_TIER_ENTROPY_FLOOR_BITS = 60;
constexpr uint32_t ARGON2ID_HIGH_TIER_ENTROPY_FLOOR_BITS = 80;

/**
 * Argon2id password key derivation function.
 *
 * Wraps a native Argon2id backend (libsodium / libcrypt / liboqs when available).
 * Memory-hard, designed to resist GPU/ASIC attacks. Used for wallet v2
 * passphrase hardening (JS/WP-J3 mirror) and PQ key derivation salts.
 *
 * All repos implement identically: >= 64 MiB memory, t=3, p=1 floor.
 */
std::vector<char> argon2id_derive( const std::vector<char>& password,
                                   const std::vector<char>& salt,
                                   size_t                   output_len = ARGON2ID_DEFAULT_OUTPUT_LEN,
                                   uint32_t                 time_cost  = ARGON2ID_DEFAULT_TIME_COST,
                                   uint32_t                 memory_kib = ARGON2ID_DEFAULT_MEMORY_COST,
                                   uint32_t                 parallelism= ARGON2ID_DEFAULT_PARALLELISM );

/**
 * Tiered Argon2id hash with account-bound salt.
 *
 * Builds the salt as "<prefix>/" || account_name where prefix is
 * "BTS-PQ-LIGHT/v1/" for light tier or "BTS-PQ-HIGH/v1/" for high tier.
 *
 * @param password  User passphrase
 * @param account   Account name (bound to the salt)
 * @param tier      Light (64 MiB) or high (256 MiB)
 * @return 32-byte derived key
 */
std::vector<char> argon2id_hash( const std::string& password,
                                 const std::string& account,
                                 argon2_tier        tier );

/**
 * Check whether a password meets the entropy floor for the given tier.
 *
 * High tier requires >= 80 bits of entropy. Light tier has no floor.
 *
 * @param password User passphrase
 * @param bits     Required entropy bits (80 for high tier)
 * @return true if password entropy meets the floor
 */
bool entropy_meets_floor( const std::string& password, uint32_t bits );

} // namespace fc
