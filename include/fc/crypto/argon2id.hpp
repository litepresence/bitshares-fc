#pragma once
#include <fc/fwd.hpp>
#include <fc/string.hpp>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace fc
{

// Argon2id password KDF parameters (Section 3.4 / wallet KDF floor).
// memory_cost is expressed in KiB: 64 MiB = 65536 KiB.
constexpr uint32_t ARGON2ID_DEFAULT_TIME_COST   = 3;
constexpr uint32_t ARGON2ID_DEFAULT_MEMORY_COST = 65536; // KiB (64 MiB)
constexpr uint32_t ARGON2ID_DEFAULT_PARALLELISM = 1;
constexpr size_t   ARGON2ID_DEFAULT_OUTPUT_LEN  = 32;
constexpr size_t   ARGON2ID_MIN_MEMORY_COST_KIB = 65536; // >= 64 MiB floor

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

} // namespace fc
