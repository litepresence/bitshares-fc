#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include <optional>
#include <fc/fwd.hpp>

namespace fc
{

/**
 * BIP-350 bech32m codec for BitShares addresses.
 *
 * HRP: "bts"
 * Payload: exactly 20 bytes (e.g., a pq_key_hash identifier).
 * Encoding: 20 bytes = 160 bits = exactly 32 five-bit symbols, plus 6
 * checksum symbols = 38 symbols in the data part. Address form: "bts1" +
 * 38 symbols (42 characters total).
 * Checksum uses the bech32m constant 0x2bc830a3 (not classic bech32's 0x1).
 *
 * Decoding is case-insensitive. Per BIP-350, an address that mixes uppercase
 * and lowercase letters is invalid; only all-lowercase or all-uppercase is
 * accepted.
 *
 * Note: the task sketch mentioned a 26-symbol data part, but 20 bytes encode
 * to 32 five-bit symbols under BIP-350, so the data part is 38 symbols
 * (32 data + 6 checksum). The implementation follows BIP-350 so that
 * to_bts_address() and from_bts_address() round-trip.
 */

/**
 * Encodes 20 bytes as a bech32m address with HRP "bts" ("bts1...").
 * Throws fc::exception when hash20 does not contain exactly 20 bytes.
 */
std::string to_bts_address( const std::vector<unsigned char>& hash20 );

/**
 * Decodes a bech32m "bts1..." address back to 20 bytes.
 * Returns nullopt on invalid input (bad charset, bad HRP, bad checksum,
 * mixed case, or payload other than 20 bytes).
 */
std::optional<std::vector<unsigned char>> from_bts_address( const std::string& addr );

/**
 * Returns true when addr is a valid bech32m "bts1..." address encoding
 * exactly 20 bytes.
 */
bool is_valid_bts_address( const std::string& addr );

} // namespace fc
