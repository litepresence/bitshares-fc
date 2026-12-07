#pragma once
#include <cstddef>
#include <cstdint>
#include <array>
#include <vector>

namespace fc
{

/**
 * AES-256-GCM sealed box: nonce (12 B) || ciphertext || tag (16 B).
 *
 * Replaces CBC+checksum memo encryption (malleable append-only MAC) with an
 * authenticated AEAD construction. The checksum is now authenticated by GCM.
 */
struct aes_gcm_sealed_box
{
   std::vector<char> nonce;     // 12 bytes
   std::vector<char> ciphertext;
   std::vector<char> tag;       // 16 bytes
};

// Encrypt plaintext with AES-256-GCM (256-bit key, 96-bit nonce, 128-bit tag).
aes_gcm_sealed_box aes_256_gcm_seal( const std::array<unsigned char, 32>& key,
                                     const std::vector<char>&             plaintext,
                                     const std::vector<char>&             aad = {} );

std::vector<char> aes_256_gcm_open( const std::array<unsigned char, 32>& key,
                                    const aes_gcm_sealed_box&             box,
                                    const std::vector<char>&              aad = {} );

} // namespace fc
