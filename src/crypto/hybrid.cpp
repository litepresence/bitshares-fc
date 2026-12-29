#include <fc/crypto/hybrid.hpp>
#include <fc/crypto/hmac.hpp>
#include <fc/crypto/sha256.hpp>
#include <fc/exception/exception.hpp>
#include <fc/crypto/elliptic.hpp>
#include <fc/crypto/mlkem.hpp>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <cstring>
#include <cstdlib>
#include <vector>
#include <string>
#include <cstdint>

namespace fc {

#if !defined(FC_PQ_BACKEND_OPENSSL) && !defined(FC_PQ_BACKEND_AWSLC) && !defined(FC_PQ_BACKEND_LIBOQS)
#  define FC_PQ_BACKEND_OPENSSL 1
#endif

namespace detail {

//------------------------------------------------------------------------------
// EVID-4 / AX-R16: Minimal NFC normalization for brainkey strings.
//
// Without ICU, we handle the most common composition pattern: a base
// character followed by a combining diacritical mark (U+0300–U+036F) is
// composed into its precomposed form when such a mapping exists. This covers
// the NFC vs NFD equivalence required for cross-device brainkey recovery
// (e.g., "CAFÉ" U+00C9 vs "CAFE\u0301" U+0065 U+0301).
//
// Canonical ordering of combining marks is not implemented; in practice,
// brainkeys are ASCII or pre-normalized UTF-8 from the user's OS.
//------------------------------------------------------------------------------

namespace {

// UTF-8 decode: returns code point and advances pointer. Returns false on
// invalid sequence.
bool utf8_decode( const char*& p, const char* end, uint32_t& cp )
{
   unsigned char c = static_cast<unsigned char>( *p );
   if ( c < 0x80 )
   {
      cp = c;
      ++p;
      return true;
   }
   if ( (c & 0xE0) == 0xC0 )
   {
      if ( p + 1 >= end ) return false;
      cp = (c & 0x1F) << 6 | (static_cast<unsigned char>( p[1] ) & 0x3F);
      p += 2;
      return true;
   }
   if ( (c & 0xF0) == 0xE0 )
   {
      if ( p + 2 >= end ) return false;
      cp = (c & 0x0F) << 12 | (static_cast<unsigned char>( p[1] ) & 0x3F) << 6 |
           (static_cast<unsigned char>( p[2] ) & 0x3F);
      p += 3;
      return true;
   }
   if ( (c & 0xF8) == 0xF0 )
   {
      if ( p + 3 >= end ) return false;
      cp = (c & 0x07) << 18 | (static_cast<unsigned char>( p[1] ) & 0x3F) << 12 |
           (static_cast<unsigned char>( p[2] ) & 0x3F) << 6 |
           (static_cast<unsigned char>( p[3] ) & 0x3F);
      p += 4;
      return true;
   }
   return false;
}

// UTF-8 encode a code point into out.
void utf8_encode( uint32_t cp, std::vector<char>& out )
{
   if ( cp < 0x80 )
   {
      out.push_back( static_cast<char>( cp ) );
   }
   else if ( cp < 0x800 )
   {
      out.push_back( static_cast<char>( 0xC0 | (cp >> 6) ) );
      out.push_back( static_cast<char>( 0x80 | (cp & 0x3F) ) );
   }
   else if ( cp < 0x10000 )
   {
      out.push_back( static_cast<char>( 0xE0 | (cp >> 12) ) );
      out.push_back( static_cast<char>( 0x80 | ((cp >> 6) & 0x3F) ) );
      out.push_back( static_cast<char>( 0x80 | (cp & 0x3F) ) );
   }
   else
   {
      out.push_back( static_cast<char>( 0xF0 | (cp >> 18) ) );
      out.push_back( static_cast<char>( 0x80 | ((cp >> 12) & 0x3F) ) );
      out.push_back( static_cast<char>( 0x80 | ((cp >> 6) & 0x3F) ) );
      out.push_back( static_cast<char>( 0x80 | (cp & 0x3F) ) );
   }
}

// Is cp a combining diacritical mark (U+0300–U+036F)?
bool is_combining_mark( uint32_t cp )
{
   return cp >= 0x0300 && cp <= 0x036F;
}

// Compose a base character with a combining mark into a precomposed form,
// if such a mapping exists. Returns true and sets out_cp on success.
bool compose( uint32_t base, uint32_t mark, uint32_t& out_cp )
{
   // Common Latin compositions: base + combining mark -> precomposed
   // Only the most frequent diacritics: acute (0301), grave (0300),
   // circumflex (0302), tilde (0303), umlaut (0308), cedilla (0327).
   static const struct { uint32_t base; uint32_t mark; uint32_t composed; } table[] =
   {
      { 0x0041, 0x0301, 0x00C1 }, { 0x0061, 0x0301, 0x00E1 }, // A/a + acute
      { 0x0041, 0x0300, 0x00C0 }, { 0x0061, 0x0300, 0x00E0 }, // A/a + grave
      { 0x0041, 0x0302, 0x00C2 }, { 0x0061, 0x0302, 0x00E2 }, // A/a + circumflex
      { 0x0041, 0x0303, 0x00C3 }, { 0x0061, 0x0303, 0x00E3 }, // A/a + tilde
      { 0x0041, 0x0308, 0x00C4 }, { 0x0061, 0x0308, 0x00E4 }, // A/a + umlaut
      { 0x0045, 0x0301, 0x00C9 }, { 0x0065, 0x0301, 0x00E9 }, // E/e + acute
      { 0x0045, 0x0300, 0x00C8 }, { 0x0065, 0x0300, 0x00E8 }, // E/e + grave
      { 0x0045, 0x0302, 0x00CA }, { 0x0065, 0x0302, 0x00EA }, // E/e + circumflex
      { 0x0045, 0x0303, 0x00CB }, { 0x0065, 0x0303, 0x00EB }, // E/e + tilde
      { 0x0045, 0x0308, 0x00CB }, { 0x0065, 0x0308, 0x00EB }, // E/e + umlaut (0x00CB = Ë)
      { 0x0049, 0x0301, 0x00CD }, { 0x0069, 0x0301, 0x00ED }, // I/i + acute
      { 0x0049, 0x0300, 0x00CC }, { 0x0069, 0x0300, 0x00EC }, // I/i + grave
      { 0x0049, 0x0302, 0x00CE }, { 0x0069, 0x0302, 0x00EE }, // I/i + circumflex
      { 0x0049, 0x0303, 0x00CF }, { 0x0069, 0x0303, 0x00CF }, // I/i + tilde
      { 0x0049, 0x0308, 0x00CF }, { 0x0069, 0x0308, 0x00CF }, // I/i + umlaut
      { 0x004F, 0x0301, 0x00D3 }, { 0x006F, 0x0301, 0x00F3 }, // O/o + acute
      { 0x004F, 0x0300, 0x00D2 }, { 0x006F, 0x0300, 0x00F2 }, // O/o + grave
      { 0x004F, 0x0302, 0x00D4 }, { 0x006F, 0x0302, 0x00F4 }, // O/o + circumflex
      { 0x004F, 0x0303, 0x00D5 }, { 0x006F, 0x0303, 0x00F5 }, // O/o + tilde
      { 0x004F, 0x0308, 0x00D6 }, { 0x006F, 0x0308, 0x00F6 }, // O/o + umlaut
      { 0x0055, 0x0301, 0x00DA }, { 0x0075, 0x0301, 0x00FA }, // U/u + acute
      { 0x0055, 0x0300, 0x00D9 }, { 0x0075, 0x0300, 0x00F9 }, // U/u + grave
      { 0x0055, 0x0302, 0x00DB }, { 0x0075, 0x0302, 0x00FB }, // U/u + circumflex
      { 0x0055, 0x0303, 0x00DC }, { 0x0075, 0x0303, 0x00DC }, // U/u + tilde
      { 0x0055, 0x0308, 0x00DC }, { 0x0075, 0x0308, 0x00FC }, // U/u + umlaut
      { 0x0043, 0x0327, 0x00C7 }, { 0x0063, 0x0327, 0x00E7 }, // C/c + cedilla
      { 0x004E, 0x0303, 0x00D1 }, { 0x006E, 0x0303, 0x00F1 }, // N/n + tilde
   };
   for ( const auto& entry : table )
   {
      if ( entry.base == base && entry.mark == mark )
      {
         out_cp = entry.composed;
         return true;
      }
   }
   return false;
}

} // namespace

// Normalize a UTF-8 string to NFC form (minimal implementation).
// Handles composition of base + combining mark for common Latin characters.
std::vector<char> normalize_brainkey_nfc( const std::vector<char>& input )
{
   std::vector<char> out;
   out.reserve( input.size() );

   const char* p = input.data();
   const char* end = p + input.size();

   while ( p < end )
   {
      uint32_t cp;
      if ( !utf8_decode( p, end, cp ) )
      {
         // Invalid UTF-8: copy byte as-is.
         out.push_back( *p++ );
         continue;
      }

      // If this is a base character followed by combining marks, try to compose.
      if ( !is_combining_mark( cp ) )
      {
         uint32_t composed = cp;
         bool changed = false;
         while ( p < end )
         {
            const char* save = p;
            uint32_t next_cp;
            if ( !utf8_decode( p, end, next_cp ) )
            {
               p = save;
               break;
            }
            if ( !is_combining_mark( next_cp ) )
            {
               p = save;
               break;
            }
            uint32_t composed_cp;
            if ( compose( composed, next_cp, composed_cp ) )
            {
               composed = composed_cp;
               changed = true;
            }
            else
            {
               // Cannot compose this mark; keep base and mark separate.
               // Push the base and re-decode the mark as a following char.
               p = save;
               break;
            }
         }
         utf8_encode( composed, out );
         if ( !changed )
         {
            // No combining marks were consumed; nothing more to do for this
            // base character (the loop will continue from p).
         }
      }
      else
      {
         // Leading combining mark without a base: pass through.
         utf8_encode( cp, out );
      }
   }

   return out;
}

// Forward declaration: hkdf_sha384_derive is defined below in namespace detail.
std::vector<char> hkdf_sha384_derive(
   const std::vector<char>& ikm,
   const std::vector<char>& salt,
   const std::vector<char>& info,
   size_t                   output_len );

} // namespace detail

void derive_pq_keys_from_brainkey(
   const std::vector<char>& brainkey_bytes,
   const std::vector<char>& chain_id,
   uint32_t                 account_index,
   const std::string&       role,
   const std::vector<char>& extra_entropy,
   std::vector<char>&       mldsa_seed_out,
   std::vector<char>&       mlkem_seed_out )
{
   // EVID-4 / AX-R16: NFC-normalize brainkey bytes before derivation so that
   // NFC and NFD forms of the same phrase produce identical seeds.
   std::vector<char> normalized = detail::normalize_brainkey_nfc( brainkey_bytes );

   // Build role_info = 'BTS-PQ-v1' || varuint(account_index) || role
   std::vector<char> role_info;
   const char prefix[] = "BTS-PQ-v1";
   role_info.insert( role_info.end(), prefix, prefix + sizeof(prefix) - 1 );

   // Encode account_index as varuint (LEB128)
   uint32_t idx = account_index;
   do
   {
      uint8_t byte = idx & 0x7F;
      idx >>= 7;
      if ( idx != 0 )
         byte |= 0x80;
      role_info.push_back( static_cast<char>( byte ) );
   } while ( idx != 0 );

   // Append role string
   role_info.insert( role_info.end(), role.begin(), role.end() );

   // Mix independent entropy into info if provided:
   // role_info || b"extra" || extra_entropy
   if ( !extra_entropy.empty() )
   {
      const char extra_label[] = "extra";
      role_info.insert( role_info.end(), extra_label, extra_label + sizeof(extra_label) - 1 );
      role_info.insert( role_info.end(), extra_entropy.begin(), extra_entropy.end() );
   }

   // Derive ML-DSA-87 seed: HKDF-SHA384(ikm=brainkey, salt=chain_id, info=role_info || "mldsa", L=32)
   // Distinct per-algorithm label provides domain separation (R9-005).
   {
      std::vector<char> mldsa_info = role_info;
      const char mldsa_label[] = "mldsa";
      mldsa_info.insert( mldsa_info.end(), mldsa_label, mldsa_label + sizeof(mldsa_label) - 1 );
      mldsa_seed_out = detail::hkdf_sha384_derive( normalized, chain_id, mldsa_info, 32 );
   }

   // Derive ML-KEM-1024 seed: HKDF-SHA384(ikm=brainkey, salt=chain_id, info=role_info || "mlkem", L=64)
   // Distinct per-algorithm label provides domain separation (R9-005).
   {
      std::vector<char> mlkem_info = role_info;
      const char mlkem_label[] = "mlkem";
      mlkem_info.insert( mlkem_info.end(), mlkem_label, mlkem_label + sizeof(mlkem_label) - 1 );
      mlkem_seed_out = detail::hkdf_sha384_derive( normalized, chain_id, mlkem_info, 64 );
   }
}

namespace detail {

std::vector<char> hkdf_sha384_derive(
   const std::vector<char>& ikm,
   const std::vector<char>& salt,
   const std::vector<char>& info,
   size_t                   output_len )
{
   // RFC 5869 allows up to 255 * HashLen bytes of output.
   if (output_len > 48 * 255) {
       FC_THROW_EXCEPTION(fc::exception, "hkdf_sha384_derive: output_len exceeds HKDF-SHA-384 maximum (12240 bytes)");
   }

   // Use OpenSSL's built-in HKDF (constant-time) via EVP_KDF API
   EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
   if (!kdf) {
       FC_THROW_EXCEPTION(fc::exception, "hkdf_sha384_derive: cannot fetch HKDF KDF");
   }

   std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> kctx(
       EVP_KDF_CTX_new(kdf), EVP_KDF_CTX_free);
   EVP_KDF_free(kdf);
   
   if (!kctx) {
       FC_THROW_EXCEPTION(fc::exception, "hkdf_sha384_derive: cannot create HKDF context");
   }

   // Set parameters using OSSL_PARAM
   OSSL_PARAM params[5];
   int param_idx = 0;
   
   // Set digest to SHA-384
   params[param_idx++] = OSSL_PARAM_construct_utf8_string(
       OSSL_KDF_PARAM_DIGEST, const_cast<char*>("SHA384"), 0);
   
   // Set IKM (input keying material) - this is the "key" parameter
   params[param_idx++] = OSSL_PARAM_construct_octet_string(
       OSSL_KDF_PARAM_KEY,
       const_cast<unsigned char*>(reinterpret_cast<const unsigned char*>(ikm.data())),
       ikm.size());
   
   // Set salt (can be empty)
   if (!salt.empty()) {
       params[param_idx++] = OSSL_PARAM_construct_octet_string(
           OSSL_KDF_PARAM_SALT,
           const_cast<unsigned char*>(reinterpret_cast<const unsigned char*>(salt.data())),
           salt.size());
   }
   
   // Set info
   if (!info.empty()) {
       params[param_idx++] = OSSL_PARAM_construct_octet_string(
           OSSL_KDF_PARAM_INFO,
           const_cast<unsigned char*>(reinterpret_cast<const unsigned char*>(info.data())),
           info.size());
   }
   
   params[param_idx] = OSSL_PARAM_construct_end();

   if (EVP_KDF_CTX_set_params(kctx.get(), params) != 1) {
       FC_THROW_EXCEPTION(fc::exception, "hkdf_sha384_derive: failed to set HKDF parameters");
   }

   std::vector<char> output(output_len);
   // Output length is passed directly to EVP_KDF_derive
   if (EVP_KDF_derive(kctx.get(), reinterpret_cast<unsigned char*>(output.data()), output_len, nullptr) != 1) {
       FC_THROW_EXCEPTION(fc::exception, "hkdf_sha384_derive: HKDF derivation failed");
   }

   return output;
}

} // namespace detail

std::vector<char> hkdf_sha384(
   const std::vector<char>& ikm,
   const std::vector<char>& salt,
   const std::vector<char>& info,
   size_t                   output_len )
{
   return detail::hkdf_sha384_derive( ikm, salt, info, output_len );
}

std::vector<char> hybrid_sp800_56c_combine(
   const std::vector<char>& classical_secret,
   const std::vector<char>& pq_secret,
   const std::vector<char>& context,
   const std::vector<char>& party_u_info,
   const std::vector<char>& party_v_info,
   size_t                   output_len )
{
   if ( output_len > 48 )
      FC_THROW_EXCEPTION( fc::exception,
                          "hybrid_sp800_56c_combine: output_len exceeds HKDF-SHA-384 max 48" );

   // IKM = classical_secret || pq_secret (concatenated per SP 800-56C).
   std::vector<char> ikm;
   ikm.reserve( classical_secret.size() + pq_secret.size() );
   ikm.insert( ikm.end(), classical_secret.begin(), classical_secret.end() );
   ikm.insert( ikm.end(), pq_secret.begin(), pq_secret.end() );

   // Per Spec §5.2 S-5, the context parameter already binds public keys and
   // ciphertexts (computed by the caller as SHA-384(prefix || sender_ek ||
   // recipient_ek || kem_ct)). Use it directly as HKDF info without a
   // pre-hash, matching Python/JS implementations.
   std::vector<char> info;
   info.reserve( context.size() + party_u_info.size() + party_v_info.size() );
   info.insert( info.end(), context.begin(), context.end() );
   info.insert( info.end(), party_u_info.begin(), party_u_info.end() );
   info.insert( info.end(), party_v_info.begin(), party_v_info.end() );

   return detail::hkdf_sha384_derive( ikm, /*salt=*/{}, info, output_len );
}

std::vector<char> derive_memo_shared_secret(
   const mlkem_encapsulation_key& recipient_ek,
   const fc::ecc::public_key&     classical_pub,
   const fc::ecc::private_key&    classical_priv,
   const std::vector<char>&       context )
{
   // Ephemeral ML-KEM key pair: encapsulate to recipient EK.
   auto kp = mlkem1024_keypair();
   auto enc = mlkem1024_encaps( recipient_ek );
   const auto& ss_pq = enc.shared_secret;

   // Classical ECDH shared secret.
   std::vector<char> ss_classical;
   // fc::ecc::private_key::get_shared_secret returns SHA-512 of the EC point;
   // we take the first 32 bytes as the classical shared secret material.
   auto shared = classical_priv.get_shared_secret( classical_pub );
   ss_classical.assign( shared.data(), shared.data() + 32 );

   return hybrid_sp800_56c_combine( ss_classical,
                                    std::vector<char>( ss_pq.begin(), ss_pq.end() ),
                                    context,
                                    {}, // party_u_info - bound via context in caller
                                    {}, // party_v_info - bound via context in caller
                                    32 ); // AES-256-GCM key length
}

//------------------------------------------------------------------------------
// P2P Bidirectional KEM Key Derivation
//------------------------------------------------------------------------------
std::vector<char> derive_p2p_session_key(
   const std::vector<char>& classical_secret,
   const std::vector<char>& ss_i2r,
   const std::vector<char>& ss_r2i,
   const std::vector<char>& initiator_pub_key,
   const std::vector<char>& responder_pub_key,
   const std::vector<char>& transcript_hash )
{
   // Order the two PQ shared secrets canonically by peer public key bytes,
   // not by shared secret values. This ensures both peers derive the same
   // session key regardless of role or ephemeral shared secret values.
   std::vector<char> ss_first, ss_second;
   if ( initiator_pub_key <= responder_pub_key )
   {
      ss_first = ss_i2r;
      ss_second = ss_r2i;
   }
   else
   {
      ss_first = ss_r2i;
      ss_second = ss_i2r;
   }

   // IKM = classical_secret || ss_first || ss_second (concatenated per SP 800-56C)
   std::vector<char> ikm;
   ikm.reserve( classical_secret.size() + ss_first.size() + ss_second.size() );
   ikm.insert( ikm.end(), classical_secret.begin(), classical_secret.end() );
   ikm.insert( ikm.end(), ss_first.begin(), ss_first.end() );
   ikm.insert( ikm.end(), ss_second.begin(), ss_second.end() );

   // Domain separation info string (bind public keys per Spec §5.2 S-5)
   const char info_str[] = "BTS-PQ-P2P/v1";
   std::vector<char> info;
   info.reserve( sizeof(info_str) - 1 + initiator_pub_key.size() + responder_pub_key.size() );
   info.insert( info.end(), info_str, info_str + sizeof(info_str) - 1 );
   info.insert( info.end(), initiator_pub_key.begin(), initiator_pub_key.end() );
   info.insert( info.end(), responder_pub_key.begin(), responder_pub_key.end() );

   // Use HKDF-SHA-384 with transcript hash as salt
   return detail::hkdf_sha384_derive( ikm, transcript_hash, info, 32 );
}

} // namespace fc
