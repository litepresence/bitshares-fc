#include <fc/crypto/aes_gcm.hpp>
#include <fc/exception/exception.hpp>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <cstring>
#include <cstdlib>
#include <ctime>

namespace fc {

aes_gcm_sealed_box aes_256_gcm_seal( const std::array<unsigned char, 32>& key,
                                     const std::vector<char>&             plaintext,
                                     const std::vector<char>&             aad )
{
   aes_gcm_sealed_box box;
   box.nonce.resize( 12 );
   if ( RAND_bytes( reinterpret_cast<unsigned char*>( box.nonce.data() ),
                    static_cast<int>( box.nonce.size() ) ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aes_256_gcm_seal: RAND_bytes failed" );

   EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
   if ( !ctx )
      FC_THROW_EXCEPTION( fc::exception, "aes_256_gcm_seal: EVP_CIPHER_CTX_new failed" );

   if ( EVP_EncryptInit_ex( ctx, EVP_aes_256_gcm(), nullptr, key.data(),
                            reinterpret_cast<const unsigned char*>( box.nonce.data() ) ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aes_256_gcm_seal: EVP_EncryptInit_ex failed" );

   int out_len = 0;
   if ( !aad.empty() &&
        EVP_EncryptUpdate( ctx, nullptr, &out_len, reinterpret_cast<const unsigned char*>( aad.data() ),
                           static_cast<int>( aad.size() ) ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aes_256_gcm_seal: AAD update failed" );

   box.ciphertext.resize( plaintext.size() + EVP_MAX_BLOCK_LENGTH );
   if ( EVP_EncryptUpdate( ctx,
                           reinterpret_cast<unsigned char*>( box.ciphertext.data() ),
                           &out_len,
                           reinterpret_cast<const unsigned char*>( plaintext.data() ),
                           static_cast<int>( plaintext.size() ) ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aes_256_gcm_seal: EVP_EncryptUpdate failed" );
   int ciphertext_len = out_len;

   if ( EVP_EncryptFinal_ex( ctx,
                             reinterpret_cast<unsigned char*>( box.ciphertext.data() ) + out_len,
                             &out_len ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aes_256_gcm_seal: EVP_EncryptFinal_ex failed" );
   ciphertext_len += out_len;
   box.ciphertext.resize( ciphertext_len );

   box.tag.resize( 16 );
   if ( EVP_CIPHER_CTX_ctrl( ctx, EVP_CTRL_GCM_GET_TAG, 16, box.tag.data() ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aes_256_gcm_seal: get tag failed" );

   EVP_CIPHER_CTX_free( ctx );
   return box;
}

std::vector<char> aes_256_gcm_open( const std::array<unsigned char, 32>& key,
                                    const aes_gcm_sealed_box&             box,
                                    const std::vector<char>&              aad )
{
   // R9-013: Validate nonce and tag sizes before any EVP calls to prevent
   // out-of-bounds reads on short tags/nonces.
   FC_ASSERT( box.nonce.size() == 12,
              "aes_256_gcm_open: nonce must be 12 bytes, got ${n}",
              ("n", box.nonce.size()) );
   FC_ASSERT( box.tag.size() == 16,
              "aes_256_gcm_open: tag must be 16 bytes, got ${n}",
              ("n", box.tag.size()) );

   EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
   if ( !ctx )
      FC_THROW_EXCEPTION( fc::exception, "aes_256_gcm_open: EVP_CIPHER_CTX_new failed" );

   if ( EVP_DecryptInit_ex( ctx, EVP_aes_256_gcm(), nullptr, key.data(),
                            reinterpret_cast<const unsigned char*>( box.nonce.data() ) ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aes_256_gcm_open: EVP_DecryptInit_ex failed" );

   if ( EVP_CIPHER_CTX_ctrl( ctx, EVP_CTRL_GCM_SET_TAG, 16,
                             const_cast<unsigned char*>(
                                reinterpret_cast<const unsigned char*>( box.tag.data() ) ) ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aes_256_gcm_open: set tag failed" );

   int out_len = 0;
   if ( !aad.empty() &&
        EVP_DecryptUpdate( ctx, nullptr, &out_len, reinterpret_cast<const unsigned char*>( aad.data() ),
                           static_cast<int>( aad.size() ) ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aes_256_gcm_open: AAD update failed" );

   std::vector<char> plaintext( box.ciphertext.size() + EVP_MAX_BLOCK_LENGTH );
   if ( EVP_DecryptUpdate( ctx,
                           reinterpret_cast<unsigned char*>( plaintext.data() ),
                           &out_len,
                           reinterpret_cast<const unsigned char*>( box.ciphertext.data() ),
                           static_cast<int>( box.ciphertext.size() ) ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aes_256_gcm_open: decrypt failed (authentication)" );
   int plaintext_len = out_len;

   if ( EVP_DecryptFinal_ex( ctx,
                             reinterpret_cast<unsigned char*>( plaintext.data() ) + out_len,
                             &out_len ) != 1 )
      FC_THROW_EXCEPTION( fc::exception, "aes_256_gcm_open: decrypt final failed (authentication)" );
   plaintext_len += out_len;
   plaintext.resize( plaintext_len );

   EVP_CIPHER_CTX_free( ctx );
   return plaintext;
}

} // namespace fc
