#pragma once

// Dedicated OpenSSL library context for the AWS-LC second backend.
//
// Loading a provider into the default OSSL_LIB_CTX (nullptr) makes backend
// selection depend on global process state: whichever provider happened to be
// loaded first by unrelated code can win algorithm fetches. The dual verifier
// must fail closed unless the secondary backend is explicitly reachable, so
// every AWS-LC helper below loads the "aws-lc" provider into its own
// OSSL_LIB_CTX and passes that context plus the provider property query on
// every key/context creation and DigestSign/DigestVerify call.

#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/core_names.h>

namespace fc::detail {

struct aws_lc_provider_singleton
{
   OSSL_LIB_CTX*  libctx   = nullptr;
   OSSL_PROVIDER* provider = nullptr;

   aws_lc_provider_singleton()
   {
      libctx = OSSL_LIB_CTX_new();
      if( !libctx )
         return;
      provider = OSSL_PROVIDER_load( libctx, "aws-lc" );
      if( !provider )
      {
         OSSL_LIB_CTX_free( libctx );
         libctx = nullptr;
         return;
      }
      if( OSSL_PROVIDER_available( libctx, "aws-lc" ) != 1 )
      {
         OSSL_PROVIDER_unload( provider );
         OSSL_LIB_CTX_free( libctx );
         provider = nullptr;
         libctx   = nullptr;
      }
   }

   ~aws_lc_provider_singleton()
   {
      if( provider )
         OSSL_PROVIDER_unload( provider );
      if( libctx )
         OSSL_LIB_CTX_free( libctx );
   }
};

inline aws_lc_provider_singleton& aws_lc_provider_state()
{
   static aws_lc_provider_singleton state;
   return state;
}

inline OSSL_LIB_CTX* aws_lc_libctx()
{
   return aws_lc_provider_state().libctx;
}

inline const char* aws_lc_propq()
{
   return "provider=aws-lc";
}

inline bool aws_lc_provider_available()
{
   OSSL_LIB_CTX* libctx = aws_lc_libctx();
   if( !libctx )
      return false;
   return OSSL_PROVIDER_available( libctx, "aws-lc" ) == 1;
}

inline bool aws_lc_algorithm_available( const char* alg )
{
   OSSL_LIB_CTX* libctx = aws_lc_libctx();
   if( !libctx || !aws_lc_provider_available() )
      return false;
   EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name( libctx, alg, aws_lc_propq() );
   if( !ctx )
      return false;
   EVP_PKEY_CTX_free( ctx );
   return true;
}

} // namespace fc::detail
