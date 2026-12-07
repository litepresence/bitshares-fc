#include <fc/crypto/slhdsa.hpp>
#include <fc/fwd_impl.hpp>
#include <fc/exception/exception.hpp>
#include <fc/string.hpp>
#include <cstring>
#include <cstdlib>
#include <ctime>

namespace fc {

#if !defined(FC_PQ_BACKEND_OPENSSL) && !defined(FC_PQ_BACKEND_AWSLC) && !defined(FC_PQ_BACKEND_LIBOQS)
#  define FC_PQ_BACKEND_OPENSSL 1
#endif

namespace detail {

#if defined(FC_PQ_BACKEND_OPENSSL)
// OpenSSL 3.5 SLH-DSA (registry only).
inline bool openssl_slhdsa_available( slhdsa_variant v );
inline std::vector<char> openssl_slhdsa_sign( slhdsa_variant v,
                                               const std::vector<char>& sk,
                                               const std::vector<char>& msg,
                                               size_t& context_slot );
inline bool              openssl_slhdsa_verify( slhdsa_variant v,
                                                 const std::vector<char>& pk,
                                                 const std::vector<char>& msg,
                                                 const std::vector<char>& sig );
#endif

#if defined(FC_PQ_BACKEND_AWSLC)
// AWS-LC SLH-DSA.
inline bool aws_lc_slhdsa_available( slhdsa_variant v );
inline std::vector<char> aws_lc_slhdsa_sign( slhdsa_variant v,
                                              const std::vector<char>& sk,
                                              const std::vector<char>& msg,
                                              size_t& context_slot );
inline bool              aws_lc_slhdsa_verify( slhdsa_variant v,
                                                 const std::vector<char>& pk,
                                                 const std::vector<char>& msg,
                                                 const std::vector<char>& sig );
#endif

#if defined(FC_PQ_BACKEND_LIBOQS)
// liboqs OQS_SIG_sphincs*.
inline bool liboqs_slhdsa_available( slhdsa_variant v );
inline std::vector<char> liboqs_slhdsa_sign( slhdsa_variant v,
                                              const std::vector<char>& sk,
                                              const std::vector<char>& msg,
                                              size_t& context_slot );
inline bool              liboqs_slhdsa_verify( slhdsa_variant v,
                                                 const std::vector<char>& pk,
                                                 const std::vector<char>& msg,
                                                 const std::vector<char>& sig );
#endif

} // namespace detail

slhdsa_public_key::slhdsa_public_key( slhdsa_variant v, const std::vector<char>& data )
   : _variant( v ), _data( data )
{
   size_t expected = ( _variant == slhdsa_variant::slhdsa_128s )
                     ? SLH_DSA_128S_PUBLIC_KEY_SIZE
                     : SLH_DSA_256S_PUBLIC_KEY_SIZE;
   if ( _data.size() != expected )
      FC_THROW_EXCEPTION( fc::exception,
                          "slhdsa_public_key: expected %zu bytes for variant, got %zu",
                          expected, _data.size() );
}

slhdsa_public_key::slhdsa_public_key( slhdsa_variant v, const char* data, size_t size )
   : _variant( v ), _data( data, data + size )
{
   size_t expected = ( _variant == slhdsa_variant::slhdsa_128s )
                     ? SLH_DSA_128S_PUBLIC_KEY_SIZE
                     : SLH_DSA_256S_PUBLIC_KEY_SIZE;
   if ( _data.size() != expected )
      FC_THROW_EXCEPTION( fc::exception,
                          "slhdsa_public_key: expected %zu bytes for variant, got %zu",
                          expected, size );
}

const std::vector<char>& slhdsa_public_key::data() const { return _data; }
size_t                   slhdsa_public_key::data_size() const { return _data.size(); }
slhdsa_variant           slhdsa_public_key::variant() const { return _variant; }

slhdsa_private_key::slhdsa_private_key( slhdsa_variant v, const std::vector<char>& data )
   : _variant( v ), _data( data )
{
   size_t expected = ( _variant == slhdsa_variant::slhdsa_128s )
                     ? SLH_DSA_128S_SECRET_KEY_SIZE
                     : SLH_DSA_256S_SECRET_KEY_SIZE;
   if ( _data.size() != expected )
      FC_THROW_EXCEPTION( fc::exception,
                          "slhdsa_private_key: expected %zu bytes for variant, got %zu",
                          expected, _data.size() );
}

slhdsa_private_key::slhdsa_private_key( slhdsa_variant v, const char* data, size_t size )
   : _variant( v ), _data( data, data + size )
{
   size_t expected = ( _variant == slhdsa_variant::slhdsa_128s )
                     ? SLH_DSA_128S_SECRET_KEY_SIZE
                     : SLH_DSA_256S_SECRET_KEY_SIZE;
   if ( _data.size() != expected )
      FC_THROW_EXCEPTION( fc::exception,
                          "slhdsa_private_key: expected %zu bytes for variant, got %zu",
                          expected, size );
}

const std::vector<char>& slhdsa_private_key::data() const { return _data; }
size_t                   slhdsa_private_key::data_size() const { return _data.size(); }
slhdsa_variant           slhdsa_private_key::variant() const { return _variant; }

std::vector<char> slhdsa_sign( const slhdsa_private_key& sk,
                               const std::vector<char>&  message,
                               size_t&                   context_slot )
{
#if defined(FC_PQ_BACKEND_OPENSSL)
   return detail::openssl_slhdsa_sign( sk.variant(), sk.data(), message, context_slot );
#elif defined(FC_PQ_BACKEND_AWSLC)
   return detail::aws_lc_slhdsa_sign( sk.variant(), sk.data(), message, context_slot );
#elif defined(FC_PQ_BACKEND_LIBOQS)
   return detail::liboqs_slhdsa_sign( sk.variant(), sk.data(), message, context_slot );
#else
   FC_THROW_EXCEPTION( fc::exception, "slhdsa_sign: no PQ backend enabled" );
#endif
}

bool slhdsa_verify( const slhdsa_public_key& pk,
                    const std::vector<char>& message,
                    const std::vector<char>& signature )
{
#if defined(FC_PQ_BACKEND_OPENSSL)
   return detail::openssl_slhdsa_verify( pk.variant(), pk.data(), message, signature );
#elif defined(FC_PQ_BACKEND_AWSLC)
   return detail::aws_lc_slhdsa_verify( pk.variant(), pk.data(), message, signature );
#elif defined(FC_PQ_BACKEND_LIBOQS)
   return detail::liboqs_slhdsa_verify( pk.variant(), pk.data(), message, signature );
#else
   FC_THROW_EXCEPTION( fc::exception, "slhdsa_verify: no PQ backend enabled" );
#endif
}

} // namespace fc
