#include <fc/crypto/argon2id.hpp>
#include <fc/fwd_impl.hpp>
#include <fc/exception/exception.hpp>
#include <cstring>
#include <cstdlib>

namespace fc {

#if !defined(FC_PQ_BACKEND_OPENSSL) && !defined(FC_PQ_BACKEND_AWSLC) && !defined(FC_PQ_BACKEND_LIBOQS)
#  define FC_PQ_BACKEND_OPENSSL 1
#endif

namespace detail {

// Argon2id backend operations. The actual Argon2id primitive is provided by a
// native library (libsodium / libcrypt / liboqs) when available; otherwise this
// throws pq_exception rather than silently falling back to weak crypto.
#if defined(FC_PQ_BACKEND_OPENSSL)
// OpenSSL 3.x does not ship Argon2id natively. Stub throws at runtime.
inline bool openssl_argon2id_available() { return false; }
inline std::vector<char> openssl_argon2id_derive( const std::vector<char>& password,
                                                   const std::vector<char>& salt,
                                                   size_t                   output_len,
                                                   uint32_t                 time_cost,
                                                   uint32_t                 memory_kib,
                                                   uint32_t                 parallelism )
{
   FC_THROW_EXCEPTION( fc::exception, "openssl_argon2id_derive: Argon2id not available in OpenSSL backend" );
}
#endif

#if defined(FC_PQ_BACKEND_AWSLC)
// AWS-LC libcrypt Argon2id.
inline bool aws_lc_argon2id_available();
inline std::vector<char> aws_lc_argon2id_derive( const std::vector<char>& password,
                                                 const std::vector<char>& salt,
                                                 size_t                   output_len,
                                                 uint32_t                 time_cost,
                                                 uint32_t                 memory_kib,
                                                 uint32_t                 parallelism );
#endif

#if defined(FC_PQ_BACKEND_LIBOQS)
// liboqs Argon2id.
inline bool liboqs_argon2id_available();
inline std::vector<char> liboqs_argon2id_derive( const std::vector<char>& password,
                                                 const std::vector<char>& salt,
                                                 size_t                   output_len,
                                                 uint32_t                 time_cost,
                                                 uint32_t                 memory_kib,
                                                 uint32_t                 parallelism );
#endif

} // namespace detail

std::vector<char> argon2id_derive( const std::vector<char>& password,
                                   const std::vector<char>& salt,
                                   size_t                   output_len,
                                   uint32_t                 time_cost,
                                   uint32_t                 memory_kib,
                                   uint32_t                 parallelism )
{
   // Enforce the wallet KDF floor: >= 64 MiB memory, t=3, p=1.
   if ( memory_kib < ARGON2ID_MIN_MEMORY_COST_KIB )
      FC_THROW_EXCEPTION( fc::exception,
                          "argon2id_derive: memory_cost below floor (64 MiB)" );
   if ( time_cost < 1 )
      FC_THROW_EXCEPTION( fc::exception,
                          "argon2id_derive: time_cost must be >= 1" );
   if ( parallelism < 1 )
      FC_THROW_EXCEPTION( fc::exception,
                          "argon2id_derive: parallelism must be >= 1" );
   if ( output_len < 16 )
      FC_THROW_EXCEPTION( fc::exception,
                          "argon2id_derive: output_len must be >= 16 bytes" );

#if defined(FC_PQ_BACKEND_OPENSSL)
   return detail::openssl_argon2id_derive( password, salt, output_len,
                                           time_cost, memory_kib, parallelism );
#elif defined(FC_PQ_BACKEND_AWSLC)
   return detail::aws_lc_argon2id_derive( password, salt, output_len,
                                          time_cost, memory_kib, parallelism );
#elif defined(FC_PQ_BACKEND_LIBOQS)
   return detail::liboqs_argon2id_derive( password, salt, output_len,
                                          time_cost, memory_kib, parallelism );
#else
   FC_THROW_EXCEPTION( fc::exception, "argon2id_derive: no PQ backend enabled" );
#endif
}

} // namespace fc
