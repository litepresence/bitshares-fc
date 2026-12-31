#pragma once
#include <cstring>
#include <cstddef>

namespace fc
{

/// Secure copy that wipes the source after copying.
/// @param dst Destination buffer (must have at least n bytes)
/// @param src Source buffer (will be zeroed after copy)
/// @param n Number of bytes to copy
inline void secure_copy_and_zero( void* dst, void* src, std::size_t n )
{
   std::memcpy( dst, src, n );
   // Use volatile pointer to prevent compiler from optimizing away the wipe
   volatile unsigned char* p = static_cast<volatile unsigned char*>( src );
   while( n-- )
      *p++ = 0;
}

/// Secure memory copy that does not wipe the source.
/// @param dst Destination buffer (must have at least n bytes)
/// @param src Source buffer
/// @param n Number of bytes to copy
inline void secure_memcpy( void* dst, const void* src, std::size_t n )
{
   std::memcpy( dst, src, n );
}

/// Securely set memory to a value (prevents compiler optimization).
/// @param ptr Pointer to memory to set
/// @param value Value to set (typically 0)
/// @param n Number of bytes to set
inline void secure_memset( void* ptr, int value, std::size_t n )
{
   volatile unsigned char* p = static_cast<volatile unsigned char*>( ptr );
   unsigned char v = static_cast<unsigned char>( value );
   while( n-- )
      *p++ = v;
}

/// Securely wipe a memory region.
/// @param ptr Pointer to memory to wipe
/// @param n Number of bytes to wipe
inline void secure_wipe( void* ptr, std::size_t n )
{
   secure_memset( ptr, 0, n );
}

} // namespace fc