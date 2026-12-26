#pragma once
#include <fc/io/raw_fwd.hpp>
#include <cstdint>

namespace fc { namespace raw {

//------------------------------------------------------------------------------
// Serialization format selection.
// legacy:     emit genesis-era bytes only (PQ-gated fields emit zero bytes)
// current:    emit full bytes including PQ-gated fields
//------------------------------------------------------------------------------
enum class pq_format : uint8_t {
   legacy  = 0,
   current = 1
};

// Thread-local format selection. Defaults to legacy so that all existing
// serialization code continues to emit genesis-era bytes unless explicitly
// switched to current.
pq_format& get_pq_format();
void   set_pq_format( pq_format f );

// RAII scope guard: temporarily set the format and restore on destruction.
struct scoped_pq_format
{
   explicit scoped_pq_format( pq_format f );
   ~scoped_pq_format();

private:
   pq_format _previous;
};

//------------------------------------------------------------------------------
// pq_gated<T>: a field that emits zero bytes in legacy format and normal bytes
// in current format. Use for genesis-era structures that need PQ fields without
// breaking legacy wire compatibility.
//------------------------------------------------------------------------------
template<typename T>
struct pq_gated
{
   T value;

   pq_gated() = default;
   explicit pq_gated( const T& v ) : value( v ) {}
   ~pq_gated() { /* explicit non-constexpr destructor to break compile-time evaluation in C++20 */ }
};

// pack/unpack/pack_size for pq_gated<T>
template<typename Stream, typename T>
inline void pack( Stream& s, const pq_gated<T>& g, uint32_t _max_depth = FC_PACK_MAX_DEPTH )
{
   FC_ASSERT( _max_depth > 0 );
   if ( get_pq_format() == pq_format::current )
      fc::raw::pack( s, g.value, _max_depth );
   // legacy: emit zero bytes
}

template<typename Stream, typename T>
inline void unpack( Stream& s, pq_gated<T>& g, uint32_t _max_depth = FC_PACK_MAX_DEPTH )
{
   FC_ASSERT( _max_depth > 0 );
   if ( get_pq_format() == pq_format::current )
      fc::raw::unpack( s, g.value, _max_depth );
   // legacy: leave g.value default-constructed
}

template<typename T>
inline size_t pack_size( const pq_gated<T>& g )
{
   if ( get_pq_format() == pq_format::current )
      return fc::raw::pack_size( g.value );
   return 0; // legacy: zero bytes
}

}} // namespace fc::raw

// get_typename for pq_gated<T> (needed by restriction_predicate.hxx)
namespace fc {
   template<typename T>
   struct get_typename< raw::pq_gated<T> > {
      static const char* name() { return "pq_gated"; }
   };

   // reflector for pq_gated<T> - delegates to T's reflector
   template<typename T>
   struct reflector< raw::pq_gated<T> > {
      typedef raw::pq_gated<T> type;
      typedef std::true_type  is_defined;
      enum  member_count_enum { local_member_count = 1, total_member_count = 1 };

      template<typename Visitor>
      static void visit( const Visitor& v )
      {
         // GOV-13: pq_gated fields are only visible through reflection
         // (to_variant/from_variant) when the ambient format is current.
         // In legacy format they emit zero bytes and are invisible to JSON
         // / RPC serialization, matching the raw::pack gating behavior.
         if ( fc::raw::get_pq_format() == fc::raw::pq_format::current )
         {
            typedef decltype(type::value) member_type;
            v.template operator()< member_type, type, &type::value >( "value" );
         }
         // legacy: skip value entirely (zero bytes), so pq_gated fields do
         // not appear in variant output under legacy format.
      }
   };
}
