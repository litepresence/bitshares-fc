#pragma once
// Route pq_gated<T> through its format-aware codec inside the generic
// fc::raw dispatch.
//
// pq_gated has a delegating reflector so fc::variant can convert it, but the
// reflected pack path would serialize the inner value in both formats and
// break legacy zero-byte gating. raw.hpp includes this header after declaring
// detail::if_enum, so the specialization is visible before any pack
// instantiation. The second template argument mirrors raw.hpp's partial
// specialization form; using a plain `void` would make the two ambiguous.

#include <fc/io/pq_format.hpp>

namespace fc { namespace raw { namespace detail {

   template<typename T>
   struct if_enum<pq_gated<T>, std::enable_if_t<!std::is_enum<pq_gated<T>>::value>>
   {
      template<typename Stream>
      static void pack( Stream& s, const pq_gated<T>& g, uint32_t _max_depth )
      {
         FC_ASSERT( _max_depth > 0 );
         if( get_pq_format() == pq_format::current )
            fc::raw::pack( s, g.value, _max_depth );
      }
      template<typename Stream>
      static void unpack( Stream& s, pq_gated<T>& g, uint32_t _max_depth )
      {
         FC_ASSERT( _max_depth > 0 );
         if( get_pq_format() == pq_format::current )
            fc::raw::unpack( s, g.value, _max_depth );
      }
   };

}}} // namespace fc::raw::detail
