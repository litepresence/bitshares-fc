#include <fc/io/pq_format.hpp>

namespace fc { namespace raw {

namespace {
thread_local pq_format g_pq_format = pq_format::legacy;
} // namespace

pq_format& get_pq_format()
{
   return g_pq_format;
}

void set_pq_format( pq_format f )
{
   g_pq_format = f;
}

scoped_pq_format::scoped_pq_format( pq_format f )
   : _previous( get_pq_format() )
{
   set_pq_format( f );
}

scoped_pq_format::~scoped_pq_format()
{
   set_pq_format( _previous );
}

}} // namespace fc::raw
