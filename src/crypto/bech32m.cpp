#include <fc/crypto/bech32m.hpp>
#include <fc/exception/exception.hpp>
#include <fc/fwd_impl.hpp>
#include <string>
#include <vector>
#include <algorithm>
#include <cstdint>
#include <optional>

namespace fc
{

namespace
{

// BIP-350 bech32m symbol set.
const char* BECH32M_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

// bech32m polynomial generator constants (BIP-350).
const uint32_t BECH32M_GENERATOR[5] = {
   0x3b6a57b2u, 0x26508e6du, 0x1ea119fau, 0x3d4233ddu, 0x2a1462b3u
};

// bech32m constant XORed into the final checksum (BIP-350).
const uint32_t BECH32M_CONST = 0x2bc830a3u;

const char* BTS_HRP = "bts";

// bech32m_polymod over the provided symbol values.
uint32_t bech32m_polymod( const std::vector<uint8_t>& values )
{
   uint32_t chk = 1;
   for( size_t i = 0; i < values.size(); ++i )
   {
      uint8_t top = static_cast<uint8_t>( chk >> 25 );
      chk = ( chk & 0x1ffffffu ) << 5;
      chk ^= values[i];
      for( int j = 0; j < 5; ++j )
         if( ( top >> j ) & 1u )
            chk ^= BECH32M_GENERATOR[j];
   }
   return chk;
}

// HRP expansion per BIP-350: upper 5 bits of each HRP char, a 0 separator,
// then the lower 5 bits of each HRP char.
std::vector<uint8_t> hrp_expand( const std::string& hrp )
{
   std::vector<uint8_t> result;
   result.reserve( hrp.size() * 2 + 1 );
   for( size_t i = 0; i < hrp.size(); ++i )
      result.push_back( static_cast<uint8_t>( hrp[i] ) >> 5 );
   result.push_back( 0 );
   for( size_t i = 0; i < hrp.size(); ++i )
      result.push_back( static_cast<uint8_t>( hrp[i] ) & 0x1fu );
   return result;
}

// ConvertBits: re-encode data from one bit width to another (BIP-350).
// When pad is true, a final partial group is emitted zero-padded.
std::vector<uint8_t> convertbits_encode( const std::vector<unsigned char>& data,
                                         int frombits, int tobits, bool pad )
{
   uint32_t acc = 0;
   uint32_t bits = 0;
   std::vector<uint8_t> result;
   const uint32_t maxv = ( 1u << tobits ) - 1;
   for( size_t i = 0; i < data.size(); ++i )
   {
      acc = ( acc << frombits ) | static_cast<uint32_t>( data[i] );
      bits += frombits;
      while( bits >= tobits )
      {
         bits -= tobits;
         result.push_back( static_cast<uint8_t>( ( acc >> bits ) & maxv ) );
      }
   }
   if( pad && bits > 0 )
      result.push_back( static_cast<uint8_t>( ( acc << ( tobits - bits ) ) & maxv ) );
   return result;
}

// ConvertBits decode: five-bit symbols back to bytes. Returns an empty vector
// when a symbol is outside the charset or when leftover bits do not pad cleanly.
std::vector<unsigned char> convertbits_decode( const std::vector<uint8_t>& symbols,
                                               int frombits, int tobits )
{
   uint32_t acc = 0;
   uint32_t bits = 0;
   std::vector<unsigned char> result;
   const uint32_t maxv = ( 1u << frombits ) - 1;
   for( size_t i = 0; i < symbols.size(); ++i )
   {
      if( symbols[i] > maxv )
         return {};
      acc = ( acc << frombits ) | symbols[i];
      bits += frombits;
      while( bits >= tobits )
      {
         bits -= tobits;
         result.push_back( static_cast<unsigned char>( ( acc >> bits ) & 0xffu ) );
      }
   }
   if( bits > 0 && ( ( acc << ( tobits - bits ) ) & maxv ) != 0 )
      return {};
   return result;
}

// Value of a bech32m symbol character, or -1 when the character is not in the
// charset. The charset is lowercase, so callers must lowercase input first.
int symbol_value( char c )
{
   for( int i = 0; i < 32; ++i )
      if( BECH32M_CHARSET[i] == c )
         return i;
   return -1;
}

char to_lower( char c )
{
   return ( c >= 'A' && c <= 'Z' ) ? static_cast<char>( c + 32 ) : c;
}

} // namespace

std::string to_bts_address( const std::vector<unsigned char>& hash20 )
{
   if( hash20.size() != 20 )
      FC_THROW_EXCEPTION( fc::exception,
                          "to_bts_address: expected exactly 20 bytes" );

   // 20 bytes = 160 bits = exactly 32 five-bit symbols (no padding needed).
   std::vector<uint8_t> symbols = convertbits_encode( hash20, 8, 5, true );

   // Checksum = bech32m_polymod( hrp_expand("bts") || symbols ||
   //                             [0,0,0,0,0,0] ) ^ 0x2bc830a3
   std::vector<uint8_t> values = hrp_expand( BTS_HRP );
   values.insert( values.end(), symbols.begin(), symbols.end() );
   values.insert( values.end(), 6, 0 );
   uint32_t checksum = bech32m_polymod( values ) ^ BECH32M_CONST;

   for( int i = 0; i < 6; ++i )
      symbols.push_back( static_cast<uint8_t>( ( checksum >> ( 5 * ( 5 - i ) ) ) & 0x1fu ) );

   std::string addr = "bts1";
   addr.reserve( addr.size() + symbols.size() );
   for( size_t i = 0; i < symbols.size(); ++i )
      addr.push_back( BECH32M_CHARSET[symbols[i]] );
   return addr;
}

std::optional<std::vector<unsigned char>> from_bts_address( const std::string& addr )
{
   if( addr.empty() )
      return std::nullopt;

   // BIP-350 case rule: all-lowercase or all-uppercase; mixed case is invalid.
   bool has_lower = false;
   bool has_upper = false;
   for( char c : addr )
   {
      if( c >= 'a' && c <= 'z' ) has_lower = true;
      else if( c >= 'A' && c <= 'Z' ) has_upper = true;
   }
   if( has_lower && has_upper )
      return std::nullopt;

   std::string lower = addr;
   for( char& c : lower )
      c = to_lower( c );

   if( lower.size() < 4 )
      return std::nullopt;
   if( lower.compare( 0, 3, BTS_HRP ) != 0 )
      return std::nullopt;
   if( lower[3] != '1' )
      return std::nullopt;

   std::string data_part = lower.substr( 4 );

   // 20 bytes encode to 32 five-bit symbols; plus 6 checksum symbols = 38.
   if( data_part.size() != 38 )
      return std::nullopt;

   std::vector<uint8_t> values;
   values.reserve( data_part.size() );
   for( char c : data_part )
   {
      int v = symbol_value( c );
      if( v < 0 )
         return std::nullopt;
      values.push_back( static_cast<uint8_t>( v ) );
   }

   // Verify the bech32m checksum over hrp expansion + all data symbols.
   std::vector<uint8_t> all = hrp_expand( BTS_HRP );
   all.insert( all.end(), values.begin(), values.end() );
   if( bech32m_polymod( all ) != BECH32M_CONST )
      return std::nullopt;

   // Strip the 6 checksum symbols.
   values.resize( values.size() - 6 );

   // Convert 5-bit symbols back to bytes; must yield exactly 20 bytes.
   std::vector<unsigned char> bytes = convertbits_decode( values, 5, 8 );
   if( bytes.size() != 20 )
      return std::nullopt;

   return bytes;
}

bool is_valid_bts_address( const std::string& addr )
{
   return from_bts_address( addr ).has_value();
}

} // namespace fc
