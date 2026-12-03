#include <random>
#include <vector>

#include "NumberUtils.hpp"
#include "Random.hpp"

namespace {

constexpr const char* kBbsP = "272E019FE3120C2EAE6766E23BD4111B3";
constexpr const char* kBbsQ = "463BE1FC0B7C158F429715A4734ABEA65B";

}

BbsGenerator::BbsGenerator() {

    modulus_ = BigInt::FromHex( kBbsP ).value() * BigInt::FromHex( kBbsQ ).value();

    std::random_device device;
    Seed( [&device] { return ( static_cast<uint64_t>( device() ) << 32 ) | device(); } );
}

BbsGenerator::BbsGenerator( uint64_t seed ) {

    modulus_ = BigInt::FromHex( kBbsP ).value() * BigInt::FromHex( kBbsQ ).value();

    std::mt19937_64 engine( seed );
    Seed( [&engine] { return engine(); } );
}

void BbsGenerator::Seed( const std::function<uint64_t()>& source ) {

    const size_t words = ( modulus_.BitLength() + 63 ) / 64;

    do {
        BigInt candidate;

        for ( size_t i = 0; i < words; ++i )
            candidate += BigInt( source() ) << ( 64 * i );

        state_ = candidate % modulus_;
    } while ( state_ < BigInt( 2 ) || gcd( state_, modulus_ ) != BigInt( 1 ) );
}

uint8_t BbsGenerator::NextByte() {

    state_ = modmul( state_, state_, modulus_ );
    return static_cast<uint8_t>( state_.Low64() & 0xFFu );
}

BigInt BbsGenerator::NextBits( size_t bits ) {

    if ( bits == 0 ) return BigInt();

    const size_t count = ( bits + 7 ) / 8;
    std::vector<uint8_t> raw( count );

    for ( auto& byte : raw )
        byte = NextByte();

    return BigInt::FromBytes( raw ) >> ( count * 8 - bits );
}

BigInt BbsGenerator::NextInRange( const BigInt& low, const BigInt& high ) {

    const BigInt width = high - low;
    const size_t bits = width.BitLength();

    while ( true ) {
        const BigInt x = NextBits( bits );
        if ( x <= width ) return low + x;
    }
}
