#include <algorithm>

#include "NumberUtils.hpp"
#include "Rabin.hpp"

namespace {

    constexpr size_t kMaxSignAttempts = 64;

    std::vector<uint8_t> PadLeft( std::span<const uint8_t> data, size_t width ) {

        std::vector<uint8_t> out( width, 0 );
        if ( data.size() > width ) data = data.subspan( data.size() - width );

        std::copy( data.begin(), data.end(), out.end() - static_cast<ptrdiff_t>( data.size() ) );
        return out;
    }

}

BigInt Modulus( const PrivateKey& key ) {

    return key.p * key.q;
}

std::expected<BlumPrimePair, Error> GenerateBlumPrimes( size_t bits, BbsGenerator& rng, size_t rounds ) {

    BlumPrimePair out;

    auto p = GenerateBlumPrime( bits, rng, rounds, &out.logs[0] );
    if ( !p ) return std::unexpected( p.error() );

    BigInt q;

    do {
        auto candidate = GenerateBlumPrime( bits, rng, rounds, &out.logs[1] );
        if ( !candidate ) return std::unexpected( candidate.error() );
        q = *candidate;
    } while ( q == *p );

    out.p = *p;
    out.q = q;
    return out;
}

std::expected<KeyPair, Error> GenerateKeyPair( const BigInt& p, const BigInt& q, BbsGenerator& rng ) {

    if ( p == q || p < BigInt( 3 ) || q < BigInt( 3 ) ) return std::unexpected( Error::InvalidPrimes );
    if ( p.ModSmall( 4 ) != 3 || q.ModSmall( 4 ) != 3 ) return std::unexpected( Error::InvalidPrimes );

    const BigInt n = p * q;
    const BigInt b = rng.NextInRange( BigInt( 0 ), n - BigInt( 1 ) );

    return KeyPair{ { n, b }, { p, q, b } };
}

std::expected<BigInt, Error> FormatMessage( std::span<const uint8_t> message, const BigInt& n, BbsGenerator& rng ) {

    const size_t l = ( n.BitLength() + 7 ) / 8;
    if ( l < 11 ) return std::unexpected( Error::InvalidBitLength );

    const size_t slot = l - 10;
    if ( message.size() > slot ) return std::unexpected( Error::MessageTooLong );

    const BigInt r = rng.NextBits( 64 );
    const BigInt mValue = BigInt::FromBytes( message );

    const BigInt x = ( BigInt( 255 ) << ( 8 * ( l - 2 ) ) ) + ( mValue << 64 ) + r;
    return x;
}

std::expected<std::vector<uint8_t>, Error> UnformatMessage( const BigInt& x, const BigInt& n ) {

    const size_t l = ( n.BitLength() + 7 ) / 8;
    if ( l < 11 ) return std::unexpected( Error::InvalidBitLength );

    const auto bytes = x.ToBytes( l );
    if ( bytes[0] != 0x00 || bytes[1] != 0xFF ) return std::unexpected( Error::FormatInvalid );

    return std::vector<uint8_t>( bytes.begin() + 2, bytes.end() - 8 );
}

std::expected<std::array<BigInt, 4>, Error> SqrtModBlum( const BigInt& y, const BigInt& p, const BigInt& q ) {

    const BigInt n = p * q;
    const BigInt ym = y % n;

    const BigInt s1 = modpow( ym % p, ( p + BigInt( 1 ) ) >> 2, p );
    const BigInt s2 = modpow( ym % q, ( q + BigInt( 1 ) ) >> 2, q );

    if ( modmul( s1, s1, p ) != ym % p ) return std::unexpected( Error::NotQuadraticResidue );
    if ( modmul( s2, s2, q ) != ym % q ) return std::unexpected( Error::NotQuadraticResidue );

    const BigInt neg_s2 = s2.IsZero() ? BigInt(0) : q - s2;

    const auto r1 = crt_combine( s1, s2, p, q );
    const auto r3 = crt_combine( s1, neg_s2, p, q );

    if ( !r1 || !r3 ) return std::unexpected( !r1 ? r1.error() : r3.error() );

    const BigInt r2 = r1->IsZero() ? BigInt(0) : n - *r1;
    const BigInt r4 = r3->IsZero() ? BigInt(0) : n - *r3;

    return std::array<BigInt, 4>{ *r1, r2, *r3, r4 };
}

BigInt ResidueRoot( const std::array<BigInt, 4>& roots, const BigInt& p, const BigInt& q ) {

    for ( const auto& candidate : roots ) {
        if ( jacobi_symbol( candidate, p ) == 1 && jacobi_symbol( candidate, q ) == 1 ) return candidate;
    }

    return roots[0];
}

std::expected<Ciphertext, Error> Encrypt( std::span<const uint8_t> message, const PublicKey& key, BbsGenerator& rng ) {

    const auto xOpt = FormatMessage( message, key.n, rng );
    if ( !xOpt ) return std::unexpected( xOpt.error() );

    const BigInt& x = *xOpt;

    const auto twoInverse = mod_inverse( BigInt( 2 ), key.n );
    if ( !twoInverse ) return std::unexpected( twoInverse.error() );

    const BigInt bHalf = modmul( key.b, *twoInverse, key.n );
    const BigInt w = ( x + bHalf ) % key.n;

    Ciphertext out;
    out.y = modmul( x, ( x + key.b ) % key.n, key.n );
    out.c1 = w.IsOdd();
    out.c2 = jacobi_symbol( w, key.n );

    return out;
}

std::expected<std::vector<uint8_t>, Error> Decrypt( const Ciphertext& cipher, const PrivateKey& key ) {

    const BigInt n = Modulus( key );
    if ( cipher.y >= n ) return std::unexpected( Error::OutOfRange );

    const auto twoInverse = mod_inverse( BigInt( 2 ), n );
    if ( !twoInverse ) return std::unexpected( twoInverse.error() );

    const BigInt bHalf = modmul( key.b, *twoInverse, n );
    const BigInt target = ( cipher.y + modmul( bHalf, bHalf, n ) ) % n;

    const auto roots = SqrtModBlum( target, key.p, key.q );
    if ( !roots ) return std::unexpected( roots.error() );

    for ( const auto& w : *roots ) {

        if ( w.IsOdd() != cipher.c1 ) continue;
        if ( jacobi_symbol( w, n ) != cipher.c2 ) continue;

        const BigInt x = ( w + n - ( bHalf % n ) ) % n;
        return UnformatMessage( x, n );
    }

    return std::unexpected( Error::RootNotFound );
}

std::expected<BigInt, Error> Sign( std::span<const uint8_t> message, const PrivateKey& key, BbsGenerator& rng ) {

    const BigInt n = Modulus( key );

    for ( size_t attempt = 0; attempt < kMaxSignAttempts; ++attempt ) {

        const auto xOpt = FormatMessage( message, n, rng );
        if ( !xOpt ) return std::unexpected( xOpt.error() );

        const BigInt& x = *xOpt;
        if ( jacobi_symbol( x, key.p ) != 1 || jacobi_symbol( x, key.q ) != 1 ) continue;

        const auto roots = SqrtModBlum( x, key.p, key.q );
        if ( !roots ) continue;

        const size_t pick = static_cast<size_t>( rng.NextInRange( BigInt( 0 ), BigInt( 3 ) ).Low64() );
        return ( *roots )[pick];
    }

    return std::unexpected( Error::NotQuadraticResidue );
}

std::expected<bool, Error> Verify( std::span<const uint8_t> message, const BigInt& signature, const PublicKey& key ) {

    if ( signature >= key.n ) return std::unexpected( Error::OutOfRange );

    const size_t l = ( key.n.BitLength() + 7 ) / 8;
    if ( l < 11 || message.size() > l - 10 ) return false;

    const BigInt x = modmul( signature, signature, key.n );
    const auto slot = UnformatMessage( x, key.n );
    if ( !slot ) return false;

    const std::vector<uint8_t> expected = PadLeft( message, l - 10 );

    return *slot == expected;
}
