#include <algorithm>

#include "NumberUtils.hpp"
#include "Rabin.hpp"
#include "ZNP.hpp"

namespace znp {

Challenge MakeChallenge( const BigInt& n, BbsGenerator& rng ) {

    const BigInt t = rng.NextInRange( BigInt( 2 ), n - BigInt( 2 ) );
    const BigInt y = modmul( t, t, n );

    return { t, y };
}

std::expected<BigInt, Error> HonestResponse( const BigInt& y, const BigInt& p, const BigInt& q ) {

    const auto roots = SqrtModBlum( y, p, q );
    if ( !roots ) return std::unexpected( roots.error() );

    return ResidueRoot( *roots, p, q );
}

std::optional<BigInt> TryFactor( const BigInt& t, const BigInt& z, const BigInt& n ) {

    const BigInt zr = z % n;
    const BigInt diff = ( t + n - zr ) % n;
    const BigInt sum = ( t + zr ) % n;

    for ( const BigInt& candidate : { diff, sum } ) {

        if ( candidate.IsZero() ) continue;

        const BigInt d = gcd( candidate, n );
        if ( d != BigInt( 1 ) && d != n ) return d;
    }

    return std::nullopt;
}

std::expected<AttackResult, Error> RunLocalAttack( const BigInt& p, const BigInt& q, BbsGenerator& rng, size_t maxAttempts ) {

        const BigInt n = p * q;

        for ( size_t attempt = 1; attempt <= maxAttempts; ++attempt ) {

            const Challenge challenge = MakeChallenge( n, rng );
            const auto z = HonestResponse( challenge.y, p, q );
            if ( !z ) return std::unexpected( z.error() );

            const auto factor = TryFactor( challenge.t, *z, n );
            if ( !factor ) continue;

            const BigInt cofactor = n / *factor;
            const BigInt lo = std::min( *factor, cofactor );
            const BigInt hi = std::max( *factor, cofactor );

            return AttackResult{ lo, hi, attempt };
        }

        return std::unexpected( Error::AttackFailed );
    }

}
