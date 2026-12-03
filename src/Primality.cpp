#include <vector>

#include "NumberUtils.hpp"
#include "Primality.hpp"

namespace {

    constexpr uint32_t kSieveLimit = 3000;
    constexpr size_t kMaxAttempts = 100000;

    const std::vector<uint32_t>& SmallPrimes() {

        static const std::vector<uint32_t> primes = [] {
            std::vector<bool> sieve( kSieveLimit + 1, true );
            sieve[0] = sieve[1] = false;

            for ( uint32_t i = 2; i * i <= kSieveLimit; ++i ) {
                if ( !sieve[i] ) continue;
                for ( uint32_t j = i * i; j <= kSieveLimit; j += i )
                    sieve[j] = false;
            }

            std::vector<uint32_t> out;
            for ( uint32_t i = 2; i <= kSieveLimit; ++i )
                if ( sieve[i] ) out.push_back( i );

            return out;
        }();

        return primes;
    }

    int SmallCaseVerdict( const BigInt& n ) {

        if ( n < BigInt( 2 ) ) return 0;
        if ( n == BigInt( 2 ) || n == BigInt( 3 ) ) return 1;
        if ( n.IsEven() ) return 0;

        return 2;
    }

    bool WitnessSaysComposite( const BigInt& n, const BigInt& d, size_t s, const BigInt& a ) {

        const BigInt minusOne = n - BigInt( 1 );
        BigInt x = modpow( a, d, n );

        if ( x == BigInt( 1 ) || x == minusOne ) return false;

        for ( size_t r = 1; r < s; ++r ) {

            x = modmul( x, x, n );
            if ( x == minusOne ) return false;
        }

        return true;
    }

}

uint32_t TrialDivision( const BigInt& n ) {

    for ( uint32_t p : SmallPrimes() ) {

        if ( n == BigInt( p ) ) return 0;
        if ( n.ModSmall( p ) == 0 ) return p;
    }

    return 0;
}

bool MillerRabinTest( const BigInt& n, size_t rounds, BbsGenerator& rng, size_t* failedRound ) {

    if ( const int small = SmallCaseVerdict( n ); small != 2 ) return small == 1;

    BigInt d = n - BigInt( 1 );
    size_t s = 0;

    while ( d.IsEven() ) {
        d >>= 1;
        ++s;
    }

    for ( size_t round = 0; round < rounds; ++round ) {

        const BigInt a = rng.NextInRange( BigInt( 2 ), n - BigInt( 2 ) );

        if ( WitnessSaysComposite( n, d, s, a ) ) {
            if ( failedRound ) *failedRound = round;
            return false;
        }
    }

    return true;
}

bool IsProbablePrime( const BigInt& n, size_t rounds, BbsGenerator& rng ) {

    if ( TrialDivision( n ) != 0 ) return false;
    return MillerRabinTest( n, rounds, rng );
}

std::expected<BigInt, Error> GenerateBlumPrime( size_t bits, BbsGenerator& rng, size_t rounds, SearchLog* log ) {

    if ( bits < 3 ) return std::unexpected( Error::InvalidBitLength );

    const BigInt low = BigInt( 1 ) << ( bits - 1 );
    const BigInt high = ( BigInt( 1 ) << bits ) - BigInt( 1 );

    for ( size_t attempt = 0; attempt < kMaxAttempts; ++attempt ) {

        const BigInt x = rng.NextInRange( low, high );
        const uint32_t residue = x.ModSmall( 4 );
        BigInt m = x + BigInt( residue <= 3 ? 3 - residue : 0 );

        for ( ; m <= high; m += BigInt( 4 ) ) {

            if ( log ) ++log->tested;

            if ( const uint32_t divisor = TrialDivision( m ); divisor != 0 ) {
                if ( log ) {
                    ++log->byTrialDivision;
                    log->rejected.push_back( { m, "ділиться на " + std::to_string( divisor ) } );
                }
                continue;
            }

            size_t failed = 0;

            if ( !MillerRabinTest( m, rounds, rng, &failed ) ) {
                if ( log ) {
                    ++log->byMillerRabin;
                    log->rejected.push_back( { m, "Міллер-Рабін, раунд " + std::to_string( failed ) } );
                }
                continue;
            }

            return m;
        }
    }

    return std::unexpected( Error::PrimeNotFound );
}
