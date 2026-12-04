#include <algorithm>
#include <cstdint>
#include <gtest/gtest.h>
#include <string>
#include <vector>
#include <chrono>
#include <filesystem>
#include <fstream>

#include "BigInt.hpp"
#include "Errors.hpp"
#include "NumberUtils.hpp"
#include "Primality.hpp"
#include "Rabin.hpp"
#include "Random.hpp"
#include "ZNP.hpp"
#include "KeyFiles.hpp"

static BigInt H( const std::string& hex ) {

    return BigInt::FromHex( hex ).value();
}

static std::vector<uint8_t> Bytes( const std::string& text ) {

    return std::vector<uint8_t>( text.begin(), text.end() );
}

TEST( ErrorsTest, AllMessagesNonEmpty ) {

    const Error all[] = {
        Error::InvalidInput,        Error::ParseError,      Error::NotANumber,
        Error::InvalidBitLength,    Error::InvalidInterval, Error::PrimeNotFound,
        Error::NoInverse,           Error::InvalidPrimes,   Error::OutOfRange,
        Error::MessageTooLong,      Error::FormatInvalid,   Error::NotQuadraticResidue,
        Error::SignatureInvalid,    Error::RootNotFound,    Error::FileReadError,
        Error::FileWriteError,      Error::InvalidKey,      Error::AttackFailed,
    };

    for ( Error err : all ) {
        EXPECT_FALSE( error_to_string( err ).empty() );
    }

    EXPECT_EQ( error_to_string( static_cast<Error>( 999 ) ), "невідома помилка" );
}


TEST( BigIntTest, ParseAndPrint ) {

    EXPECT_EQ( H( "0" ).ToHex(), "0" );
    EXPECT_EQ( H( "00ff" ).ToHex(), "FF" );
    EXPECT_EQ( H( "0xdeadBEEF" ).ToHex(), "DEADBEEF" );
    EXPECT_EQ( BigInt::Parse( "  \t 0x1A \n " ).value(), BigInt( 26 ) );
    EXPECT_EQ( BigInt::Parse( "0Xff" ).value(), BigInt( 255 ) );
    EXPECT_EQ( BigInt::Parse( "0b101" ).value(), BigInt( 5 ) );
    EXPECT_EQ( BigInt::Parse( "0B1010" ).value(), BigInt( 10 ) );
    EXPECT_EQ( BigInt::Parse( "123456789012345678901234567890" ).value().ToDec(),
               "123456789012345678901234567890" );
    EXPECT_EQ( BigInt( 0 ).ToDec(), "0" );
    EXPECT_EQ( BigInt( 1000000000 ).ToDec(), "1000000000" );
    EXPECT_EQ( BigInt::Parse( "1000000001000000005" ).value().ToDec(), "1000000001000000005" );
}

TEST( BigIntTest, ParseErrors ) {

    EXPECT_EQ( BigInt::FromHex( "" ).error(), Error::InvalidInput );
    EXPECT_EQ( BigInt::FromHex( "   " ).error(), Error::InvalidInput );
    EXPECT_EQ( BigInt::FromHex( "0x" ).error(), Error::InvalidInput );
    EXPECT_EQ( BigInt::FromHex( "12G4" ).error(), Error::NotANumber );

    EXPECT_EQ( BigInt::Parse( "" ).error(), Error::InvalidInput );
    EXPECT_EQ( BigInt::Parse( "12a" ).error(), Error::NotANumber );
    EXPECT_EQ( BigInt::Parse( "0b102" ).error(), Error::NotANumber );
    EXPECT_EQ( BigInt::Parse( "0b" ).error(), Error::ParseError );
}

TEST( BigIntTest, AddSubMul ) {

    const BigInt a = H( "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" );
    const BigInt one( 1 );

    EXPECT_EQ( ( a + one ).ToHex(), "100000000000000000000000000000000" );
    EXPECT_EQ( ( ( a + one ) - one ), a );
    EXPECT_EQ( ( a - a ), BigInt( 0 ) );
    EXPECT_EQ( ( a * a ).ToHex(), "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE00000000000000000000000000000001" );
    EXPECT_TRUE( ( a * BigInt( 0 ) ).IsZero() );
    EXPECT_TRUE( ( BigInt( 0 ) * a ).IsZero() );
}

TEST( BigIntTest, DivMod ) {

    const BigInt a = H( "123456789ABCDEF0123456789ABCDEF0123456789ABCDEF" );
    const BigInt b = H( "FEDCBA9876543210FEDCBA98" );

    BigInt q, r;
    BigInt::DivMod( a, b, q, r );
    EXPECT_EQ( q * b + r, a );
    EXPECT_TRUE( r < b );

    const BigInt x = H( "800000000000000000000000FFFFFFFF" );
    const BigInt y = H( "80000000000000000001" );
    BigInt q2, r2;
    BigInt::DivMod( x, y, q2, r2 );
    EXPECT_EQ( q2 * y + r2, x );
    EXPECT_TRUE( r2 < y );

    BigInt::DivMod( b, a, q, r );
    EXPECT_TRUE( q.IsZero() );
    EXPECT_EQ( r, b );

    const BigInt smallDiv( 97 );
    EXPECT_EQ( ( a / smallDiv ) * smallDiv + ( a % smallDiv ), a );
    EXPECT_EQ( a.ModSmall( 97 ), ( a % smallDiv ).Low64() );

    BigInt aliasQ = a;
    BigInt aliasR;
    BigInt::DivMod( aliasQ, b, aliasQ, aliasR );
    EXPECT_EQ( aliasQ * b + aliasR, a );
    EXPECT_TRUE( aliasR < b );
}

TEST( BigIntTest, Shifts ) {

    const BigInt a = H( "123456789ABCDEF" );

    EXPECT_EQ( ( BigInt( 0 ) << 40 ), BigInt( 0 ) );
    EXPECT_EQ( ( a << 0 ), a );
    EXPECT_EQ( ( a << 4 ).ToHex(), "123456789ABCDEF0" );
    EXPECT_EQ( ( a << 36 ).ToHex(), "123456789ABCDEF000000000" );
    EXPECT_EQ( ( a >> 0 ), a );
    EXPECT_EQ( ( a >> 4 ).ToHex(), "123456789ABCDE" );
    EXPECT_EQ( ( a >> 64 ), BigInt( 0 ) );
    EXPECT_EQ( ( ( a << 100 ) >> 100 ), a );

    BigInt x( 1 );
    x <<= 70;
    EXPECT_EQ( x.BitLength(), 71u );
    EXPECT_TRUE( x.Bit( 70 ) );
    EXPECT_FALSE( x.Bit( 69 ) );
    x >>= 70;
    EXPECT_EQ( x, BigInt( 1 ) );
}

TEST( BigIntTest, BitsParityAndCompare ) {

    EXPECT_EQ( BigInt( 0 ).BitLength(), 0u );
    EXPECT_EQ( BigInt( 1 ).BitLength(), 1u );
    EXPECT_EQ( H( "100000000" ).BitLength(), 33u );

    EXPECT_TRUE( H( "100" ).Bit( 8 ) );
    EXPECT_FALSE( H( "100" ).Bit( 7 ) );
    EXPECT_FALSE( H( "100" ).Bit( 500 ) );

    EXPECT_TRUE( BigInt( 0 ).IsEven() );
    EXPECT_FALSE( BigInt( 0 ).IsOdd() );
    EXPECT_TRUE( BigInt( 42 ).IsEven() );
    EXPECT_TRUE( BigInt( 43 ).IsOdd() );

    BigInt x;
    x.SetBit( 0 );
    x.SetBit( 70 );
    EXPECT_EQ( x.LimbCount(), 3u );
    EXPECT_TRUE( x.Bit( 0 ) );
    EXPECT_TRUE( x.Bit( 70 ) );
    EXPECT_FALSE( x.Bit( 69 ) );

    EXPECT_TRUE( BigInt( 5 ) < BigInt( 7 ) );
    EXPECT_TRUE( H( "100000000" ) > H( "FFFFFFFF" ) );
    EXPECT_EQ( BigInt( 42 ) <=> BigInt( 42 ), std::strong_ordering::equal );
}

TEST( BigIntTest, BytesAndLimbs ) {

    const uint8_t bytes1[] = { 0x00, 0x00, 0x12, 0x34, 0x56, 0x78, 0x9A };
    const BigInt b1 = BigInt::FromBytes( bytes1 );
    EXPECT_EQ( b1.ToHex(), "123456789A" );
    EXPECT_EQ( b1.LimbCount(), 2u );
    EXPECT_EQ( b1.Limb( 0 ), 0x3456789Au );
    EXPECT_EQ( b1.Limb( 1 ), 0x12u );
    EXPECT_EQ( b1.Low64(), 0x123456789AULL );

    EXPECT_TRUE( BigInt::FromBytes( {} ).IsZero() );
    const uint8_t zeros[] = { 0x00, 0x00, 0x00 };
    EXPECT_TRUE( BigInt::FromBytes( zeros ).IsZero() );

    const BigInt u64( 0xFEDCBA9876543210ULL );
    EXPECT_EQ( u64.LimbCount(), 2u );
    EXPECT_EQ( u64.Low64(), 0xFEDCBA9876543210ULL );
    EXPECT_EQ( u64.ToHex(), "FEDCBA9876543210" );

    const BigInt a = H( "123456789ABCDEF0" );
    const auto packed = a.ToBytes( 16 );
    EXPECT_EQ( packed.size(), 16u );
    EXPECT_EQ( BigInt::FromBytes( packed ), a );
}


TEST( NumberUtilsTest, ModMulAndModPow ) {

    EXPECT_EQ( modmul( BigInt( 10 ), BigInt( 20 ), BigInt( 1 ) ), BigInt( 0 ) );
    EXPECT_EQ( modmul( BigInt( 100 ), BigInt( 200 ), BigInt( 13 ) ), BigInt( ( 100 * 200 ) % 13 ) );

    EXPECT_EQ( modpow( BigInt( 2 ), BigInt( 10 ), BigInt( 1000 ) ), BigInt( 24 ) );
    EXPECT_EQ( modpow( BigInt( 5 ), BigInt( 0 ), BigInt( 13 ) ), BigInt( 1 ) );
    EXPECT_EQ( modpow( BigInt( 7 ), BigInt( 5 ), BigInt( 1 ) ), BigInt( 0 ) );
    EXPECT_EQ( modpow( BigInt( 5 ), BigInt( 22 ), BigInt( 23 ) ), BigInt( 1 ) );

    const BigInt p = ( BigInt( 1 ) << 127 ) - BigInt( 1 );
    EXPECT_EQ( modpow( BigInt( 3 ), p - BigInt( 1 ), p ), BigInt( 1 ) );
}

TEST( NumberUtilsTest, GcdAndInverse ) {

    EXPECT_EQ( gcd( BigInt( 48 ), BigInt( 18 ) ), BigInt( 6 ) );
    EXPECT_EQ( gcd( BigInt( 1071 ), BigInt( 462 ) ), BigInt( 21 ) );
    EXPECT_EQ( gcd( BigInt( 0 ), BigInt( 5 ) ), BigInt( 5 ) );
    EXPECT_EQ( gcd( BigInt( 5 ), BigInt( 0 ) ), BigInt( 5 ) );

    EXPECT_EQ( mod_inverse( BigInt( 3 ), BigInt( 11 ) ).value(), BigInt( 4 ) );
    EXPECT_EQ( mod_inverse( BigInt( 7 ), BigInt( 40 ) ).value(), BigInt( 23 ) );
    EXPECT_EQ( mod_inverse( BigInt( 65537 ), BigInt( 65537 ) * BigInt( 12345 ) ).error(), Error::NoInverse );
    EXPECT_EQ( mod_inverse( BigInt( 6 ), BigInt( 9 ) ).error(), Error::NoInverse );
    EXPECT_EQ( mod_inverse( BigInt( 1 ), BigInt( 1 ) ).error(), Error::NoInverse );
    EXPECT_EQ( mod_inverse( BigInt( 1 ), BigInt( 0 ) ).error(), Error::NoInverse );

    const BigInt m = H( "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF61" );
    const BigInt a = H( "123456789ABCDEF123456789" );
    const auto inv = mod_inverse( a, m );
    ASSERT_TRUE( inv.has_value() );
    EXPECT_EQ( modmul( a, *inv, m ), BigInt( 1 ) );
}

TEST( NumberUtilsTest, JacobiSymbol ) {

    EXPECT_EQ( jacobi_symbol( BigInt( 5 ), BigInt( 1 ) ), 1 );
    EXPECT_EQ( jacobi_symbol( BigInt( 2 ), BigInt( 7 ) ), 1 );
    EXPECT_EQ( jacobi_symbol( BigInt( 3 ), BigInt( 7 ) ), -1 );
    EXPECT_EQ( jacobi_symbol( BigInt( 7 ), BigInt( 7 ) ), 0 );
    EXPECT_EQ( jacobi_symbol( BigInt( 5 ), BigInt( 23 ) ), -1 );
    EXPECT_EQ( jacobi_symbol( BigInt( 4 ), BigInt( 23 ) ), 1 );
    EXPECT_EQ( jacobi_symbol( BigInt( 1 ), BigInt( 23 ) ), 1 );
    EXPECT_EQ( jacobi_symbol( BigInt( 1001 ), BigInt( 9907 ) ), -1 );
}

TEST( NumberUtilsTest, CrtCombine ) {

    const auto res1 = crt_combine( BigInt( 2 ), BigInt( 3 ), BigInt( 3 ), BigInt( 5 ) );
    ASSERT_TRUE( res1.has_value() );
    EXPECT_EQ( *res1, BigInt( 8 ) );

    const BigInt p = H( "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFF61" );
    const BigInt q = H( "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFF43" );
    const BigInt secret = H( "123456789ABCDEF0123456789ABCDEF0123456789ABCDEF" );

    const auto combined = crt_combine( secret % p, secret % q, p, q );
    ASSERT_TRUE( combined.has_value() );
    EXPECT_EQ( *combined, secret );
    EXPECT_EQ( *combined % p, secret % p );
    EXPECT_EQ( *combined % q, secret % q );

    EXPECT_EQ( crt_combine( BigInt( 1 ), BigInt( 2 ), BigInt( 6 ), BigInt( 9 ) ).error(), Error::NoInverse );
}


TEST( RandomTest, SeedReproducible ) {

    BbsGenerator g1( 123 );
    BbsGenerator g2( 123 );
    BbsGenerator g3( 124 );

    std::vector<uint8_t> a, b, c;
    for ( int i = 0; i < 64; ++i ) {
        a.push_back( g1.NextByte() );
        b.push_back( g2.NextByte() );
        c.push_back( g3.NextByte() );
    }

    EXPECT_EQ( a, b );
    EXPECT_NE( a, c );
}

TEST( RandomTest, DefaultCtorWorks ) {

    BbsGenerator rng;
    std::vector<uint8_t> bytes( 32 );
    for ( auto& b : bytes )
        b = rng.NextByte();

    const bool allSame = std::all_of( bytes.begin(), bytes.end(), [&]( uint8_t v ) { return v == bytes[0]; } );
    EXPECT_FALSE( allSame );
}

TEST( RandomTest, BitsAndRange ) {

    BbsGenerator rng( 5 );

    EXPECT_TRUE( rng.NextBits( 0 ).IsZero() );

    for ( size_t bits : { 1u, 7u, 8u, 64u, 100u } ) {
        for ( int i = 0; i < 40; ++i ) {
            EXPECT_LE( rng.NextBits( bits ).BitLength(), bits );
        }
    }

    EXPECT_EQ( rng.NextInRange( BigInt( 77 ), BigInt( 77 ) ), BigInt( 77 ) );

    const BigInt low( 1000 );
    const BigInt high( 1010 );
    for ( int i = 0; i < 100; ++i ) {
        const BigInt x = rng.NextInRange( low, high );
        EXPECT_TRUE( x >= low && x <= high );
    }
}

TEST( PrimalityTest, TrialDivisionAndMillerRabin ) {

    BbsGenerator rng( 1 );

    EXPECT_EQ( TrialDivision( BigInt( 561 ) ), 3u );
    EXPECT_EQ( TrialDivision( BigInt( 4 ) ), 2u );
    EXPECT_EQ( TrialDivision( BigInt( 97 ) ), 0u );
    EXPECT_EQ( TrialDivision( BigInt( 2999 ) ), 0u );

    EXPECT_FALSE( MillerRabinTest( BigInt( 0 ), 20, rng ) );
    EXPECT_FALSE( MillerRabinTest( BigInt( 1 ), 20, rng ) );
    EXPECT_TRUE( MillerRabinTest( BigInt( 2 ), 20, rng ) );
    EXPECT_TRUE( MillerRabinTest( BigInt( 3 ), 20, rng ) );
    EXPECT_FALSE( MillerRabinTest( BigInt( 100 ), 20, rng ) );

    size_t failedRound = 999;
    EXPECT_FALSE( MillerRabinTest( BigInt( 561 ), 30, rng, &failedRound ) );
    EXPECT_LT( failedRound, 30u );

    EXPECT_TRUE( IsProbablePrime( BigInt( 2 ), 30, rng ) );
    EXPECT_TRUE( IsProbablePrime( BigInt( 97 ), 30, rng ) );
    EXPECT_FALSE( IsProbablePrime( BigInt( 1 ), 30, rng ) );
    EXPECT_FALSE( IsProbablePrime( BigInt( 561 ), 30, rng ) );
    EXPECT_FALSE( IsProbablePrime( BigInt( 41041 ), 30, rng ) );
}

TEST( PrimalityTest, GenerateBlumPrimeAndLog ) {

    BbsGenerator rng( 2 );

    EXPECT_EQ( GenerateBlumPrime( 0, rng, 20 ).error(), Error::InvalidBitLength );
    EXPECT_EQ( GenerateBlumPrime( 2, rng, 20 ).error(), Error::InvalidBitLength );

    for ( int i = 0; i < 5; ++i ) {
        SearchLog log;
        const auto p = GenerateBlumPrime( 96, rng, 25, &log );
        ASSERT_TRUE( p.has_value() );

        EXPECT_EQ( p->ModSmall( 4 ), 3u );
        EXPECT_EQ( p->BitLength(), 96u );
        EXPECT_TRUE( IsProbablePrime( *p, 25, rng ) );
        EXPECT_EQ( log.tested, log.byTrialDivision + log.byMillerRabin + 1 );
        EXPECT_EQ( log.rejected.size(), log.byTrialDivision + log.byMillerRabin );
    }
}


class RabinTest : public ::testing::Test {

  protected:
    BbsGenerator rng{ 42 };
    KeyPair keys;

    void SetUp() override {

        const auto primes = GenerateBlumPrimes( 160, rng, 25 );
        ASSERT_TRUE( primes.has_value() );

        const auto kp = GenerateKeyPair( primes->p, primes->q, rng );
        ASSERT_TRUE( kp.has_value() );
        keys = *kp;
    }
};

TEST_F( RabinTest, KeyPairAndModulus ) {

    EXPECT_NE( keys.privateKey.p, keys.privateKey.q );
    EXPECT_EQ( keys.privateKey.p.ModSmall( 4 ), 3u );
    EXPECT_EQ( keys.privateKey.q.ModSmall( 4 ), 3u );
    EXPECT_EQ( keys.publicKey.n, Modulus( keys.privateKey ) );
    EXPECT_EQ( keys.publicKey.n, keys.privateKey.p * keys.privateKey.q );
    EXPECT_TRUE( keys.publicKey.b < keys.publicKey.n );
    EXPECT_EQ( keys.publicKey.b, keys.privateKey.b );
}

TEST_F( RabinTest, InvalidPrimesAndBitLength ) {

    EXPECT_EQ( GenerateBlumPrimes( 2, rng, 20 ).error(), Error::InvalidBitLength );
    EXPECT_EQ( GenerateKeyPair( BigInt( 7 ), BigInt( 7 ), rng ).error(), Error::InvalidPrimes );
    EXPECT_EQ( GenerateKeyPair( BigInt( 5 ), BigInt( 7 ), rng ).error(), Error::InvalidPrimes );
    EXPECT_EQ( GenerateKeyPair( BigInt( 7 ), BigInt( 5 ), rng ).error(), Error::InvalidPrimes );
    EXPECT_EQ( GenerateKeyPair( BigInt( 2 ), BigInt( 7 ), rng ).error(), Error::InvalidPrimes );
}

TEST_F( RabinTest, FormatAndUnformat ) {

    const size_t slot = ( keys.publicKey.n.BitLength() + 7 ) / 8 - 10;

    for ( const auto& message :
          { std::vector<uint8_t>{}, Bytes( "hello" ), std::vector<uint8_t>( slot, 0xAB ) } ) {

        const auto x = FormatMessage( message, keys.publicKey.n, rng );
        ASSERT_TRUE( x.has_value() );

        const auto back = UnformatMessage( *x, keys.publicKey.n );
        ASSERT_TRUE( back.has_value() );
        ASSERT_EQ( back->size(), slot );
        EXPECT_TRUE( std::equal( message.rbegin(), message.rend(), back->rbegin() ) );
    }

    const std::vector<uint8_t> tooLong( slot + 1, 'x' );
    EXPECT_EQ( FormatMessage( tooLong, keys.publicKey.n, rng ).error(), Error::MessageTooLong );

    const BigInt tinyN( 77 );
    EXPECT_EQ( FormatMessage( Bytes( "a" ), tinyN, rng ).error(), Error::InvalidBitLength );
    EXPECT_EQ( UnformatMessage( BigInt( 10 ), tinyN ).error(), Error::InvalidBitLength );

    EXPECT_EQ( UnformatMessage( BigInt( 12345 ), keys.publicKey.n ).error(), Error::FormatInvalid );
}

TEST_F( RabinTest, SqrtModBlumAndResidueRoot ) {

    const BigInt& p = keys.privateKey.p;
    const BigInt& q = keys.privateKey.q;
    const BigInt n = p * q;

    BigInt x = rng.NextInRange( BigInt( 2 ), n - BigInt( 2 ) );
    while ( gcd( x, n ) != BigInt( 1 ) )
        x += BigInt( 1 );

    const BigInt y = modmul( x, x, n );
    const auto roots = SqrtModBlum( y, p, q );
    ASSERT_TRUE( roots.has_value() );

    bool found = false;
    for ( size_t i = 0; i < 4; ++i ) {
        EXPECT_EQ( modmul( ( *roots )[i], ( *roots )[i], n ), y );
        found = found || ( ( *roots )[i] == x );
        for ( size_t j = i + 1; j < 4; ++j ) {
            EXPECT_NE( ( *roots )[i], ( *roots )[j] );
        }
    }
    EXPECT_TRUE( found );

    const BigInt resRoot = ResidueRoot( *roots, p, q );
    EXPECT_EQ( modmul( resRoot, resRoot, n ), y );
    EXPECT_EQ( jacobi_symbol( resRoot, p ), 1 );
    EXPECT_EQ( jacobi_symbol( resRoot, q ), 1 );

    BigInt nonRes( 2 );
    while ( jacobi_symbol( nonRes, p ) != -1 )
        nonRes += BigInt( 1 );
    EXPECT_EQ( SqrtModBlum( nonRes, p, q ).error(), Error::NotQuadraticResidue );
}

TEST_F( RabinTest, EncryptDecrypt ) {

    const std::string text = "Rabin extended scheme";
    const auto message = Bytes( text );

    const auto cipher = Encrypt( message, keys.publicKey, rng );
    ASSERT_TRUE( cipher.has_value() );

    const auto back = Decrypt( *cipher, keys.privateKey );
    ASSERT_TRUE( back.has_value() );

    const std::string recovered( back->end() - static_cast<ptrdiff_t>( text.size() ), back->end() );
    EXPECT_EQ( recovered, text );

    const auto emptyCipher = Encrypt( {}, keys.publicKey, rng );
    ASSERT_TRUE( emptyCipher.has_value() );
    const auto emptyBack = Decrypt( *emptyCipher, keys.privateKey );
    ASSERT_TRUE( emptyBack.has_value() );
    EXPECT_TRUE( std::all_of( emptyBack->begin(), emptyBack->end(), []( uint8_t b ) { return b == 0; } ) );
}

TEST_F( RabinTest, EncryptDecryptErrors ) {

    const BigInt& n = keys.publicKey.n;
    const BigInt& p = keys.privateKey.p;
    const BigInt& b = keys.publicKey.b;
    const size_t slot = ( n.BitLength() + 7 ) / 8 - 10;

    EXPECT_EQ( Encrypt( std::vector<uint8_t>( slot + 1, 'x' ), keys.publicKey, rng ).error(), Error::MessageTooLong );
    EXPECT_EQ( Encrypt( Bytes( "a" ), PublicKey{ BigInt( 77 ), BigInt( 1 ) }, rng ).error(), Error::InvalidBitLength );

    EXPECT_EQ( Decrypt( Ciphertext{ n, true, 1 }, keys.privateKey ).error(), Error::OutOfRange );

    auto badC2 = Encrypt( Bytes( "test" ), keys.publicKey, rng ).value();
    badC2.c2 = 0;
    EXPECT_EQ( Decrypt( badC2, keys.privateKey ).error(), Error::RootNotFound );

    const BigInt twoInv = mod_inverse( BigInt( 2 ), n ).value();
    const BigInt bHalf = modmul( b, twoInv, n );
    const BigInt bHalfSq = modmul( bHalf, bHalf, n );

    BigInt nonRes( 2 );
    while ( jacobi_symbol( nonRes, p ) != -1 )
        nonRes += BigInt( 1 );

    const BigInt badY = ( nonRes + n - bHalfSq ) % n;
    EXPECT_EQ( Decrypt( Ciphertext{ badY, false, 1 }, keys.privateKey ).error(), Error::NotQuadraticResidue );

    const BigInt rawX( 12345 );
    const BigInt w = ( rawX + bHalf ) % n;
    const Ciphertext rawCipher{ modmul( rawX, ( rawX + b ) % n, n ), w.IsOdd(), jacobi_symbol( w, n ) };
    EXPECT_EQ( Decrypt( rawCipher, keys.privateKey ).error(), Error::FormatInvalid );
}

TEST_F( RabinTest, EncryptDecryptRandomBatch ) {

    const size_t slot = ( keys.publicKey.n.BitLength() + 7 ) / 8 - 10;

    for ( int i = 0; i < 40; ++i ) {

        const size_t len = 1 + static_cast<size_t>( i ) % slot;
        std::vector<uint8_t> message( len );

        for ( auto& byte : message )
            byte = rng.NextByte();

        const auto cipher = Encrypt( message, keys.publicKey, rng );
        ASSERT_TRUE( cipher.has_value() );

        const auto back = Decrypt( *cipher, keys.privateKey );
        ASSERT_TRUE( back.has_value() );

        EXPECT_TRUE( std::equal( message.rbegin(), message.rend(), back->rbegin() ) );
    }
}

TEST_F( RabinTest, SignAndVerify ) {

    const auto message = Bytes( "sign me" );
    const auto signature = Sign( message, keys.privateKey, rng );
    ASSERT_TRUE( signature.has_value() );

    const auto ok = Verify( message, *signature, keys.publicKey );
    ASSERT_TRUE( ok.has_value() );
    EXPECT_TRUE( *ok );

    const auto emptySig = Sign( {}, keys.privateKey, rng );
    ASSERT_TRUE( emptySig.has_value() );
    EXPECT_TRUE( Verify( {}, *emptySig, keys.publicKey ).value() );
}

TEST_F( RabinTest, SignAndVerifyErrors ) {

    const size_t slot = ( keys.publicKey.n.BitLength() + 7 ) / 8 - 10;
    const std::vector<uint8_t> tooLong( slot + 1, 'z' );

    EXPECT_EQ( Sign( tooLong, keys.privateKey, rng ).error(), Error::MessageTooLong );
    EXPECT_EQ( Sign( Bytes( "a" ), PrivateKey{ BigInt( 7 ), BigInt( 11 ), BigInt( 1 ) }, rng ).error(),
               Error::InvalidBitLength );

    const auto message = Bytes( "sign me" );
    const auto signature = Sign( message, keys.privateKey, rng ).value();

    EXPECT_FALSE( Verify( Bytes( "sign ME" ), signature, keys.publicKey ).value() );

    const BigInt badSig = ( signature + BigInt( 1 ) ) % keys.publicKey.n;
    EXPECT_FALSE( Verify( message, badSig, keys.publicKey ).value() );

    EXPECT_EQ( Verify( message, keys.publicKey.n, keys.publicKey ).error(), Error::OutOfRange );

    EXPECT_FALSE( Verify( tooLong, signature, keys.publicKey ).value() );
    EXPECT_FALSE( Verify( Bytes( "a" ), BigInt( 5 ), PublicKey{ BigInt( 77 ), BigInt( 1 ) } ).value() );

    const auto otherPrimes = GenerateBlumPrimes( 160, rng, 25 );
    const auto otherKeys = GenerateKeyPair( otherPrimes->p, otherPrimes->q, rng );
    const auto foreignSig = Sign( message, otherKeys->privateKey, rng ).value();
    const auto foreignOk = Verify( message, foreignSig, keys.publicKey );
    EXPECT_TRUE( !foreignOk.has_value() || !*foreignOk );
}

TEST( ZnpTest, ChallengeAndHonest ) {

    BbsGenerator rng( 12345 );
    const BigInt p( 10007 );
    const BigInt q( 10039 );
    const BigInt n = p * q;

    const auto challenge = znp::MakeChallenge( n, rng );
    EXPECT_GE( challenge.t, BigInt( 2 ) );
    EXPECT_LE( challenge.t, n - BigInt( 2 ) );
    EXPECT_EQ( challenge.y, modmul( challenge.t, challenge.t, n ) );

    const auto z = znp::HonestResponse( challenge.y, p, q );
    ASSERT_TRUE( z.has_value() );
    EXPECT_EQ( modmul( *z, *z, n ), challenge.y );
    EXPECT_EQ( jacobi_symbol( *z, p ), 1 );
    EXPECT_EQ( jacobi_symbol( *z, q ), 1 );
}

TEST( ZnpTest, TryFactorCases ) {

    const BigInt p( 7 );
    const BigInt q( 11 );
    const BigInt n = p * q;

    EXPECT_FALSE( znp::TryFactor( BigInt( 3 ), BigInt( 3 ), n ).has_value() );
    EXPECT_FALSE( znp::TryFactor( BigInt( 3 ), BigInt( 74 ), n ).has_value() );

    const auto factor = znp::TryFactor( BigInt( 3 ), BigInt( 25 ), n );
    ASSERT_TRUE( factor.has_value() );
    EXPECT_TRUE( *factor == p || *factor == q );
}

TEST( ZnpTest, LocalAttack ) {

    BbsGenerator rng( 98765 );
    const auto primes = GenerateBlumPrimes( 64, rng, 12 );
    ASSERT_TRUE( primes.has_value() );

    const auto attack = znp::RunLocalAttack( primes->p, primes->q, rng, 64 );
    ASSERT_TRUE( attack.has_value() );

    const BigInt expectedLo = std::min( primes->p, primes->q );
    const BigInt expectedHi = std::max( primes->p, primes->q );

    EXPECT_EQ( attack->p, expectedLo );
    EXPECT_EQ( attack->q, expectedHi );
    EXPECT_GE( attack->attempts, 1u );
    EXPECT_LE( attack->attempts, 64u );
}

TEST( ZnpTest, LocalAttackZeroAttempts ) {

    BbsGenerator rng( 111 );
    const auto attack = znp::RunLocalAttack( BigInt( 7 ), BigInt( 11 ), rng, 0 );
    ASSERT_FALSE( attack.has_value() );
    EXPECT_EQ( attack.error(), Error::AttackFailed );
}

namespace {

struct TempDirGuard {
    std::filesystem::path path;

    TempDirGuard() {
        const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        path = std::filesystem::temp_directory_path() / ( "voibe_test_" + std::to_string( stamp ) );
        std::filesystem::create_directories( path );
    }

    ~TempDirGuard() {
        std::error_code ec;
        std::filesystem::remove_all( path, ec );
    }
};

}

TEST( KeyFilesTest, SaveAndLoadKeys ) {

    TempDirGuard tmp;
    BbsGenerator rng( 4242 );

    const auto primes = GenerateBlumPrimes( 64, rng, 10 );
    ASSERT_TRUE( primes.has_value() );

    const auto pair = GenerateKeyPair( primes->p, primes->q, rng );
    ASSERT_TRUE( pair.has_value() );

    const std::string pubFile = ( tmp.path / "alice.pub" ).string();
    const std::string privFile = ( tmp.path / "alice.key" ).string();

    ASSERT_TRUE( SavePublicKey( pubFile, pair->publicKey ).has_value() );
    ASSERT_TRUE( SavePrivateKey( privFile, pair->privateKey ).has_value() );

    const auto loadedPub = LoadPublicKey( pubFile );
    ASSERT_TRUE( loadedPub.has_value() );
    EXPECT_EQ( loadedPub->n, pair->publicKey.n );
    EXPECT_EQ( loadedPub->b, pair->publicKey.b );

    const auto loadedPriv = LoadPrivateKey( privFile );
    ASSERT_TRUE( loadedPriv.has_value() );
    EXPECT_EQ( loadedPriv->p, pair->privateKey.p );
    EXPECT_EQ( loadedPriv->q, pair->privateKey.q );
    EXPECT_EQ( loadedPriv->b, pair->privateKey.b );
}

TEST( KeyFilesTest, LoadOrCreateKeys ) {

    TempDirGuard tmp;
    BbsGenerator rng( 7777 );

    bool createdFirst = false;
    const auto first = LoadOrCreateKeyPair( tmp.path.string(), "bob", rng, 64, 10, &createdFirst );
    ASSERT_TRUE( first.has_value() );
    EXPECT_TRUE( createdFirst );

    bool createdSecond = true;
    const auto second = LoadOrCreateKeyPair( tmp.path.string(), "bob", rng, 64, 10, &createdSecond );
    ASSERT_TRUE( second.has_value() );
    EXPECT_FALSE( createdSecond );

    EXPECT_EQ( first->publicKey.n, second->publicKey.n );
    EXPECT_EQ( first->publicKey.b, second->publicKey.b );
    EXPECT_EQ( first->privateKey.p, second->privateKey.p );
    EXPECT_EQ( first->privateKey.q, second->privateKey.q );
}

TEST( KeyFilesTest, LoadErrors ) {

    TempDirGuard tmp;
    const std::string missing = ( tmp.path / "missing.key" ).string();

    EXPECT_EQ( LoadPublicKey( missing ).error(), Error::FileReadError );
    EXPECT_EQ( LoadPrivateKey( missing ).error(), Error::FileReadError );

    const std::string brokenPub = ( tmp.path / "broken.pub" ).string();
    {
        std::ofstream out( brokenPub );
        out << "n = 15\n";
    }
    EXPECT_EQ( LoadPublicKey( brokenPub ).error(), Error::InvalidKey );

    const std::string badPriv = ( tmp.path / "bad.key" ).string();
    {
        std::ofstream out( badPriv );
        out << "p = 5\nq = 7\nb = 3\n";
    }
    EXPECT_EQ( LoadPrivateKey( badPriv ).error(), Error::InvalidKey );
}