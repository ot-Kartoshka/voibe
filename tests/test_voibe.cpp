#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <gtest/gtest.h>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "BigInt.hpp"
#include "Errors.hpp"
#include "NumberUtils.hpp"

namespace fs = std::filesystem;

static BigInt H( const std::string& hex ) {

    return BigInt::FromHex( hex ).value();
}

static std::string DigestHex( const std::string& text ) {

    const Digest d = Sha256( std::vector<uint8_t>( text.begin(), text.end() ) );
    std::string out;
    static const char digits[] = "0123456789abcdef";

    for ( uint8_t b : d ) {
        out.push_back( digits[b >> 4] );
        out.push_back( digits[b & 0xF] );
    }

    return out;
}

TEST( BigIntTest, ParseAndPrint ) {

    EXPECT_EQ( H( "0" ).ToHex(), "0" );
    EXPECT_EQ( H( "00ff" ).ToHex(), "FF" );
    EXPECT_EQ( H( "0xdeadBEEF" ).ToHex(), "DEADBEEF" );
    EXPECT_EQ( BigInt::Parse( "123456789012345678901234567890" ).value().ToDec(), "123456789012345678901234567890" );
    EXPECT_EQ( BigInt::Parse( "0xFF" ).value(), BigInt( 255 ) );
    EXPECT_EQ( BigInt::Parse( "0b101" ).value(), BigInt( 5 ) );
    EXPECT_EQ( BigInt( 0 ).ToDec(), "0" );
    EXPECT_EQ( BigInt( 1000000000 ).ToDec(), "1000000000" );
}

TEST( BigIntTest, ParseErrors ) {

    EXPECT_EQ( BigInt::FromHex( "" ).error(), Error::InvalidInput );
    EXPECT_EQ( BigInt::FromHex( "12G4" ).error(), Error::NotANumber );
    EXPECT_EQ( BigInt::Parse( "12a" ).error(), Error::NotANumber );
    EXPECT_EQ( BigInt::Parse( "0b102" ).error(), Error::NotANumber );
    EXPECT_EQ( BigInt::Parse( "0b" ).error(), Error::ParseError );
}

TEST( BigIntTest, AddSubMul ) {

    const BigInt a = H( "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" );
    const BigInt one( 1 );

    EXPECT_EQ( ( a + one ).ToHex(), "100000000000000000000000000000000" );
    EXPECT_EQ( ( ( a + one ) - one ), a );
    EXPECT_EQ( ( a * a ).ToHex(), "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE00000000000000000000000000000001" );
    EXPECT_TRUE( ( a * BigInt( 0 ) ).IsZero() );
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
}

TEST( BigIntTest, Shifts ) {

    const BigInt a = H( "123456789ABCDEF" );

    EXPECT_EQ( ( a << 4 ).ToHex(), "123456789ABCDEF0" );
    EXPECT_EQ( ( a << 36 ).ToHex(), "123456789ABCDEF000000000" );
    EXPECT_EQ( ( a >> 4 ).ToHex(), "123456789ABCDE" );
    EXPECT_EQ( ( a >> 64 ), BigInt( 0 ) );
    EXPECT_EQ( ( ( a << 100 ) >> 100 ), a );
}

TEST( BigIntTest, BitsAndCompare ) {

    EXPECT_EQ( BigInt( 0 ).BitLength(), 0u );
    EXPECT_EQ( BigInt( 1 ).BitLength(), 1u );
    EXPECT_EQ( H( "100000000" ).BitLength(), 33u );
    EXPECT_TRUE( H( "100" ).Bit( 8 ) );
    EXPECT_FALSE( H( "100" ).Bit( 7 ) );
    EXPECT_TRUE( BigInt( 5 ) < BigInt( 7 ) );
    EXPECT_TRUE( H( "100000000" ) > H( "FFFFFFFF" ) );
}

TEST(BigIntTest, BytesAndLimbs) {

    const uint8_t bytes1[] = { 0x00, 0x00, 0x12, 0x34, 0x56, 0x78, 0x9A };
    const BigInt b1 = BigInt::FromBytes(bytes1);
    EXPECT_EQ(b1.ToHex(), "123456789A");
    EXPECT_EQ(b1.LimbCount(), 2u);
    EXPECT_EQ(b1.Limb(0), 0x3456789Au);
    EXPECT_EQ(b1.Limb(1), 0x12u);
    EXPECT_EQ(b1.Low64(), 0x123456789AULL);

    EXPECT_TRUE(BigInt::FromBytes({}).IsZero());
    const uint8_t zeros[] = { 0x00, 0x00, 0x00 };
    EXPECT_TRUE(BigInt::FromBytes(zeros).IsZero());

    const BigInt u64(0xFEDCBA9876543210ULL);
    EXPECT_EQ(u64.LimbCount(), 2u);
    EXPECT_EQ(u64.Low64(), 0xFEDCBA9876543210ULL);
    EXPECT_EQ(u64.ToHex(), "FEDCBA9876543210");
}

TEST(BigIntTest, ParitySetBitAndModSmall) {

    EXPECT_TRUE(BigInt(0).IsEven());
    EXPECT_FALSE(BigInt(0).IsOdd());
    EXPECT_TRUE(BigInt(42).IsEven());
    EXPECT_TRUE(BigInt(43).IsOdd());

    BigInt x;
    x.SetBit(0);
    x.SetBit(70);
    EXPECT_EQ(x.LimbCount(), 3u);
    EXPECT_TRUE(x.Bit(0));
    EXPECT_TRUE(x.Bit(70));
    EXPECT_FALSE(x.Bit(69));
    EXPECT_FALSE(x.Bit(500));

    const BigInt big = H("123456789ABCDEF0123456789ABCDEF");
    EXPECT_EQ(big.ModSmall(97), (big % BigInt(97)).Low64());
    EXPECT_EQ((big / BigInt(97)) * BigInt(97) + (big % BigInt(97)), big);

    EXPECT_EQ(BigInt::Parse("  \t 0x1A \n ").value(), BigInt(26));
}

TEST( NumberUtilsTest, ModPow ) {

    EXPECT_EQ( modpow( BigInt( 2 ), BigInt( 10 ), BigInt( 1000 ) ), BigInt( 24 ) );
    EXPECT_EQ( modpow( BigInt( 5 ), BigInt( 0 ), BigInt( 13 ) ), BigInt( 1 ) );
    EXPECT_EQ( modpow( BigInt( 7 ), BigInt( 5 ), BigInt( 1 ) ), BigInt( 0 ) );

    const BigInt p = ( BigInt( 1 ) << 127 ) - BigInt( 1 );
    EXPECT_EQ( modpow( BigInt( 3 ), p - BigInt( 1 ), p ), BigInt( 1 ) );
}

TEST( NumberUtilsTest, GcdAndInverse ) {

    EXPECT_EQ( gcd( BigInt( 48 ), BigInt( 18 ) ), BigInt( 6 ) );
    EXPECT_EQ( gcd( BigInt( 0 ), BigInt( 5 ) ), BigInt( 5 ) );

    EXPECT_EQ( mod_inverse( BigInt( 3 ), BigInt( 11 ) ).value(), BigInt( 4 ) );
    EXPECT_EQ( mod_inverse( BigInt( 65537 ), BigInt( 65537 ) * BigInt( 12345 ) ).error(), Error::NoInverse );

    const BigInt m = H( "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF61" );
    const BigInt a = H( "123456789ABCDEF123456789" );
    const auto inv = mod_inverse( a, m );

    ASSERT_TRUE( inv.has_value() );
    EXPECT_EQ( modmul( a, *inv, m ), BigInt( 1 ) );
    EXPECT_EQ( mod_inverse( BigInt( 6 ), BigInt( 9 ) ).error(), Error::NoInverse );
}

TEST( NumberUtilsTest, Jacobi ) {

    EXPECT_EQ( jacobi_symbol( BigInt( 2 ), BigInt( 7 ) ), 1 );
    EXPECT_EQ( jacobi_symbol( BigInt( 3 ), BigInt( 7 ) ), -1 );
    EXPECT_EQ( jacobi_symbol( BigInt( 7 ), BigInt( 7 ) ), 0 );
    EXPECT_EQ( jacobi_symbol( BigInt( 1001 ), BigInt( 9907 ) ), -1 );
}

TEST( NumberUtilsTest, ModMulAndCrt ) {

    EXPECT_EQ( modmul( BigInt( 10 ), BigInt( 20 ), BigInt( 1 ) ), BigInt( 0 ) );
    EXPECT_EQ( modmul( BigInt( 100 ), BigInt( 200 ), BigInt( 13 ) ), BigInt( ( 100 * 200 ) % 13 ) );

    const auto res1 = crt_combine( BigInt( 2 ), BigInt( 3 ), BigInt( 3 ), BigInt( 5 ) );
    ASSERT_TRUE( res1.has_value() );
    EXPECT_EQ( *res1, BigInt( 8 ) );

    const BigInt p = H( "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFF61" );
    const BigInt q = H( "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFF43" );
    const BigInt secret = H( "123456789ABCDEF0123456789ABCDEF0123456789ABCDEF" );
    const BigInt s1 = secret % p;
    const BigInt s2 = secret % q;

    const auto combined = crt_combine( s1, s2, p, q );
    ASSERT_TRUE( combined.has_value() );
    EXPECT_EQ( *combined, secret );
    EXPECT_EQ( *combined % p, s1 );
    EXPECT_EQ( *combined % q, s2 );

    const auto fail = crt_combine( BigInt( 1 ), BigInt( 2 ), BigInt( 6 ), BigInt( 9 ) );
    EXPECT_FALSE( fail.has_value() );
}

TEST( NumberUtilsTest, RabinDecryptSimulation ) {

    const BigInt p( 7 );
    const BigInt q( 11 );
    const BigInt n = p * q;

    const BigInt message( 20 );
    const BigInt cipher = modmul( message, message, n );

    const BigInt mp = modpow( cipher, ( p + BigInt( 1 ) ) / BigInt( 4 ), p );
    const BigInt mq = modpow( cipher, ( q + BigInt( 1 ) ) / BigInt( 4 ), q );

    const auto r1 = crt_combine( mp, mq, p, q ).value();
    const auto r2 = crt_combine( mp, q - mq, p, q ).value();
    const auto r3 = crt_combine( p - mp, mq, p, q ).value();
    const auto r4 = crt_combine( p - mp, q - mq, p, q ).value();

    const bool found = ( r1 == message || r2 == message || r3 == message || r4 == message );
    EXPECT_TRUE( found );
}
