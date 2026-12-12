#include <algorithm>
#include <chrono>
#include <charconv>
#include <cstdint>
#include <filesystem>
#include <format>
#include <optional>
#include <print>
#include <string>
#include <vector>

#include "AttackSession.hpp"
#include "BigInt.hpp"
#include "Console.hpp"
#include "Errors.hpp"
#include "KeyFiles.hpp"
#include "NumberUtils.hpp"
#include "Primality.hpp"
#include "Rabin.hpp"
#include "Random.hpp"
#include "ZNP.hpp"

using Clock = std::chrono::steady_clock;

namespace {

double ms( Clock::time_point t0 ) noexcept {

    return std::chrono::duration<double, std::milli>( Clock::now() - t0 ).count();
}

std::vector<uint8_t> text_bytes( const std::string& text ) {

    return std::vector<uint8_t>( text.begin(), text.end() );
}

std::string strip_leading_zeros( const std::vector<uint8_t>& bytes ) {

    size_t i = 0;
    while ( i + 1 < bytes.size() && bytes[i] == 0 )
        ++i;

    return std::string( bytes.begin() + static_cast<ptrdiff_t>( i ), bytes.end() );
}

struct Args {

    enum class Mode : uint8_t {
        Help,
        Demo,
        GenPrime,
        Primality,
        KeyGen,
        Encrypt,
        Decrypt,
        Sign,
        Verify,
        Server,
        Znp,
        Attack,
        Benchmark,
    };

    Mode mode = Mode::Help;
    std::vector<std::string> positional;

    std::size_t bits = 1024u;
    std::size_t rounds = 30u;
    std::optional<uint64_t> seed;
    bool show_rejected = false;

    bool error = false;
    std::string error_msg;
};

std::optional<uint64_t> parse_uint( const std::string& s ) {

    uint64_t value = 0u;
    const auto [ptr, ec] = std::from_chars( s.data(), s.data() + s.size(), value );

    if ( ec != std::errc() || ptr != s.data() + s.size() ) return std::nullopt;
    return value;
}

BbsGenerator make_generator( const Args& args ) {

    return args.seed ? BbsGenerator( *args.seed ) : BbsGenerator();
}

std::vector<std::string> search_lines( const SearchLog& log ) {

    return {
        "  перевірено кандидатів       : " + std::to_string( log.tested ),
        "  відсіяно пробними діленнями : " + std::to_string( log.byTrialDivision ),
        "  відсіяно Міллером-Рабіном   : " + std::to_string( log.byMillerRabin ),
    };
}

void print_rejected( const std::string& name, const SearchLog& log ) {

    std::vector<std::string> lines;

    for ( const auto& r : log.rejected )
        lines.push_back( "  " + r.value.ToHex() + "  -  " + r.reason );

    if ( lines.empty() ) lines.push_back( "  (жодного)" );

    print_block( "Кандидати, що не пройшли тест: " + name, lines );
}

std::optional<PublicKey> read_public( const std::string& path ) {

    const auto key = LoadPublicKey( path );

    if ( !key ) {
        std::println( stderr, "Помилка ({}): {}", path, error_to_string( key.error() ) );
        return std::nullopt;
    }

    return *key;
}

std::optional<PrivateKey> read_private( const std::string& path ) {

    const auto key = LoadPrivateKey( path );

    if ( !key ) {
        std::println( stderr, "Помилка ({}): {}", path, error_to_string( key.error() ) );
        return std::nullopt;
    }

    return *key;
}

int run_genprime( const Args& args ) {

    std::size_t bits = args.bits;

    if ( !args.positional.empty() ) {

        const auto parsed = parse_uint( args.positional[0] );
        if ( !parsed || *parsed < 16u ) {
            std::println( stderr, "Помилка: довжина має бути числом >= 16." );
            return 1;
        }

        bits = static_cast<std::size_t>( *parsed );
    }


    BbsGenerator rng = make_generator( args );
    SearchLog log;

    const auto t0 = Clock::now();
    const auto prime = GenerateBlumPrime( bits, rng, args.rounds, &log );
    const double elapsed = ms( t0 );

    if ( !prime ) {
        std::println( stderr, "Помилка: {}", error_to_string( prime.error() ) );
        return 1;
    }

    std::vector<std::string> lines = {
        field( "p", prime->ToHex() ),
        field( "dec", prime->ToDec() ),
        field( "біт", std::to_string( prime->BitLength() ) ),
        field( "p mod 4", std::to_string( prime->ModSmall( 4 ) ) ),
        field( "час", std::format( "{:.3f} мс", elapsed ) ),
    };

    for ( const auto& l : search_lines( log ) )
        lines.push_back( l );

    print_block( "Число Блюма (4k+3)", lines );

    if ( args.show_rejected ) print_rejected( "p", log );
    return 0;
}

int run_primality( const std::string& text, const Args& args ) {

    const auto parsed = BigInt::Parse( text );

    if ( !parsed ) {
        std::println( stderr, "Помилка парсингу: {}", error_to_string( parsed.error() ) );
        return 1;
    }

    const BigInt& n = *parsed;
    BbsGenerator rng = make_generator( args );

    print_block( "Вхідне число", {
                                     field( "dec", n.ToDec() ),
                                     field( "hex", n.ToHex() ),
                                     field( "біт", std::to_string( n.BitLength() ) ),
                                     field( "n mod 4", std::to_string( n.ModSmall( 4 ) ) ),
                                 } );

    auto t0 = Clock::now();
    const uint32_t divisor = TrialDivision( n );
    const double t_trial = ms( t0 );

    t0 = Clock::now();
    const bool mr = MillerRabinTest( n, args.rounds, rng );
    const double t_mr = ms( t0 );

    print_block( "Тести простоти",
                 {
                     std::format( "  Пробні ділення : {}  ({:.3f} мс)",
                                  divisor ? "ділиться на " + std::to_string( divisor ) : std::string( "дільників немає" ),
                                  t_trial ),
                     std::format( "  Міллер-Рабін   : {}  ({:.3f} мс, k={})", mr ? "ПРОСТЕ" : "СКЛАДЕНЕ", t_mr,
                                  args.rounds ),
                 } );

    return 0;
}

struct Setup {
    BlumPrimePair pairsA;
    BlumPrimePair pairsB;
    KeyPair a;
    KeyPair b;
};

std::optional<Setup> make_setup( const Args& args, BbsGenerator& rng ) {

    auto pairsA = GenerateBlumPrimes( args.bits, rng, args.rounds );
    if ( !pairsA ) {
        std::println( stderr, "Помилка генерації простих (A): {}", error_to_string( pairsA.error() ) );
        return std::nullopt;
    }

    auto pairsB = GenerateBlumPrimes( args.bits, rng, args.rounds );
    if ( !pairsB ) {
        std::println( stderr, "Помилка генерації простих (B): {}", error_to_string( pairsB.error() ) );
        return std::nullopt;
    }

    auto a = GenerateKeyPair( pairsA->p, pairsA->q, rng );
    auto b = GenerateKeyPair( pairsB->p, pairsB->q, rng );

    if ( !a || !b ) {
        std::println( stderr, "Помилка генерації ключів: {}", error_to_string( !a ? a.error() : b.error() ) );
        return std::nullopt;
    }

    return Setup{ std::move( *pairsA ), std::move( *pairsB ), std::move( *a ), std::move( *b ) };
}

int run_keygen( const Args& args ) {

    BbsGenerator rng = make_generator( args );
    const auto setup = make_setup( args, rng );
    if ( !setup ) return 1;

    const std::filesystem::path dir = args.positional[0];
    std::filesystem::create_directories( dir );

    const std::vector<std::pair<std::string, const KeyPair*>> users = { { "A", &setup->a }, { "B", &setup->b } };
    std::vector<std::string> lines;

    for ( const auto& [name, keys] : users ) {

        const std::string pub = ( dir / ( name + ".pub" ) ).string();
        const std::string priv = ( dir / ( name + ".key" ) ).string();

        const auto r1 = SavePublicKey( pub, keys->publicKey );
        const auto r2 = SavePrivateKey( priv, keys->privateKey );

        if ( !r1 || !r2 ) {
            std::println( stderr, "Помилка: {}", error_to_string( !r1 ? r1.error() : r2.error() ) );
            return 1;
        }

        lines.push_back( "  " + name + ": " + pub + ", " + priv + "  (n: " + std::to_string( keys->publicKey.n.BitLength() ) +
                         " біт)" );
    }

    print_block( "Ключі збережено", lines );
    return 0;
}

int run_demo( const Args& args ) {

    BbsGenerator rng = make_generator( args );
    bool all_ok = true;

    print_block( "Параметри",
                 {
                     field( "біт", std::to_string( args.bits ) + " (довжина кожного з p, q абонентів A і B)" ),
                     field( "тест", "пробні ділення + Міллер-Рабін, k = " + std::to_string( args.rounds ) ),
                     field( "датчик", "BBS, зерно: " +
                                          ( args.seed ? std::to_string( *args.seed ) : std::string( "випадкове" ) ) ),
                 } );

    const auto t_setup = Clock::now();
    const auto setup = make_setup( args, rng );
    if ( !setup ) return 1;
    const double setup_ms = ms( t_setup );

    const std::vector<std::tuple<std::string, const BlumPrimePair*>> primePairs = {
        { "A", &setup->pairsA }, { "B", &setup->pairsB } };

    for ( const auto& [owner, pp] : primePairs ) {

        const std::array<std::pair<std::string, const BigInt*>, 2> primes = { { { "p", &pp->p }, { "q", &pp->q } } };

        for ( size_t i = 0; i < primes.size(); ++i ) {

            std::vector<std::string> lines = { field( primes[i].first + " (" + owner + ")", primes[i].second->ToHex() ),
                                               field( "біт", std::to_string( primes[i].second->BitLength() ) ),
                                               field( "mod 4", std::to_string( primes[i].second->ModSmall( 4 ) ) ) };

            for ( const auto& l : search_lines( pp->logs[i] ) )
                lines.push_back( l );

            print_block( "Просте число " + primes[i].first + " абонента " + owner, lines );
            if ( args.show_rejected ) print_rejected( primes[i].first + " (" + owner + ")", pp->logs[i] );
        }
    }

    const std::vector<std::pair<std::string, const KeyPair*>> users = { { "A", &setup->a }, { "B", &setup->b } };

    for ( const auto& [name, keys] : users ) {

        print_block( "Ключ абонента " + name,
                     {
                         field( "p", keys->privateKey.p.ToHex() ),
                         field( "q", keys->privateKey.q.ToHex() ),
                         field( "n", keys->publicKey.n.ToHex() ),
                         field( "b", keys->publicKey.b.ToHex() ),
                         field( "біт n", std::to_string( keys->publicKey.n.BitLength() ) ),
                     } );
    }

    std::println( "  час генерації простих і ключів: {:.1f} мс\n", setup_ms );

    for ( const auto& [name, keys] : users ) {

        const std::string text = "Lab3 Rabin msg " + name;
        const auto bytes = text_bytes( text );

        const auto cipher = Encrypt( bytes, keys->publicKey, rng );
        std::expected<std::vector<uint8_t>, Error> back = std::unexpected( Error::InvalidInput );

        if ( cipher ) back = Decrypt( *cipher, keys->privateKey );

        const bool ok = cipher && back && strip_leading_zeros( *back ) == text;
        all_ok = all_ok && ok;

        print_block( "Шифрування для абонента " + name,
                     {
                         field( "m", text ),
                         field( "Y", cipher ? hex_bytes( cipher->y ) : "-" ),
                         field( "c1,c2", cipher ? ( cipher->c1 ? "1" : "0" ) + std::string( ", " ) +
                                                      ( cipher->c2 == 1 ? "1" : "-1" )
                                               : "-" ),
                         field( "m`", back ? strip_leading_zeros( *back ) : "-" ),
                         "  m` = m  " + verdict( ok ),
                     } );
    }

    for ( const auto& [name, keys] : users ) {

        const std::string text = "Lab3 Rabin sign " + name;
        const auto bytes = text_bytes( text );

        const auto sig = Sign( bytes, keys->privateKey, rng );

        const auto good = sig ? Verify( bytes, *sig, keys->publicKey ) : std::unexpected( Error::InvalidInput );
        const auto tampered_bytes = text_bytes( text + "!" );
        const auto tampered = sig ? Verify( tampered_bytes, *sig, keys->publicKey ) : std::unexpected( Error::InvalidInput );

        const bool good_ok = good && *good;
        const bool tampered_ok = tampered && !*tampered;
        all_ok = all_ok && good_ok && tampered_ok;

        print_block( "Цифровий підпис абонента " + name,
                     {
                         field( "m", text ),
                         field( "s", sig ? hex_bytes( *sig ) : "-" ),
                         "  перевірка (m, s)       : " + std::string( good_ok ? "підпис вірний" : "підпис НЕВІРНИЙ" ) +
                             "  " + verdict( good_ok ),
                         "  перевірка (m + '!', s)  : " + std::string( tampered_ok ? "підпис відхилено" : "підпис ПРИЙНЯТО" ) +
                             "  " + verdict( tampered_ok ),
                     } );
    }

    {
        const BigInt n = setup->a.privateKey.p * setup->a.privateKey.q;
        const BigInt x = rng.NextInRange( BigInt( 2 ), n - BigInt( 2 ) );
        const BigInt y = modmul( x, x, n );
        const BigInt y4 = modmul( y, y, n );


        const auto z = znp::HonestResponse( y4, setup->a.privateKey.p, setup->a.privateKey.q );
        const bool complete = z && modmul( *z, *z, n ) == y4 && *z == modpow( x, BigInt( 2 ), n );
        all_ok = all_ok && complete;

        print_block( "Протокол ZNP: абонент A доводить знання розкладу n",
                     {
                         field( "n", n.ToHex() ),
                         field( "x", x.ToHex() ),
                         field( "y = x^4 mod n", y4.ToHex() ),
                         field( "z = sqrt(y) mod n", z ? z->ToHex() : "-" ),
                         "  перевірка z = x^2 mod n  " + verdict( complete ),
                     } );
    }

    {
        const BigInt& p = setup->a.privateKey.p;
        const BigInt& q = setup->a.privateKey.q;
        const BigInt n = p * q;

        std::vector<std::string> lines;
        bool broken = false;
        BigInt foundP, foundQ;
        size_t finalAttempt = 0;

        for ( size_t attempt = 1; attempt <= 50 && !broken; ++attempt ) {

            const znp::Challenge challenge = znp::MakeChallenge( n, rng );
            const auto z = znp::HonestResponse( challenge.y, p, q );

            if ( !z ) {
                lines.push_back( "  спроба " + std::to_string( attempt ) + ": Боб не зміг обчислити корінь (не повинно траплятись)" );
                continue;
            }

            const auto factor = znp::TryFactor( challenge.t, *z, n );

            if ( !factor ) {
                lines.push_back( "  спроба " + std::to_string( attempt ) + ": t == +-z (mod n), нічого не здобуто" );
                continue;
            }

            foundP = std::min( *factor, n / *factor );
            foundQ = std::max( *factor, n / *factor );
            finalAttempt = attempt;
            broken = true;

            lines.push_back( "  спроба " + std::to_string( attempt ) + ": t = " + challenge.t.ToHex() );
            lines.push_back( "              z = " + z->ToHex() );
            lines.push_back( "              gcd(t - z, n) = " + foundP.ToHex() + "  (p)" );
        }

        const bool factored_ok = broken && foundP * foundQ == n && foundP != BigInt( 1 ) && foundQ != n;
        all_ok = all_ok && factored_ok;

        lines.push_back( "" );
        lines.push_back( field( "n", n.ToHex() ) );
        lines.push_back( field( "p", broken ? foundP.ToHex() : "-" ) );
        lines.push_back( field( "q", broken ? foundQ.ToHex() : "-" ) );
        lines.push_back( "  номер успішної спроби : " + ( broken ? std::to_string( finalAttempt ) : std::string( "-" ) ) );
        lines.push_back( "  p*q = n                 " + verdict( factored_ok ) );

        print_block( "Атака на протокол ZNP (локальна симуляція, абонент A - жертва)", lines );
    }

    std::println( "{}", all_ok ? "Усі перевірки пройдені." : "Є помилки в перевірках!" );
    return all_ok ? 0 : 1;
}

int run_encrypt( const Args& args ) {

    const auto key = read_public( args.positional[0] );
    if ( !key ) return 1;

    BbsGenerator rng = make_generator( args );
    const auto bytes = text_bytes( args.positional[1] );
    const auto cipher = Encrypt( bytes, *key, rng );

    if ( !cipher ) {
        std::println( stderr, "Помилка: {}", error_to_string( cipher.error() ) );
        return 1;
    }

    print_block( "Шифрування", {
                                    field( "m", args.positional[1] ),
                                    field( "Y", hex_bytes( cipher->y ) ),
                                    field( "c1", cipher->c1 ? "1" : "0" ),
                                    field( "c2", cipher->c2 == 1 ? "1" : "-1" ),
                                } );
    return 0;
}

int run_decrypt( const Args& args ) {

    const auto key = read_private( args.positional[0] );
    const auto y = BigInt::FromHex( args.positional[1] );
    if ( !key || !y ) {
        std::println( stderr, "Помилка: некоректний ключ або шифртекст Y." );
        return 1;
    }

    if ( args.positional[2] != "0" && args.positional[2] != "1" ) {
        std::println( stderr, "Помилка: c1 має бути 0 або 1." );
        return 1;
    }

    if ( args.positional[3] != "-1" && args.positional[3] != "1" ) {
        std::println( stderr, "Помилка: c2 має бути -1 або 1." );
        return 1;
    }

    const Ciphertext cipher{ *y, args.positional[2] == "1", args.positional[3] == "1" ? 1 : -1 };
    const auto message = Decrypt( cipher, *key );

    if ( !message ) {
        std::println( stderr, "Помилка: {}", error_to_string( message.error() ) );
        return 1;
    }

    print_block( "Розшифрування", { field( "Y", hex_bytes( *y ) ), field( "m", strip_leading_zeros( *message ) ) } );
    return 0;
}

int run_sign( const Args& args ) {

    const auto key = read_private( args.positional[0] );
    if ( !key ) return 1;

    BbsGenerator rng = make_generator( args );
    const auto bytes = text_bytes( args.positional[1] );
    const auto sig = Sign( bytes, *key, rng );

    if ( !sig ) {
        std::println( stderr, "Помилка: {}", error_to_string( sig.error() ) );
        return 1;
    }

    print_block( "Підпис", { field( "m", args.positional[1] ), field( "s", hex_bytes( *sig ) ) } );
    return 0;
}

int run_verify( const Args& args ) {

    const auto key = read_public( args.positional[0] );
    const auto s = BigInt::FromHex( args.positional[2] );
    if ( !key || !s ) return 1;

    const auto bytes = text_bytes( args.positional[1] );
    const auto ok = Verify( bytes, *s, *key );

    print_block( "Перевірка підпису",
                 { field( "m", args.positional[1] ), field( "s", hex_bytes( *s ) ),
                   ok && *ok ? "  підпис вірний" : "  підпис хибний" } );
    return ( ok && *ok ) ? 0 : 1;
}

int run_server( const Args& args ) {

    BbsGenerator rng = make_generator( args );

    SessionOptions options;
    options.bits = args.bits;
    options.rounds = args.rounds;

    return RunRabinSession( options, rng );
}

int run_znp( const Args& args ) {

    BbsGenerator rng = make_generator( args );
    return RunZnpSession( rng );
}

int run_attack( const Args& args ) {

    std::size_t bits = args.bits;

    if ( !args.positional.empty() ) {

        const auto parsed = parse_uint( args.positional[0] );
        if ( !parsed || *parsed < 16u ) {
            std::println( stderr, "Помилка: довжина має бути числом >= 16." );
            return 1;
        }
        bits = static_cast<std::size_t>( *parsed );
    }


    BbsGenerator rng = make_generator( args );

    const auto primes = GenerateBlumPrimes( bits, rng, args.rounds );
    if ( !primes ) {
        std::println( stderr, "Помилка генерації простих: {}", error_to_string( primes.error() ) );
        return 1;
    }

    const BigInt n = primes->p * primes->q;

    print_block( "Ціль атаки",
                 { field( "p", primes->p.ToHex() ), field( "q", primes->q.ToHex() ), field( "n", n.ToHex() ),
                   field( "біт n", std::to_string( n.BitLength() ) ) } );

    for ( size_t attempt = 1; attempt <= 200; ++attempt ) {

        const znp::Challenge challenge = znp::MakeChallenge( n, rng );
        const auto z = znp::HonestResponse( challenge.y, primes->p, primes->q );

        if ( !z ) {
            std::println( stderr, "Помилка Боба: {}", error_to_string( z.error() ) );
            return 1;
        }

        print_block( "Спроба #" + std::to_string( attempt ),
                     { field( "t", challenge.t.ToHex() ), field( "y = t^2 mod n", challenge.y.ToHex() ),
                       field( "z (від Боба)", z->ToHex() ) } );

        const auto factor = znp::TryFactor( challenge.t, *z, n );

        if ( !factor ) {
            std::println( "  t == ±z (mod n), переходимо до наступної спроби.\n" );
            continue;
        }

        const BigInt p = std::min( *factor, n / *factor );
        const BigInt q = std::max( *factor, n / *factor );

        print_block( "Атаку завершено",
                     { field( "p", p.ToHex() ), field( "q", q.ToHex() ), "  номер спроби : " + std::to_string( attempt ),
                       "  p*q = n         : " + verdict( p * q == n ) } );

        return ( p * q == n ) ? 0 : 1;
    }

    std::println( stderr, "Атаку не завершено за 200 спроб (вкрай малоймовірно)." );
    return 1;
}

void bench_sqrt( const Args& args ) {

    std::vector<std::string> lines = { "  " + str_ljust( "біт n/2", 10u ) + str_ljust( "CRT, мс", 14u ) + "перебір, мс" };

    for ( const std::size_t bits : { 64u, 128u, 256u, 512u, 1024u } ) {

        BbsGenerator rng( 2024u );

        const auto primes = GenerateBlumPrimes( bits, rng, args.rounds );
        if ( !primes ) continue;

        const BigInt n = primes->p * primes->q;
        const BigInt x = rng.NextInRange( BigInt( 2 ), n - BigInt( 2 ) );
        const BigInt y = modmul( x, x, n );

        auto t0 = Clock::now();
        const auto roots = SqrtModBlum( y, primes->p, primes->q );
        const double crt_ms = ms( t0 );

        t0 = Clock::now();
        BigInt bruteRoot;
        for ( BigInt cand( 0 ); cand < n; cand += BigInt( 1 ) ) {
            if ( modmul( cand, cand, n ) == y ) {
                bruteRoot = cand;
                break;
            }
            if ( cand.Low64() > 200000 ) break;
        }
        const double brute_ms = ms( t0 );

        lines.push_back( "  " + str_ljust( std::to_string( bits ), 10u ) +
                         str_ljust( roots ? std::format( "{:.4f}", crt_ms ) : "-", 14u ) +
                         std::format( "{:.1f} (перші 2*10^5)", brute_ms ) );
    }

    print_block( "Бенчмарк: пошук кореня через КТЛ проти наївного перебору", lines );
}

void bench_attack( const Args& args ) {

    BbsGenerator rng = make_generator( args );
    std::vector<std::string> lines = { "  " + str_ljust( "біт n/2", 10u ) + str_ljust( "середнє к-ть спроб", 20u ) + "час/спробу, мс" };

    for ( const std::size_t bits : { 64u, 128u, 256u } ) {

        const auto primes = GenerateBlumPrimes( bits, rng, args.rounds );
        if ( !primes ) continue;

        const size_t runs = 200;
        size_t total = 0;

        const auto t0 = Clock::now();
        for ( size_t i = 0; i < runs; ++i ) {
            const auto result = znp::RunLocalAttack( primes->p, primes->q, rng, 200 );
            if ( result ) total += result->attempts;
        }
        const double perAttempt = ms( t0 ) / static_cast<double>( total ? total : 1 );

        lines.push_back( "  " + str_ljust( std::to_string( bits ), 10u ) +
                         str_ljust( std::format( "{:.3f}", double( total ) / runs ), 20u ) +
                         std::format( "{:.3f}", perAttempt ) );
    }

    print_block( "Бенчмарк: середня кількість спроб атаки ZNP (теоретично - 2)", lines );
}

int run_benchmark( const Args& args ) {

    bench_sqrt( args );
    bench_attack( args );
    return 0;
}

void print_help( const std::string& prog ) {

    const std::vector<std::string> lines = {

        "Використання: " + prog + " --demo [ОПЦІЇ]",
        "              " + prog + " --genprime [БІТ] [ОПЦІЇ]",
        "              " + prog + " --primality ЧИСЛО [ОПЦІЇ]",
        "              " + prog + " --keygen ТЕКА [ОПЦІЇ]",
        "              " + prog + " --encrypt PUB \"текст\"",
        "              " + prog + " --decrypt KEY Y c1 c2",
        "              " + prog + " --sign KEY \"текст\"",
        "              " + prog + " --verify PUB \"текст\" S",
        "              " + prog + " --attack [БІТ] [ОПЦІЇ]",
        "              " + prog + " --server [ОПЦІЇ] | --znp",
        "              " + prog + " --benchmark",
        "",
        "ПОВНИЙ ПРОГІН ПРАКТИКУМУ:",
        "  --demo                Прості p, q для A і B -> ключі -> Encrypt/Decrypt, Sign/Verify,",
        "                        чесний прогін ZNP та локальна атака на ZNP (з перевірками)",
        "",
        "ПРОСТІ ЧИСЛА:",
        "  --genprime [БІТ]      Згенерувати число Блюма (4k+3) заданої довжини (>= 16)",
        "  --primality ЧИСЛО     Тести простоти: пробні ділення, Міллер-Рабін",
        "",
        "КЛЮЧІ ТА ОПЕРАЦІЇ (ключі - файли з --keygen, Y/s - у hex):",
        "  --keygen ТЕКА         Створити ТЕКА/A.pub, A.key, B.pub, B.key",
        "  --encrypt PUB \"текст\" Шифрування повідомлення (Encrypt)",
        "  --decrypt KEY Y c1 c2 Розшифрування повідомлення (Decrypt)",
        "  --sign KEY \"текст\"    Формування цифрового підпису (Sign)",
        "  --verify PUB \"текст\" S Перевірка цифрового підпису (Verify)",
        "",
        "ПРОТОКОЛ ZNP ТА АТАКА:",
        "  --attack [БІТ]        Локальна атака на ZNP (Аліса і Боб - в одному процесі)",
        "  --server              Ручна звірка Rabin з asymcryptwebservice (меню)",
        "  --znp                 Атака на ZNP проти реального asymcryptwebservice",
        "",
        "ОПЦІЇ:",
        "  --bits N              Довжина кожного простого в бітах (>= 16, за замовчуванням 1024)",
        "  --rounds K            Кількість основ у тесті Міллера-Рабіна (за замовчуванням 30)",
        "  --seed S              Зерно BBS",
        "  --show-rejected       Показати кандидатів, що не пройшли тест простоти",
        "  -b, --benchmark       Порівняння швидкості (КТЛ-корінь, атака ZNP)",
        "  -h, --help            Ця довідка",
        "",
        "ПРИКЛАДИ:",
        "  " + prog + " --demo --seed 42",
        "  " + prog + " --demo --bits 384 --show-rejected",
        "  " + prog + " --attack 256 --seed 1",
        "  " + prog + " --keygen keys",
        "  " + prog + " --encrypt keys/B.pub \"привіт\"",
        "  " + prog + " --server --bits 256",
        "  " + prog + " --znp",

    };


    std::size_t cw = 0u;
    for ( const auto& l : lines )
        cw = std::max( cw, utf8_width( l ) );
    const auto [title_line, TW] = make_section_title( "Довідка", cw + 4u );
    const std::size_t cw_box = TW > 4u ? TW - 4u : cw;

    std::println( "{}", title_line );
    for ( const auto& l : lines )
        std::println( "• {} •", str_ljust( l, cw_box ) );
    std::println( "{}", make_border( TW ) );
}

std::size_t needed_args( Args::Mode mode ) {

    switch ( mode ) {
    case Args::Mode::KeyGen:
    case Args::Mode::Primality:
        return 1u;
    case Args::Mode::Encrypt:
    case Args::Mode::Sign:
        return 2u;
    case Args::Mode::Verify:
        return 3u;
    case Args::Mode::Decrypt:
        return 4u;
    default:
        return 0u;
    }
}

Args parse_args( int argc, char** argv ) {

    Args a;

    auto fail = [&]( const std::string& msg ) {
        a.error = true;
        a.error_msg = msg;
    };

    for ( int i = 1; i < argc; ++i ) {

        const std::string arg = argv[i];

        if ( arg == "-h" || arg == "--help" ) {
            a.mode = Args::Mode::Help;
            return a;
        } else if ( arg == "--demo" )
            a.mode = Args::Mode::Demo;
        else if ( arg == "--genprime" )
            a.mode = Args::Mode::GenPrime;
        else if ( arg == "-p" || arg == "--primality" )
            a.mode = Args::Mode::Primality;
        else if ( arg == "--keygen" )
            a.mode = Args::Mode::KeyGen;
        else if ( arg == "--encrypt" )
            a.mode = Args::Mode::Encrypt;
        else if ( arg == "--decrypt" )
            a.mode = Args::Mode::Decrypt;
        else if ( arg == "--sign" )
            a.mode = Args::Mode::Sign;
        else if ( arg == "--verify" )
            a.mode = Args::Mode::Verify;
        else if ( arg == "--server" )
            a.mode = Args::Mode::Server;
        else if ( arg == "--znp" )
            a.mode = Args::Mode::Znp;
        else if ( arg == "--attack" )
            a.mode = Args::Mode::Attack;
        else if ( arg == "-b" || arg == "--benchmark" )
            a.mode = Args::Mode::Benchmark;

        else if ( arg == "--show-rejected" )
            a.show_rejected = true;

        else if ( arg == "--bits" || arg == "--rounds" || arg == "--seed" ) {

            if ( i + 1 >= argc ) {
                fail( "Після " + arg + " очікується число." );
                return a;
            }

            const auto value = parse_uint( argv[++i] );
            if ( !value ) {
                fail( "Некоректне значення для " + arg + "." );
                return a;
            }

            if ( arg == "--bits" )
                a.bits = static_cast<std::size_t>( *value );
            else if ( arg == "--rounds" )
                a.rounds = static_cast<std::size_t>( *value );
            else
                a.seed = *value;
        }

        else if ( !arg.empty() && ( arg.front() != '-' || arg.size() == 1u ) )
            a.positional.push_back( arg );

        else {
            fail( "Невідомий аргумент: " + arg );
            return a;
        }
    }

    return a;
}

}

int main( int argc, char** argv ) {

    const std::string prog = ( argc > 0 ) ? argv[0] : "./rabia";
    if ( argc < 2 ) {
        print_help( prog );
        return 0;
    }

    const Args args = parse_args( argc, argv );

    if ( args.error ) {
        std::println( stderr, "Помилка: {}", args.error_msg );
        std::println( stderr, "Запустіть {} --help для довідки.", prog );
        return 1;
    }

    if ( args.bits < 16u ) {
        std::println( stderr, "Помилка: довжина простих має бути не менше 16 біт." );
        return 1;
    }

    if ( args.rounds == 0u ) {
        std::println( stderr, "Помилка: кількість раундів має бути додатною." );
        return 1;
    }

    if ( args.positional.size() < needed_args( args.mode ) ) {
        std::println( stderr, "Помилка: для цього режиму потрібно аргументів: {}.", needed_args( args.mode ) );
        std::println( stderr, "Запустіть {} --help для довідки.", prog );
        return 1;
    }

    switch ( args.mode ) {
    case Args::Mode::Help:
        print_help( prog );
        return 0;
    case Args::Mode::Demo:
        return run_demo( args );
    case Args::Mode::GenPrime:
        return run_genprime( args );
    case Args::Mode::Primality:
        return run_primality( args.positional[0], args );
    case Args::Mode::KeyGen:
        return run_keygen( args );
    case Args::Mode::Encrypt:
        return run_encrypt( args );
    case Args::Mode::Decrypt:
        return run_decrypt( args );
    case Args::Mode::Sign:
        return run_sign( args );
    case Args::Mode::Verify:
        return run_verify( args );
    case Args::Mode::Server:
        return run_server( args );
    case Args::Mode::Znp:
        return run_znp( args );
    case Args::Mode::Attack:
        return run_attack( args );
    case Args::Mode::Benchmark:
        return run_benchmark( args );
    }

    return 0;
}
