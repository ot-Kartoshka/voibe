#include <algorithm>
#include <cstdio>
#include <iostream>
#include <optional>
#include <print>
#include <string>

#include "AttackSession.hpp"
#include "Console.hpp"
#include "NumberUtils.hpp"
#include "Rabin.hpp"
#include "ZNP.hpp"

namespace {

    std::string Trimmed( std::string text ) {

        const size_t a = text.find_first_not_of( " \t\r\n" );
        if ( a == std::string::npos ) return "";

        return text.substr( a, text.find_last_not_of( " \t\r\n" ) - a + 1 );
    }

    std::optional<std::string> Ask( bool& endOfInput, const std::string& prompt ) {

        std::print( ">> {}: ", prompt );
        std::fflush( stdout );

        std::string line;
        if ( !std::getline( std::cin, line ) ) {
            endOfInput = true;
            return std::nullopt;
        }

        return Trimmed( line );
    }

    bool AskYesNo( bool& endOfInput, const std::string& prompt ) {

        const auto answer = Ask( endOfInput, prompt );
        if ( !answer ) return false;

        const auto first = answer->find_first_not_of( " \t\r\n" );
        if ( first == std::string::npos ) return true;

        const auto last = answer->find_last_not_of( " \t\r\n" );
        std::string trimmed = answer->substr( first, last - first + 1u );

        std::transform( trimmed.begin(), trimmed.end(), trimmed.begin(),
                        []( unsigned char c ) { return static_cast<char>( std::tolower( c ) ); } );

        return trimmed == "y" || trimmed == "yes" ||
               trimmed == "так" || trimmed == "Так" || trimmed == "ТАК" ||
               trimmed == "да"  || trimmed == "Да"  || trimmed == "ДА";
    }

    std::vector<uint8_t> AsBytes( const std::string& text ) {

        return std::vector<uint8_t>( text.begin(), text.end() );
    }

    std::string StripLeadingZeros( const std::vector<uint8_t>& bytes ) {

        size_t i = 0;
        while ( i + 1 < bytes.size() && bytes[i] == 0 )
            ++i;

        return std::string( bytes.begin() + static_cast<ptrdiff_t>( i ), bytes.end() );
    }

    struct RabinState {
        BbsGenerator* rng = nullptr;
        KeyPair ours;
        std::optional<PublicKey> serverKey;
        size_t passed = 0, failed = 0, skipped = 0;
        bool endOfInput = false;
    };

    void Report( RabinState& st, bool ok, const std::string& text ) {

        std::println( "  {}  {}", verdict( ok ), text );
        ( ok ? st.passed : st.failed )++;
    }

    void Skip( RabinState& st, const std::string& text ) {

        std::println( "  (пропущено)  {}", text );
        ++st.skipped;
    }

    std::optional<PublicKey> GetServerKey( RabinState& st ) {

        if ( st.serverKey ) {

            std::println( "  Ключ сервера вже збережено (n: {} біт).", st.serverKey->n.BitLength() );

            const auto answer = Ask( st.endOfInput, "Використати його? (так/ні, Enter = так): " );
            if ( !answer ) return std::nullopt;
            if ( answer->empty() ) return st.serverKey;
        }

        print_block( "Ключ сервера (Rabin)", {
                                                 "  Вкладка \"Server Key\".",
                                             } );

        const auto modulus = Ask( st.endOfInput, "Modulus із сервера" );
        if ( !modulus || modulus->empty() ) return std::nullopt;

        const auto b = Ask( st.endOfInput, "B із сервера" );
        if ( !b || b->empty() ) return std::nullopt;

        const auto n = BigInt::FromHex( *modulus );
        const auto bb = BigInt::FromHex( *b );

        if ( !n || !bb ) {
            std::println( "  Помилка: Modulus і b мають бути в hex." );
            return std::nullopt;
        }

        st.serverKey = PublicKey{ *n, *bb };
        return st.serverKey;
    }

    void Test1( RabinState& st ) {

        const auto key = GetServerKey( st );
        if ( !key ) return Skip( st, "Тест 1: немає ключа сервера" );

        const std::string text = "AsCrypto KP3 Rabin( Test1_passed )";
        const auto cipher = Encrypt( AsBytes( text ), *key, *st.rng );

        if ( !cipher ) return Report( st, false, "Тест 1: " + std::string( error_to_string( cipher.error() ) ) );

        print_block( "Тест 1. Наш Encrypt() -> розшифровує сервер",
                     {
                         "  Вкладка \"Decryption\", тип Text.",
                         field( "Ciphertext", hex_bytes( cipher->y ) ),
                         field( "c1", cipher->c1 ? "1" : "0" ),
                         field( "c2", cipher->c2 == 1 ? "1" : "0" ),
                         "  Очікується повідомлення: \"" + text + "\"",
                     } );

        const bool ok = AskYesNo( st.endOfInput, "Сервер показав очікуване повідомлення? (так/ні, Enter = так)" );
        Report( st, ok, "Тест 1: сервер розшифрував наш шифротекст" );
    }

    void Test2( RabinState& st ) {

        const size_t slot = ( st.ours.publicKey.n.BitLength() + 7 ) / 8 - 10;

        print_block( "Тест 2. Сервер шифрує для нашого ключа",
                     {
                         "  Вкладка \"Encryption\", тип Text.",
                         field( "Modulus", hex_bytes( st.ours.publicKey.n ) ),
                         field( "B", hex_bytes( st.ours.publicKey.b ) ),
                         "  Message: довільний текст, не довше " + std::to_string( slot ) + " байт.",
                     } );

        const auto y = Ask( st.endOfInput, "Ciphertext із сервера" );
        if ( !y || y->empty() ) return Skip( st, "Тест 2: немає Ciphertext" );

        const auto c1s = Ask( st.endOfInput, "c1 із сервера (0/1)" );
        const auto c2s = Ask( st.endOfInput, "c2 із сервера (1/0)" );
        if ( !c1s || !c2s || c1s->empty() || c2s->empty() ) return Skip( st, "Тест 2: немає c1/c2" );

        const auto yVal = BigInt::FromHex( *y );
        if ( !yVal ) {
            std::println( "  Помилка: Ciphertext має бути в hex." );
            return;
        }

        const Ciphertext cipher{ *yVal, c1s->front() == '1', c2s->front() == '0' ? -1 : 1 };
        const auto back = Decrypt( cipher, st.ours.privateKey );

        if ( !back ) return Report( st, false, "Тест 2: " + std::string( error_to_string( back.error() ) ) );

        print_block( "Розшифровано локально", { field( "повідомлення", StripLeadingZeros( *back ) ) } );

        const bool ok = AskYesNo( st.endOfInput, "Збігається з тим, що ви ввели на сервері? (так/ні, Enter = так)" );
        Report( st, ok, "Тест 2: Decrypt() відновив повідомлення сервера" );
    }

    void Test3( RabinState& st ) {

        const std::string text = "Rabin, KP3, test 3";
        const auto sig = Sign( AsBytes( text ), st.ours.privateKey, *st.rng );

        if ( !sig ) return Report( st, false, "Тест 3: " + std::string( error_to_string( sig.error() ) ) );

        print_block( "Тест 3. Підписуємо локально -> перевіряє сервер",
                     {
                         "  Вкладка \"Verification\", тип Text.",
                         field( "Message", text ),
                         field( "Signature", hex_bytes( *sig ) ),
                         field( "Modulus", hex_bytes( st.ours.publicKey.n ) ),
                     } );

        const bool ok = AskYesNo( st.endOfInput, "Сервер підтвердив підпис? (так/ні, Enter = так)" );
        Report( st, ok, "Тест 3: сервер прийняв наш підпис" );
    }

    void Test4( RabinState& st ) {

        const auto key = GetServerKey( st );
        if ( !key ) return Skip( st, "Тест 4: немає ключа сервера" );

        print_block( "Тест 4. Сервер підписує -> перевіряємо локально",
                     {
                         "  Вкладка \"Signing\", тип Text, ключ сервера.",
                     } );

        const auto text = Ask( st.endOfInput, "Який текст ви підписали на сервері" );
        const auto sig = Ask( st.endOfInput, "Signature із сервера" );
        if ( !text || !sig || sig->empty() ) return Skip( st, "Тест 4: недостатньо даних" );

        const auto sigVal = BigInt::FromHex( *sig );
        if ( !sigVal ) {
            std::println( "  Помилка: Signature має бути в hex." );
            return;
        }

        const auto ok = Verify( AsBytes( *text ), *sigVal, *key );
        Report( st, ok && *ok, "Тест 4: наша Verify() підтвердила підпис сервера" );
    }

}

int RunRabinSession( const SessionOptions& options, BbsGenerator& rng ) {

    const auto primes = GenerateBlumPrimes( options.bits, rng, options.rounds );
    if ( !primes ) {
        std::println( stderr, "Помилка генерації простих: {}", error_to_string( primes.error() ) );
        return 1;
    }

    const auto keys = GenerateKeyPair( primes->p, primes->q, rng );
    if ( !keys ) {
        std::println( stderr, "Помилка генерації ключів: {}", error_to_string( keys.error() ) );
        return 1;
    }

    RabinState st;
    st.rng = &rng;
    st.ours = *keys;

    print_block( "Наш ключ (розширена схема Рабіна)",
                 {
                     field( "p", hex_bytes( st.ours.privateKey.p ) ),
                     field( "q", hex_bytes( st.ours.privateKey.q ) ),
                     field( "n", hex_bytes( st.ours.publicKey.n ) ),
                     field( "b", hex_bytes( st.ours.publicKey.b ) ),
                     field( "біт n", std::to_string( st.ours.publicKey.n.BitLength() ) ),
                 } );

    std::println( "Відкрийте http://asymcryptwebservice.appspot.com/?section=rabin в браузері.\n" );

    void ( *steps[] )( RabinState& ) = { Test1, Test2, Test3, Test4 };

    for ( auto* step : steps ) {
        step( st );
        if ( st.endOfInput ) break;
    }

    print_block( "Підсумок",
                 {
                     "  Пройдено   : " + std::to_string( st.passed ),
                     "  Провалено  : " + std::to_string( st.failed ),
                     "  Пропущено  : " + std::to_string( st.skipped ),
                 } );

    return st.failed == 0 ? 0 : 1;
}

int RunZnpSession( BbsGenerator& rng ) {

    bool endOfInput = false;

    print_block( "Атака на протокол доведення без розголошення (ZNP)",
                 {
                     "  Відкрийте http://asymcryptwebservice.appspot.com/?section=znp",
                     "  Вкладка \"Server key\".",
                 } );

    const auto modulus = Ask( endOfInput, "Modulus сервера " );
    if ( !modulus || modulus->empty() ) {
        std::println( "Немає модуля." );
        return 1;
    }

    const auto nOpt = BigInt::FromHex( *modulus );
    if ( !nOpt ) {
        std::println( "Помилка: Modulus має бути в hex." );
        return 1;
    }

    const BigInt n = *nOpt;
    print_block( "Ціль атаки", { field( "n", hex_bytes( n ) ), field( "біт", std::to_string( n.BitLength() ) ) } );

    for ( size_t attempt = 1;; ++attempt ) {

        const znp::Challenge challenge = znp::MakeChallenge( n, rng );

        print_block( "Спроба #" + std::to_string( attempt ),
                     {
                         "  Вкладка \"Challenge\".",
                         field( "Y", hex_bytes( challenge.y ) ),
                     } );

        const auto z = Ask( endOfInput, "Root із сервера" );
        if ( !z ) {
            std::println( "Введення завершено." );
            return 1;
        }
        if ( z->empty() ) {
            std::println( "  Порожня відповідь, повторюємо спробу." );
            continue;
        }

        const auto zVal = BigInt::FromHex( *z );
        if ( !zVal ) {
            std::println( "  Помилка: Root має бути в hex, повторюємо спробу." );
            continue;
        }

        const auto factor = znp::TryFactor( challenge.t, *zVal, n );
        if ( !factor ) {
            std::println( "  t == +-z (mod n): ця спроба нічого не дала, t != z, нова спроба." );
            continue;
        }

        const BigInt cofactor = n / *factor;
        const BigInt p = std::min( *factor, cofactor );
        const BigInt q = std::max( *factor, cofactor );

        print_block( "Атаку завершено",
                     {
                         field( "t", hex_bytes( challenge.t ) ),
                         field( "z", hex_bytes( *zVal ) ),
                         field( "p", hex_bytes( p ) ),
                         field( "q", hex_bytes( q ) ),
                         "  Номер успішної спроби : " + std::to_string( attempt ),
                         "  Перевірка p*q = n     : " + verdict( p * q == n ),
                     } );

        return ( p * q == n ) ? 0 : 1;
    }
}
