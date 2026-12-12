#include <algorithm>
#include <print>

#include "Console.hpp"

namespace {

std::string utf8_truncate( const std::string& s, std::size_t max_chars ) {

    std::size_t n = 0u;
    std::size_t bytes = 0u;

    for ( std::size_t i = 0u; i < s.size(); ++i ) {

        if ( ( static_cast<unsigned char>( s[i] ) & 0xC0u ) != 0x80u ) {

            if ( n == max_chars ) break;
            ++n;
        }
        bytes = i + 1u;
    }

    return s.substr( 0u, bytes );
}

} 

std::size_t utf8_width( const std::string& s ) noexcept {

    std::size_t n = 0u;

    for ( unsigned char c : s ) {

        if ( ( c & 0xC0u ) != 0x80u ) ++n;
    }

    return n;
}

std::string make_bullets( std::size_t n ) {

    std::string r;
    r.reserve( 4u * n );

    for ( std::size_t i = 0u; i < n; ++i ) {

        if ( i ) r += ' ';
        r += "•";
    }

    return r;
}

std::string make_border( std::size_t W ) {

    return make_bullets( ( W + 1u ) / 2u );
}

std::string str_ljust( const std::string& s, std::size_t w ) {

    const std::size_t v = utf8_width( s );
    return v < w ? s + std::string( w - v, ' ' ) : s;
}

std::pair<std::string, std::size_t> make_section_title( const std::string& title, std::size_t min_w ) {

    constexpr std::size_t max_w = 175u;
    constexpr std::size_t min_bullets = 3u;
    constexpr std::size_t max_tv = max_w - 4u * min_bullets;

    std::string safe_title = title;
    std::size_t tv = utf8_width( safe_title );

    if ( tv > max_tv ) {

        safe_title = utf8_truncate( safe_title, max_tv - 3u ) + "...";
        tv = max_tv;
    }

    const std::size_t target_w = std::min( min_w, max_w );
    const std::size_t max_L = ( max_w - tv ) / 4u;

    std::size_t L = min_bullets;
    if ( target_w > tv ) {

        L = std::clamp( ( target_w - tv + 4u ) / 4u, min_bullets, max_L );
    }

    std::size_t W = 4u * L + tv;
    const std::string extra = ( W % 2u == 0u ) ? " " : "";

    if ( W % 2u == 0u ) ++W;

    return { make_bullets( L ) + ' ' + extra + safe_title + ' ' + make_bullets( L ), W };
}

void print_block( const std::string& title, const std::vector<std::string>& lines ) {

    std::size_t cw = 0u;
    for ( const auto& l : lines )
        cw = std::max( cw, utf8_width( l ) );

    auto [title_line, W] = make_section_title( title, cw );

    std::println( "{}", title_line );
    for ( const auto& l : lines )
        std::println( "{}", l );
    std::println( "{}", make_border( W ) );
}

std::string field( const std::string& name, const std::string& value, std::size_t width ) {

    return "  " + str_ljust( name, width ) + "= " + value;
}

std::string verdict( bool ok ) {

    return ok ? "(вірно)" : "(помилка)";
}

std::string hex_bytes( const BigInt& x ) {

    std::string h = x.ToHex();
    if ( h.size() % 2u != 0u ) h.insert( h.begin(), '0' );

    return h;
}
