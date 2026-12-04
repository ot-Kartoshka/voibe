#include <filesystem>
#include <fstream>
#include <map>
#include <string>

#include "KeyFiles.hpp"
#include "Primality.hpp"

std::expected<std::map<std::string, BigInt>, Error> ReadFields( std::string_view path ) {

    const std::string filePath( path );
    std::ifstream file( filePath );
    if ( !file ) return std::unexpected( Error::FileReadError );

    std::map<std::string, BigInt> fields;
    std::string line;

    while ( std::getline( file, line ) ) {

        size_t eq = line.find( '=' );
        if ( eq == std::string::npos ) continue;

        std::string name = line.substr( 0, eq );
        size_t first = name.find_first_not_of( " \t" );
        if ( first == std::string::npos ) continue;
        name = name.substr( first, name.find_last_not_of( " \t" ) - first + 1 );

        auto value = BigInt::FromHex( line.substr( eq + 1 ) );
        if ( !value ) return std::unexpected( Error::InvalidKey );

        fields[name] = *value;
    }

    return fields;
}

std::expected<void, Error> WriteFields( std::string_view path, const std::vector<std::pair<std::string, BigInt>>& fields ) {

    const std::string filePath( path );
    std::ofstream file( filePath );
    if ( !file ) return std::unexpected( Error::FileWriteError );

    for ( const auto& [name, value] : fields ) {
        file << name << " = " << value.ToHex() << '\n';
    }

    if ( !file ) return std::unexpected( Error::FileWriteError );
    return {};
}

std::expected<void, Error> SavePublicKey( std::string_view path, const PublicKey& key ) {

    return WriteFields( path, { { "n", key.n }, { "b", key.b } } );
}

std::expected<void, Error> SavePrivateKey( std::string_view path, const PrivateKey& key ) {

    return WriteFields( path, { { "p", key.p }, { "q", key.q }, { "b", key.b } } );
}

std::expected<PublicKey, Error> LoadPublicKey( std::string_view path ) {

    auto fields = ReadFields( path );
    if ( !fields ) return std::unexpected( fields.error() );

    const auto n = fields->find( "n" );
    const auto b = fields->find( "b" );
    if ( n == fields->end() || b == fields->end() ) return std::unexpected( Error::InvalidKey );

    if ( n->second < BigInt( 21 ) || b->second >= n->second ) return std::unexpected( Error::InvalidKey );

    return PublicKey{ n->second, b->second };
}

std::expected<PrivateKey, Error> LoadPrivateKey( std::string_view path ) {

    const auto fields = ReadFields( path );
    if ( !fields ) return std::unexpected( fields.error() );

    const auto p = fields->find( "p" );
    const auto q = fields->find( "q" );
    const auto b = fields->find( "b" );
    if ( p == fields->end() || q == fields->end() || b == fields->end() ) return std::unexpected( Error::InvalidKey );

    if ( p->second == q->second || p->second < BigInt( 3 ) || q->second < BigInt( 3 ) )
        return std::unexpected( Error::InvalidKey );
    if ( p->second.ModSmall( 4 ) != 3 || q->second.ModSmall( 4 ) != 3 )
        return std::unexpected( Error::InvalidKey );

    const BigInt n = p->second * q->second;
    if ( b->second >= n ) return std::unexpected( Error::InvalidKey );

    return PrivateKey{ p->second, q->second, b->second };
}


std::expected<KeyPair, Error> LoadOrCreateKeyPair( std::string_view directory, std::string_view name, BbsGenerator& rng, std::size_t bits, std::size_t rounds, bool* created ) {

    const std::filesystem::path dir( directory );
    const std::string pubPath = ( dir / ( std::string( name ) + ".pub" ) ).string();
    const std::string privPath = ( dir / ( std::string( name ) + ".key" ) ).string();

    if ( created ) *created = false;

    const auto pub = LoadPublicKey( pubPath );
    const auto priv = LoadPrivateKey( privPath );

    if ( pub && priv && pub->n == priv->p * priv->q && pub->b == priv->b ) {
        return KeyPair{ *pub, *priv };
    }

    const auto primes = GenerateBlumPrimes( bits, rng, rounds );
    if ( !primes ) return std::unexpected( primes.error() );

    auto keys = GenerateKeyPair( primes->p, primes->q, rng );
    if ( !keys ) return std::unexpected( keys.error() );

    std::error_code ec;
    std::filesystem::create_directories( dir, ec );

    if ( const auto res = SavePublicKey( pubPath, keys->publicKey ); !res ) return std::unexpected( res.error() );
    if ( const auto res = SavePrivateKey( privPath, keys->privateKey ); !res ) return std::unexpected( res.error() );

    if ( created ) *created = true;
    return *keys;
}
