#pragma once

#include <array>
#include <cstdint>
#include <expected>
#include <span>
#include <vector>

#include "BigInt.hpp"
#include "Errors.hpp"
#include "Primality.hpp"
#include "Random.hpp"

struct PublicKey {
    BigInt n;
    BigInt b;
};

struct PrivateKey {
    BigInt p;
    BigInt q;
    BigInt b;
};

struct KeyPair {
    PublicKey publicKey;
    PrivateKey privateKey;
};

struct BlumPrimePair {
    BigInt p, q;
    std::array<SearchLog, 2> logs;
};

struct Ciphertext {
    BigInt y;
    bool c1;
    int c2;
};

BigInt Modulus( const PrivateKey& key );

std::expected<BlumPrimePair, Error> GenerateBlumPrimes( size_t bits, BbsGenerator& rng, size_t rounds );

std::expected<KeyPair, Error> GenerateKeyPair( const BigInt& p, const BigInt& q, BbsGenerator& rng );

std::expected<BigInt, Error> FormatMessage( std::span<const uint8_t> message, const BigInt& n, BbsGenerator& rng );
std::expected<std::vector<uint8_t>, Error> UnformatMessage( const BigInt& x, const BigInt& n );

std::expected<std::array<BigInt, 4>, Error> SqrtModBlum( const BigInt& y, const BigInt& p, const BigInt& q );


BigInt ResidueRoot( const std::array<BigInt, 4>& roots, const BigInt& p, const BigInt& q );

std::expected<Ciphertext, Error> Encrypt( std::span<const uint8_t> message, const PublicKey& key, BbsGenerator& rng );
std::expected<std::vector<uint8_t>, Error> Decrypt( const Ciphertext& cipher, const PrivateKey& key );

std::expected<BigInt, Error> Sign( std::span<const uint8_t> message, const PrivateKey& key, BbsGenerator& rng );
std::expected<bool, Error> Verify( std::span<const uint8_t> message, const BigInt& signature, const PublicKey& key );
