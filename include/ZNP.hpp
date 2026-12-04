#pragma once

#include <expected>
#include <optional>

#include "BigInt.hpp"
#include "Errors.hpp"
#include "Random.hpp"

namespace znp {

    struct Challenge {
        BigInt t;
        BigInt y;
    };

    Challenge MakeChallenge( const BigInt& n, BbsGenerator& rng );

    std::expected<BigInt, Error> HonestResponse( const BigInt& y, const BigInt& p, const BigInt& q );

    std::optional<BigInt> TryFactor( const BigInt& t, const BigInt& z, const BigInt& n );

    struct AttackResult {
        BigInt p;
        BigInt q;
        size_t attempts;
    };

    std::expected<AttackResult, Error> RunLocalAttack( const BigInt& p, const BigInt& q, BbsGenerator& rng, size_t maxAttempts = 200 );

}