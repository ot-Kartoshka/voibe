#pragma once

#include <cstdint>
#include <expected>
#include <string>
#include <vector>

#include "BigInt.hpp"
#include "Errors.hpp"
#include "Random.hpp"

struct SearchLog {

    struct Rejected {
        BigInt value;
        std::string reason;
    };

    std::vector<Rejected> rejected;
    size_t tested = 0;
    size_t byTrialDivision = 0;
    size_t byMillerRabin = 0;
    size_t byCongruence = 0;
};

uint32_t TrialDivision( const BigInt& n );

bool MillerRabinTest( const BigInt& n, size_t rounds, BbsGenerator& rng, size_t* failedRound = nullptr );

bool IsProbablePrime( const BigInt& n, size_t rounds, BbsGenerator& rng );

std::expected<BigInt, Error> GenerateBlumPrime( size_t bits, BbsGenerator& rng, size_t rounds, SearchLog* log = nullptr );
