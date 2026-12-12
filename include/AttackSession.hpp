#pragma once

#include <cstddef>

#include "Random.hpp"

struct SessionOptions {
    std::size_t bits = 1024u;
    std::size_t rounds = 30u;
};


int RunRabinSession( const SessionOptions& options, BbsGenerator& rng );


int RunZnpSession( BbsGenerator& rng );
