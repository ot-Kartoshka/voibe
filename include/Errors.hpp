#pragma once

#include <string_view>

enum class Error {
    InvalidInput,
    ParseError,
    NotANumber,
    InvalidBitLength,
    InvalidInterval,
    PrimeNotFound,
    NoInverse,
    InvalidPrimes,
    OutOfRange,
    MessageTooLong,
    FormatInvalid,
    NotQuadraticResidue,
    SignatureInvalid,
    RootNotFound,
    FileReadError,
    FileWriteError,
    InvalidKey,
	AttackFailed,
};

std::string_view error_to_string(Error err);