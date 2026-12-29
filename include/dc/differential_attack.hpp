#pragma once

#include "dc/sbox.hpp"
#include "dc/toy_cipher.hpp"

#include <span>
#include <vector>

namespace dc {

struct KnownPlaintext {
    Nibble plaintext{};
    Nibble ciphertext{};
};

// Uses pairs of known (chosen) plaintexts with the requested XOR difference.
// It first derives key candidates from observed input/output differences, then
// checks each candidate against all supplied observations.
[[nodiscard]] std::vector<ToyKey> recover_key_candidates(
    std::span<const KnownPlaintext> observations,
    Nibble input_difference,
    const DifferenceDistributionTable& ddt,
    const SBox& sbox = kToySbox);

} // namespace dc
