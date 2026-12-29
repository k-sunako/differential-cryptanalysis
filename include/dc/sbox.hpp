#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace dc {

using Nibble = std::uint8_t;
using SBox = std::array<Nibble, 16>;

// The 4-bit S-box used by the SCHUTZWERK one-round SPN tutorial.
inline constexpr SBox kToySbox{
    12, 2, 13, 14, 3, 10, 0, 9,
    5, 8, 15, 11, 4, 7, 1, 6,
};

struct DifferenceDistributionTable {
    // counts[input_difference][output_difference]
    std::array<std::array<std::uint16_t, 16>, 16> counts{};
};

[[nodiscard]] DifferenceDistributionTable compute_ddt(const SBox& sbox);

} // namespace dc
