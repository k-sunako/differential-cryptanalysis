#include "dc/sbox.hpp"

namespace dc {

DifferenceDistributionTable compute_ddt(const SBox& sbox)
{
    DifferenceDistributionTable ddt{};

    for (std::size_t input_difference = 0; input_difference < 16;
         ++input_difference) {
        for (std::size_t x = 0; x < 16; ++x) {
            const auto y = x ^ input_difference;
            const auto output_difference = static_cast<std::size_t>(
                sbox[x] ^ sbox[y]);
            ++ddt.counts[input_difference][output_difference];
        }
    }

    return ddt;
}

} // namespace dc
