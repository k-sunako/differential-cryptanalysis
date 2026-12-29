#include "dc/differential_attack.hpp"

#include <algorithm>
#include <cstddef>

namespace dc {
namespace {

constexpr Nibble kNibbleMask = 0x0f;

[[nodiscard]] constexpr Nibble nibble(Nibble value)
{
    return static_cast<Nibble>(value & kNibbleMask);
}

[[nodiscard]] bool matches_all_observations(
    const ToyKey& key,
    std::span<const KnownPlaintext> observations,
    const SBox& sbox)
{
    const ToyCipher candidate_cipher{key, sbox};

    return std::ranges::all_of(observations, [&](const KnownPlaintext& pair) {
        return candidate_cipher.encrypt(pair.plaintext) == nibble(pair.ciphertext);
    });
}

} // namespace

std::vector<ToyKey> recover_key_candidates(
    std::span<const KnownPlaintext> observations,
    Nibble input_difference,
    const DifferenceDistributionTable& ddt,
    const SBox& sbox)
{
    std::vector<ToyKey> candidates;
    input_difference = nibble(input_difference);

    if (input_difference == 0 || observations.size() < 2) {
        return candidates;
    }

    for (std::size_t first = 0; first < observations.size(); ++first) {
        for (std::size_t second = first + 1; second < observations.size(); ++second) {
            const auto& pair0 = observations[first];
            const auto& pair1 = observations[second];

            if (nibble(static_cast<Nibble>(pair0.plaintext ^ pair1.plaintext))
                != input_difference) {
                continue;
            }

            const auto output_difference = nibble(
                static_cast<Nibble>(pair0.ciphertext ^ pair1.ciphertext));

            if (ddt.counts[input_difference][output_difference] == 0) {
                continue;
            }

            // Enumerate possible S-box inputs for the first plaintext in this
            // pair. The DDT tells us which input/output difference transitions
            // are possible; the concrete inputs yield round-key candidates.
            for (std::size_t sbox_input = 0; sbox_input < 16; ++sbox_input) {
                const auto paired_input = sbox_input ^ input_difference;
                const auto predicted_output_difference = nibble(
                    static_cast<Nibble>(sbox[sbox_input] ^ sbox[paired_input]));

                if (predicted_output_difference != output_difference) {
                    continue;
                }

                const ToyKey key{
                    nibble(static_cast<Nibble>(pair0.plaintext ^ sbox_input)),
                    nibble(static_cast<Nibble>(pair0.ciphertext ^ sbox[sbox_input])),
                };

                if (!matches_all_observations(key, observations, sbox)) {
                    continue;
                }

                if (std::ranges::find(candidates, key) == candidates.end()) {
                    candidates.push_back(key);
                }
            }
        }
    }

    std::ranges::sort(candidates, [](const ToyKey& lhs, const ToyKey& rhs) {
        if (lhs.first != rhs.first) {
            return lhs.first < rhs.first;
        }
        return lhs.second < rhs.second;
    });

    return candidates;
}

} // namespace dc
