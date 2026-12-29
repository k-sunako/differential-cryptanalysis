#include "dc/differential_attack.hpp"
#include "dc/sbox.hpp"
#include "dc/toy_cipher.hpp"

#include <array>
#include <cstddef>
#include <exception>
#include <iostream>
#include <numeric>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

void require(bool condition, std::string_view message)
{
    if (!condition) {
        throw std::runtime_error(std::string{message});
    }
}

void test_ddt_row_and_column_sums()
{
    const auto ddt = dc::compute_ddt(dc::kToySbox);

    for (std::size_t row = 0; row < 16; ++row) {
        const auto sum = std::accumulate(
            ddt.counts[row].begin(), ddt.counts[row].end(), 0U);
        require(sum == 16, "each DDT row must sum to 16");
    }

    for (std::size_t column = 0; column < 16; ++column) {
        unsigned sum = 0;
        for (std::size_t row = 0; row < 16; ++row) {
            sum += ddt.counts[row][column];
        }
        require(sum == 16, "each DDT column must sum to 16 for a permutation S-box");
    }

    require(ddt.counts[0][0] == 16, "zero difference must map to zero difference");
    for (std::size_t output = 1; output < 16; ++output) {
        require(ddt.counts[0][output] == 0,
                "zero input difference cannot produce a nonzero output difference");
    }
}

void test_known_differential_transition()
{
    const auto ddt = dc::compute_ddt(dc::kToySbox);
    require(ddt.counts[0x0d][0x0b] == 8,
            "tutorial S-box transition 0xD -> 0xB must occur 8 times");
}

void test_toy_cipher_round_trip()
{
    for (unsigned k0 = 0; k0 < 16; ++k0) {
        for (unsigned k1 = 0; k1 < 16; ++k1) {
            const dc::ToyCipher cipher{{
                static_cast<dc::Nibble>(k0),
                static_cast<dc::Nibble>(k1),
            }};

            for (unsigned plaintext = 0; plaintext < 16; ++plaintext) {
                const auto p = static_cast<dc::Nibble>(plaintext);
                require(cipher.decrypt(cipher.encrypt(p)) == p,
                        "decrypt(encrypt(p)) must equal p");
            }
        }
    }
}

void test_cipher_rejects_non_permutation_sbox()
{
    auto invalid_sbox = dc::kToySbox;
    invalid_sbox[0] = invalid_sbox[1];

    bool threw = false;
    try {
        const dc::ToyCipher invalid_cipher{{0, 0}, invalid_sbox};
        (void)invalid_cipher;
    } catch (const std::invalid_argument&) {
        threw = true;
    }

    require(threw, "ToyCipher must reject a non-permutation S-box");
}

void test_differential_key_recovery()
{
    constexpr dc::ToyKey secret_key{0x0a, 0x05};
    constexpr dc::Nibble input_difference = 0x0d;
    constexpr dc::Nibble output_difference = 0x0b;

    const dc::ToyCipher cipher{secret_key};
    std::vector<dc::KnownPlaintext> observations;
    observations.reserve(16);
    for (unsigned plaintext = 0; plaintext < 16; ++plaintext) {
        const auto p = static_cast<dc::Nibble>(plaintext);
        observations.push_back({p, cipher.encrypt(p)});
    }

    const auto ddt = dc::compute_ddt(dc::kToySbox);

    std::array<dc::KnownPlaintext, 2> one_right_pair{};
    bool found_right_pair = false;
    std::size_t right_pair_count = 0;
    for (std::size_t first = 0; first < observations.size(); ++first) {
        for (std::size_t second = first + 1; second < observations.size(); ++second) {
            const auto input_delta = static_cast<dc::Nibble>(
                observations[first].plaintext ^ observations[second].plaintext);
            const auto output_delta = static_cast<dc::Nibble>(
                observations[first].ciphertext ^ observations[second].ciphertext);

            if (input_delta == input_difference
                && output_delta == output_difference) {
                ++right_pair_count;
                if (!found_right_pair) {
                    one_right_pair = {observations[first], observations[second]};
                    found_right_pair = true;
                }
            }
        }
    }

    require(right_pair_count == 4,
            "the eight distinct input pairs should yield four selected transitions");

    const auto candidates_from_one_pair = dc::recover_key_candidates(
        one_right_pair, input_difference, ddt);
    require(candidates_from_one_pair.size() > 1,
            "one differential pair should leave multiple key candidates");
    require(candidates_from_one_pair.size() < 256,
            "the differential should reduce the 256-key search space");

    const auto recovered = dc::recover_key_candidates(
        observations, input_difference, ddt);
    require(recovered.size() == 1,
            "the full chosen-plaintext codebook should identify one key");
    require(recovered.front() == secret_key,
            "the recovered key must equal the demonstration key");
}

} // namespace

int main()
{
    const std::array tests{
        std::pair{"DDT row/column sums", test_ddt_row_and_column_sums},
        std::pair{"known differential transition", test_known_differential_transition},
        std::pair{"toy cipher round trip", test_toy_cipher_round_trip},
        std::pair{"non-permutation S-box rejection", test_cipher_rejects_non_permutation_sbox},
        std::pair{"differential key recovery", test_differential_key_recovery},
    };

    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try {
            test();
            std::cout << "[pass] " << name << '\n';
            ++passed;
        } catch (const std::exception& error) {
            std::cerr << "[fail] " << name << ": " << error.what() << '\n';
            return 1;
        }
    }

    std::cout << passed << " tests passed.\n";
    return 0;
}
