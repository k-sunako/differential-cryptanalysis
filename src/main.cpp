#include "dc/differential_attack.hpp"
#include "dc/sbox.hpp"
#include "dc/toy_cipher.hpp"

#include <array>
#include <cstddef>
#include <iomanip>
#include <iostream>
#include <optional>
#include <vector>

namespace {

void print_hex(dc::Nibble value)
{
    std::cout << "0x" << std::hex << std::uppercase
              << static_cast<unsigned>(value & 0x0fU)
              << std::dec << std::nouppercase;
}

void print_ddt(const dc::DifferenceDistributionTable& ddt)
{
    std::cout << "\nDifference Distribution Table (row=input Δ, column=output Δ)\n";
    std::cout << "     ";
    for (unsigned output_difference = 0; output_difference < 16;
         ++output_difference) {
        std::cout << std::setw(3) << std::hex << std::uppercase
                  << output_difference;
    }
    std::cout << std::dec << std::nouppercase << '\n';

    for (unsigned input_difference = 0; input_difference < 16;
         ++input_difference) {
        std::cout << std::setw(3) << std::hex << std::uppercase
                  << input_difference << "  ";
        for (unsigned output_difference = 0; output_difference < 16;
             ++output_difference) {
            std::cout << std::setw(3) << std::dec
                      << ddt.counts[input_difference][output_difference];
        }
        std::cout << std::dec << std::nouppercase << '\n';
    }
}

[[nodiscard]] std::vector<dc::KnownPlaintext> query_all_plaintexts(
    const dc::ToyCipher& cipher)
{
    std::vector<dc::KnownPlaintext> observations;
    observations.reserve(16);

    for (unsigned plaintext = 0; plaintext < 16; ++plaintext) {
        const auto p = static_cast<dc::Nibble>(plaintext);
        observations.push_back({p, cipher.encrypt(p)});
    }

    return observations;
}

[[nodiscard]] std::optional<std::array<dc::KnownPlaintext, 2>>
find_first_right_pair(
    const std::vector<dc::KnownPlaintext>& observations,
    dc::Nibble input_difference,
    dc::Nibble output_difference)
{
    for (std::size_t first = 0; first < observations.size(); ++first) {
        for (std::size_t second = first + 1; second < observations.size(); ++second) {
            const auto input_delta = static_cast<dc::Nibble>(
                observations[first].plaintext ^ observations[second].plaintext);
            const auto output_delta = static_cast<dc::Nibble>(
                observations[first].ciphertext ^ observations[second].ciphertext);

            if (input_delta == input_difference
                && output_delta == output_difference) {
                return std::array{observations[first], observations[second]};
            }
        }
    }

    return std::nullopt;
}

void print_observation(const dc::KnownPlaintext& observation)
{
    std::cout << "    P=";
    print_hex(observation.plaintext);
    std::cout << "  C=";
    print_hex(observation.ciphertext);
    std::cout << '\n';
}

} // namespace

int main()
{
    constexpr dc::Nibble input_difference = 0x0d;
    constexpr dc::Nibble selected_output_difference = 0x0b;
    constexpr dc::ToyKey demonstration_key{0x0a, 0x05};

    const auto ddt = dc::compute_ddt(dc::kToySbox);
    print_ddt(ddt);

    const auto transition_count = ddt.counts[input_difference]
                                       [selected_output_difference];
    std::cout << "\nSelected S-box transition: ";
    print_hex(input_difference);
    std::cout << " -> ";
    print_hex(selected_output_difference);
    std::cout << " occurs " << transition_count << "/16 times (probability "
              << transition_count << "/16).\n";

    const dc::ToyCipher cipher{demonstration_key};
    const auto observations = query_all_plaintexts(cipher);

    std::size_t chosen_pair_count = 0;
    std::size_t right_pair_count = 0;
    for (std::size_t first = 0; first < observations.size(); ++first) {
        for (std::size_t second = first + 1; second < observations.size(); ++second) {
            const auto input_delta = static_cast<dc::Nibble>(
                observations[first].plaintext ^ observations[second].plaintext);
            if (input_delta != input_difference) {
                continue;
            }

            ++chosen_pair_count;
            const auto output_delta = static_cast<dc::Nibble>(
                observations[first].ciphertext ^ observations[second].ciphertext);
            if (output_delta == selected_output_difference) {
                ++right_pair_count;
            }
        }
    }

    std::cout << "\nToy cipher: E(x) = S(x XOR k0) XOR k1\n"
              << "The demo generates its sample data with k0=";
    print_hex(demonstration_key.first);
    std::cout << ", k1=";
    print_hex(demonstration_key.second);
    std::cout << ".\n"
              << "Queried " << observations.size() << " plaintexts; among the "
              << chosen_pair_count << " distinct pairs with input difference ";
    print_hex(input_difference);
    std::cout << ", " << right_pair_count << " have output difference ";
    print_hex(selected_output_difference);
    std::cout << ".\n";

    const auto right_pair = find_first_right_pair(
        observations, input_difference, selected_output_difference);
    if (!right_pair) {
        std::cerr << "No sample pair followed the selected differential.\n";
        return 1;
    }

    std::cout << "\nOne pair following the selected differential:\n";
    print_observation((*right_pair)[0]);
    print_observation((*right_pair)[1]);

    const auto candidates_from_one_pair = dc::recover_key_candidates(
        *right_pair, input_difference, ddt);
    std::cout << "Candidates after this one pair: "
              << candidates_from_one_pair.size() << " / 256 possible keys.\n";

    const auto candidates_after_validation = dc::recover_key_candidates(
        observations, input_difference, ddt);
    std::cout << "Candidates after checking all observations: "
              << candidates_after_validation.size() << ".\n";

    for (const auto& key : candidates_after_validation) {
        std::cout << "  recovered k0=";
        print_hex(key.first);
        std::cout << ", k1=";
        print_hex(key.second);
        std::cout << '\n';
    }

    if (candidates_after_validation.size() != 1
        || candidates_after_validation.front() != demonstration_key) {
        std::cerr << "The demonstration did not recover the expected key.\n";
        return 1;
    }

    std::cout << "\nEducational demonstration complete.\n";
    return 0;
}
