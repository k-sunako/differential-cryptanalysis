#include "dc/toy_cipher.hpp"

#include <stdexcept>

namespace dc {
namespace {

constexpr Nibble kNibbleMask = 0x0f;

[[nodiscard]] constexpr Nibble nibble(Nibble value)
{
    return static_cast<Nibble>(value & kNibbleMask);
}

} // namespace

ToyCipher::ToyCipher(ToyKey key, const SBox& sbox)
    : key_{nibble(key.first), nibble(key.second)}
    , sbox_(sbox)
{
    std::array<bool, 16> seen{};
    for (std::size_t input = 0; input < sbox_.size(); ++input) {
        const auto output = static_cast<std::size_t>(sbox_[input]);
        if (output >= seen.size() || seen[output]) {
            throw std::invalid_argument("ToyCipher requires a 4-bit permutation S-box");
        }
        seen[output] = true;
        inverse_sbox_[output] = static_cast<Nibble>(input);
    }
}

Nibble ToyCipher::encrypt(Nibble plaintext) const
{
    const auto x = nibble(static_cast<Nibble>(plaintext ^ key_.first));
    return nibble(static_cast<Nibble>(sbox_[x] ^ key_.second));
}

Nibble ToyCipher::decrypt(Nibble ciphertext) const
{
    const auto y = nibble(static_cast<Nibble>(ciphertext ^ key_.second));
    return nibble(static_cast<Nibble>(inverse_sbox_[y] ^ key_.first));
}

} // namespace dc
