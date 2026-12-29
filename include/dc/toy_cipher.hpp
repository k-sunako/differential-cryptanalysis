#pragma once

#include "dc/sbox.hpp"

#include <cstdint>

namespace dc {

struct ToyKey {
    Nibble first{};
    Nibble second{};

    bool operator==(const ToyKey&) const = default;
};

// One-round Even-Mansour-style toy construction:
//     E(x) = S(x XOR k0) XOR k1
class ToyCipher {
public:
    explicit ToyCipher(ToyKey key, const SBox& sbox = kToySbox);

    [[nodiscard]] Nibble encrypt(Nibble plaintext) const;
    [[nodiscard]] Nibble decrypt(Nibble ciphertext) const;
    [[nodiscard]] ToyKey key() const noexcept { return key_; }

private:
    ToyKey key_;
    SBox sbox_;
    SBox inverse_sbox_{};
};

} // namespace dc
