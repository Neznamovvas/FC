#ifndef DES_ROUND_FUNCTION_H
#define DES_ROUND_FUNCTION_H

#include "../cipher_interfaces.h"
#include "../bit_permutation.h"
#include "des_tables.h"

#include <cstdint>
#include <vector>
#include <stdexcept>


class DesRoundFunction : public IBlockCipherTransform {
public:
    
    
    std::vector<uint8_t>
    transform(const std::vector<uint8_t>& block,
              const std::vector<uint8_t>& roundKey) const override
    {
        if (block.size() != 4)
            throw std::invalid_argument("DesRoundFunction: block must be 4 bytes");
        if (roundKey.size() != 6)
            throw std::invalid_argument("DesRoundFunction: roundKey must be 6 bytes");

        
        std::vector<uint8_t> expanded = BitPermutation::permute(
            block, des_tables::E, BitOrder::MSB_FIRST, 1);

        
        std::vector<uint8_t> x(6);
        for (size_t i = 0; i < 6; ++i)
            x[i] = static_cast<uint8_t>(expanded[i] ^ roundKey[i]);

        
        std::vector<uint8_t> sOut(4, 0);
        for (size_t i = 0; i < 8; ++i) {
            
            uint8_t b0 = getBit(x, i * 6 + 0);
            uint8_t b1 = getBit(x, i * 6 + 1);
            uint8_t b2 = getBit(x, i * 6 + 2);
            uint8_t b3 = getBit(x, i * 6 + 3);
            uint8_t b4 = getBit(x, i * 6 + 4);
            uint8_t b5 = getBit(x, i * 6 + 5);

            uint8_t row = static_cast<uint8_t>((b0 << 1) | b5);           
            uint8_t col = static_cast<uint8_t>((b1 << 3) | (b2 << 2) | (b3 << 1) | b4);

            uint8_t val = static_cast<uint8_t>(des_tables::SBOX[i][row][col]);

            
            setBit(sOut, i * 4 + 0, (val >> 3) & 1);
            setBit(sOut, i * 4 + 1, (val >> 2) & 1);
            setBit(sOut, i * 4 + 2, (val >> 1) & 1);
            setBit(sOut, i * 4 + 3, (val >> 0) & 1);
        }
        
        return BitPermutation::permute(
            sOut, des_tables::P, BitOrder::MSB_FIRST, 1);
    }

private:
    static bool getBit(const std::vector<uint8_t>& v, size_t n) {
        return (v[n / 8] & (0x80u >> (n % 8))) != 0;
    }
    static void setBit(std::vector<uint8_t>& v, size_t n, bool b) {
        uint8_t m = static_cast<uint8_t>(0x80u >> (n % 8));
        if (b) v[n / 8] |= m;
        else   v[n / 8] &= ~m;
    }
};

#endif