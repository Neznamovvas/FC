#ifndef DES_KEY_EXPANDER_H
#define DES_KEY_EXPANDER_H

#include "../cipher_interfaces.h"
#include "../bit_permutation.h"
#include "des_tables.h"

#include <cstdint>
#include <vector>
#include <stdexcept>

class DesKeyExpander : public IKeyExpander {
public:
    std::vector<std::vector<uint8_t>>
    expandKey(const std::vector<uint8_t>& key) const override {
        if (key.size() != 8)
            throw std::invalid_argument("DesKeyExpander: key must be 8 bytes");

        
        std::vector<uint8_t> k = BitPermutation::permute(
            key, des_tables::PC1, BitOrder::MSB_FIRST, 1);

        
        std::vector<uint8_t> C(4, 0), D(4, 0);
        for (size_t i = 0; i < 28; ++i) {
            if (getPacked(k, i))       setPacked(C, i, true); 
            if (getPacked(k, 28 + i))  setPacked(D, i, true); 
        }

        std::vector<std::vector<uint8_t>> roundKeys;
        roundKeys.reserve(16);

        for (size_t r = 0; r < 16; ++r) {
            rotateLeft28(C, des_tables::KEY_SHIFTS[r]);
            rotateLeft28(D, des_tables::KEY_SHIFTS[r]);

            
            std::vector<uint8_t> cd(7, 0);
            for (size_t i = 0; i < 28; ++i) {
                if (getPacked(C, i))       setPacked(cd, i, true);
                if (getPacked(D, i))       setPacked(cd, 28 + i, true);
            }

            
            roundKeys.push_back(BitPermutation::permute(
                cd, des_tables::PC2, BitOrder::MSB_FIRST, 1));
        }
        return roundKeys;
    }

private: 
    static bool getPacked(const std::vector<uint8_t>& v, size_t n) {
        return (v[n / 8] & (0x80u >> (n % 8))) != 0;
    }
    static void setPacked(std::vector<uint8_t>& v, size_t n, bool b) {
        uint8_t m = static_cast<uint8_t>(0x80u >> (n % 8));
        if (b) v[n / 8] |= m;
        else   v[n / 8] &= ~m;
    }

     
    static void rotateLeft28(std::vector<uint8_t>& v, unsigned n) {
        for (unsigned s = 0; s < n; ++s) {
            
            uint32_t x = (uint32_t(v[0]) << 24) | (uint32_t(v[1]) << 16)
                       | (uint32_t(v[2]) <<  8) |  uint32_t(v[3]);
            x &= 0x0FFFFFFFu;                 
            uint32_t msb = (x >> 27) & 1u;    
            x = ((x << 1) | msb) & 0x0FFFFFFFu;

            v[0] = static_cast<uint8_t>((x >> 24) & 0xFFu);
            v[1] = static_cast<uint8_t>((x >> 16) & 0xFFu);
            v[2] = static_cast<uint8_t>((x >>  8) & 0xFFu);
            v[3] = static_cast<uint8_t>( x        & 0xFFu);
        }
    }
};

#endif