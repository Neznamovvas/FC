#ifndef DEAL_KEY_EXPANDER_H
#define DEAL_KEY_EXPANDER_H

#include "../cipher_interfaces.h"
#include "../des/des.h"        
#include <cstdint>
#include <vector>
#include <stdexcept>

class DealKeyExpander : public IKeyExpander {
public:
    std::vector<std::vector<uint8_t>>
    expandKey(const std::vector<uint8_t>& key) const override
    {
        if (key.size() != 16 && key.size() != 24 && key.size() != 32)
            throw std::invalid_argument("DealKeyExpander: key must be 16/24/32 bytes");
     
        std::vector<std::vector<uint8_t>> parts;
        for (size_t i = 0; i < key.size(); i += 8) {
            parts.emplace_back(key.begin() + i, key.begin() + i + 8);
        }
        
        const size_t rounds = (key.size() == 32) ? 8 : 6;
        
        const std::vector<uint8_t> FIXED_KEY = {
            0x12,0x34,0x56,0x78,0x90,0xAB,0xCD,0xEF
        };

        Des des;
        des.setKey(FIXED_KEY);
        std::vector<std::vector<uint8_t>> roundKeys;
        roundKeys.reserve(rounds);
        std::vector<uint8_t> prev(8, 0);

        for (size_t r = 0; r < rounds; ++r) {
            
            const auto& K = parts[r % parts.size()];
            std::vector<uint8_t> input(8);
            for (size_t i = 0; i < 8; ++i)
                input[i] = static_cast<uint8_t>(K[i] ^ prev[i]);        
            input[0] ^= static_cast<uint8_t>(0x80u >> (r % 8)); 
            prev = des.encryptBlock(input);
            roundKeys.push_back(prev);
        }
        return roundKeys;
    }
};

#endif