#ifndef DEAL_ROUND_FUNCTION_H
#define DEAL_ROUND_FUNCTION_H

#include "../cipher_interfaces.h"
#include "../des/des.h"
#include <cstdint>
#include <vector>
#include <stdexcept>

class DesAsRoundFunctionAdapter : public IBlockCipherTransform {
public:
    std::vector<uint8_t>
    transform(const std::vector<uint8_t>& block,
              const std::vector<uint8_t>& roundKey) const override
    {
        if (block.size() != 8)
            throw std::invalid_argument("DesAdapter: block must be 8 bytes");
        if (roundKey.size() != 8)
            throw std::invalid_argument("DesAdapter: roundKey must be 8 bytes");

        Des des;
        des.setKey(roundKey);
        return des.encryptBlock(block);
    }
};

#endif