#ifndef BIT_PERMUTATION_H
#define BIT_PERMUTATION_H

#include <cstdint>
#include <vector>
#include <stdexcept>

enum class BitOrder {
    LSB_FIRST,
    MSB_FIRST
};

class BitPermutation {
private:
    static bool getBit(const std::vector<uint8_t>& data,
                       size_t n, BitOrder order, unsigned startBit)
    {
        size_t idx       = n - startBit;
        size_t bytePos   = idx / 8;
        size_t bitInByte = idx % 8;

        if (bytePos >= data.size())
            throw std::out_of_range("bit index out of data range");

        uint8_t mask = (order == BitOrder::LSB_FIRST)
                       ? static_cast<uint8_t>(1u << bitInByte)
                       : static_cast<uint8_t>(0x80u >> bitInByte);

        return (data[bytePos] & mask) != 0;
    }

    static void setBit(std::vector<uint8_t>& data,
                       size_t n, BitOrder order, unsigned startBit, bool value)
    {
        size_t idx       = n - startBit;
        size_t bytePos   = idx / 8;
        size_t bitInByte = idx % 8;

        if (bytePos >= data.size())
            throw std::out_of_range("bit index out of data range");

        uint8_t mask = (order == BitOrder::LSB_FIRST)
                       ? static_cast<uint8_t>(1u << bitInByte)
                       : static_cast<uint8_t>(0x80u >> bitInByte);

        if (value) data[bytePos] |=  mask;
        else       data[bytePos] &= ~mask;
    }

public:
    static std::vector<uint8_t> permute(const std::vector<uint8_t>& input,
                                        const std::vector<size_t>& block,
                                        BitOrder order,
                                        unsigned startBit)
    {
        if (startBit != 0 && startBit != 1)
            throw std::invalid_argument("startBit must be 0 or 1");

        std::vector<uint8_t> output((block.size() + 7) / 8, 0);

        for (size_t j = 0; j < block.size(); ++j) {
            bool bit = getBit(input, block[j], order, startBit);
            setBit(output, j + startBit, order, startBit, bit);
        }
        return output;
    }
};

#endif