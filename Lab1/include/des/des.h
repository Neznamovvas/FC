#ifndef DES_H
#define DES_H

#include "../bit_permutation.h"
#include "../cipher_interfaces.h"
#include "des_tables.h"
#include "../feistel_network.h"
#include "des_key_expander.h"
#include "des_round_function.h"

#include <memory>
#include <vector>

class Des : public ISymmetricCipher {
public:
    Des()
        : feistel_(std::make_shared<DesKeyExpander>(),
                   std::make_shared<DesRoundFunction>(),
                   8)
    {}

    void setKey(const std::vector<uint8_t>& key) override {
        feistel_.setKey(key);
    }

    std::vector<uint8_t>
    encryptBlock(const std::vector<uint8_t>& block) const override {
        if (block.size() != 8)
            throw std::invalid_argument("Des: block must be 8 bytes");
        
        auto ip = BitPermutation::permute(block, des_tables::IP,
                                          BitOrder::MSB_FIRST, 1);
        
        auto r  = feistel_.encryptBlock(ip);
        
        return BitPermutation::permute(r, des_tables::IP_INV,
                                       BitOrder::MSB_FIRST, 1);
    }

    std::vector<uint8_t>
    decryptBlock(const std::vector<uint8_t>& block) const override {
        if (block.size() != 8)
            throw std::invalid_argument("Des: block must be 8 bytes");
        auto ip = BitPermutation::permute(block, des_tables::IP,
                                          BitOrder::MSB_FIRST, 1);
        auto r  = feistel_.decryptBlock(ip);
        return BitPermutation::permute(r, des_tables::IP_INV,
                                       BitOrder::MSB_FIRST, 1);
    }

    size_t blockSize() const { return 8; }

private:
    FeistelNetwork feistel_;
};

#endif