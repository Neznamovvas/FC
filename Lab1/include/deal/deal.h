#ifndef DEAL_H
#define DEAL_H

#include "../cipher_interfaces.h"
#include "../feistel_network.h"
#include "deal_key_expander.h"
#include "deal_round_function.h"
#include <memory>
#include <vector>
#include <stdexcept>

class Deal : public ISymmetricCipher {
public:
    explicit Deal(size_t keyLength = 16)
        : feistel_(std::make_shared<DealKeyExpander>(),
                   std::make_shared<DesAsRoundFunctionAdapter>(),
                   /*blockSize=*/16)
        , keyLength_(keyLength)
    {
        if (keyLength != 16 && keyLength != 24 && keyLength != 32)
            throw std::invalid_argument("Deal: keyLength must be 16/24/32");
    }

    void setKey(const std::vector<uint8_t>& key) override {
        if (key.size() != keyLength_)
            throw std::invalid_argument("Deal: wrong key length");
        feistel_.setKey(key);
    }

    std::vector<uint8_t>
    encryptBlock(const std::vector<uint8_t>& block) const override {
        if (block.size() != 16)
            throw std::invalid_argument("Deal: block must be 16 bytes");
        return feistel_.encryptBlock(block);
    }

    std::vector<uint8_t>
    decryptBlock(const std::vector<uint8_t>& block) const override {
        if (block.size() != 16)
            throw std::invalid_argument("Deal: block must be 16 bytes");
        return feistel_.decryptBlock(block);
    }

    size_t blockSize() const { return 16; }

private:
    FeistelNetwork feistel_;
    size_t keyLength_;
};

#endif