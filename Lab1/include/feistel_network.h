#ifndef FEISTEL_NETWORK_H
#define FEISTEL_NETWORK_H

#include "cipher_interfaces.h"

#include <cstdint>
#include <vector>
#include <memory>
#include <stdexcept>

class FeistelNetwork : public ISymmetricCipher {
public:
    FeistelNetwork(std::shared_ptr<IKeyExpander> keyExpander,
                   std::shared_ptr<IBlockCipherTransform> roundFunc,
                   size_t blockSize)
        : keyExpander_(std::move(keyExpander))
        , roundFunc_(std::move(roundFunc))
        , blockSize_(blockSize)
    {
        if (!keyExpander_ || !roundFunc_)
            throw std::invalid_argument("FeistelNetwork: null dependency");
        if (blockSize_ == 0 || blockSize_ % 2 != 0)
            throw std::invalid_argument("FeistelNetwork: block size must be even");
    }

    void setKey(const std::vector<uint8_t>& key) override {
        roundKeys_ = keyExpander_->expandKey(key);
        if (roundKeys_.empty())
            throw std::invalid_argument("FeistelNetwork: empty round keys");
    }

    std::vector<uint8_t> encryptBlock(const std::vector<uint8_t>& block) const override {
        ensureKeySet();
        checkBlock(block);
        return runRounds(block, /*decrypt=*/false);
    }

    std::vector<uint8_t> decryptBlock(const std::vector<uint8_t>& block) const override {
        ensureKeySet();
        checkBlock(block);
        return runRounds(block, /*decrypt=*/true);
    }

    size_t blockSize() const { return blockSize_; }

private:
    std::shared_ptr<IKeyExpander>          keyExpander_;
    std::shared_ptr<IBlockCipherTransform> roundFunc_;
    size_t                                 blockSize_;
    std::vector<std::vector<uint8_t>>      roundKeys_;

    void ensureKeySet() const {
        if (roundKeys_.empty())
            throw std::logic_error("FeistelNetwork: key is not set");
    }

    void checkBlock(const std::vector<uint8_t>& block) const {
        if (block.size() != blockSize_)
            throw std::invalid_argument("FeistelNetwork: invalid block size");
    }

    static void round(std::vector<uint8_t>& L,
                      std::vector<uint8_t>& R,
                      const std::vector<uint8_t>& roundKey,
                      const IBlockCipherTransform& F)
    {
        std::vector<uint8_t> fOut = F.transform(R, roundKey);
        if (fOut.size() != L.size())
            throw std::runtime_error("FeistelNetwork: round function output size mismatch");

        std::vector<uint8_t> newR(L.size());
        for (size_t i = 0; i < L.size(); ++i)
            newR[i] = static_cast<uint8_t>(L[i] ^ fOut[i]);

        L.swap(R);
        R.swap(newR);
    }

    std::vector<uint8_t> runRounds(const std::vector<uint8_t>& block, bool decrypt) const {
        const size_t half = blockSize_ / 2;

        std::vector<uint8_t> L(block.begin(),            block.begin() + half);
        std::vector<uint8_t> R(block.begin() + half,     block.end());

        const size_t n = roundKeys_.size();
        for (size_t i = 0; i < n; ++i) {
            const auto& rk = decrypt ? roundKeys_[n - 1 - i] : roundKeys_[i];
            round(L, R, rk, *roundFunc_);
        }

        std::vector<uint8_t> out;
        out.reserve(blockSize_);
        out.insert(out.end(), R.begin(), R.end());
        out.insert(out.end(), L.begin(), L.end());
        return out;
    }
};

#endif