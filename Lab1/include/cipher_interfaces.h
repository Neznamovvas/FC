#ifndef CIPHER_INTERFACES_H
#define CIPHER_INTERFACES_H

#include <cstdint>
#include <vector>
#include <string>
#include <future>
#include <memory>
#include <any>
#include <fstream>
#include <stdexcept>
#include <algorithm>
#include <thread>
#include <random>
#include <iterator>

class IKeyExpander {
public:
    virtual ~IKeyExpander() = default;

    virtual std::vector<std::vector<uint8_t>>
    expandKey(const std::vector<uint8_t>& key) const = 0;
};

class IBlockCipherTransform {
public:
    virtual ~IBlockCipherTransform() = default;

    virtual std::vector<uint8_t>
    transform(const std::vector<uint8_t>& block,
              const std::vector<uint8_t>& roundKey) const = 0;
};

class ISymmetricCipher {
public:
    virtual ~ISymmetricCipher() = default;

    virtual void setKey(const std::vector<uint8_t>& key) = 0;

    virtual std::vector<uint8_t>
    encryptBlock(const std::vector<uint8_t>& block) const = 0;

    virtual std::vector<uint8_t>
    decryptBlock(const std::vector<uint8_t>& block) const = 0;
};

enum class CipherMode {
    ECB, CBC, PCBC, CFB, OFB, CTR, RANDOM_DELTA
};

enum class PaddingMode {
    ZEROS, ANSI_X923, PKCS7, ISO_10126
};

class CipherContext {
public:
    CipherContext(const std::vector<uint8_t>& key,
                  CipherMode mode,
                  PaddingMode padding,
                  const std::vector<uint8_t>& iv = {},
                  const std::vector<std::any>& extraArgs = {});

    void setCipher(std::shared_ptr<ISymmetricCipher> cipher);
    void setCipher(std::shared_ptr<ISymmetricCipher> cipher,
                   const std::vector<uint8_t>& key);

    std::future<std::vector<uint8_t>>
    encryptAsync(const std::vector<uint8_t>& data);

    std::future<std::vector<uint8_t>>
    decryptAsync(const std::vector<uint8_t>& data);

    std::future<void>
    encryptFileAsync(const std::string& inPath, const std::string& outPath);

    std::future<void>
    decryptFileAsync(const std::string& inPath, const std::string& outPath);

private:
    std::shared_ptr<ISymmetricCipher> cipher_;
    CipherMode            mode_;
    PaddingMode           padding_;
    std::vector<uint8_t>  iv_;
    std::vector<std::any> extraArgs_;
    size_t                blockSize_ = 0;
    std::vector<uint8_t>  key_;

    std::vector<uint8_t> streamPrev_;
    std::vector<uint8_t> streamCtr_;
    std::vector<uint8_t> streamDelta_;
    uint64_t             streamBlockIndex_ = 0;

    std::vector<uint8_t> processEncrypt(const std::vector<uint8_t>& data);
    std::vector<uint8_t> processDecrypt(const std::vector<uint8_t>& data);

    std::vector<uint8_t> encryptChunkInternal(const std::vector<uint8_t>& data, bool isLast);
    std::vector<uint8_t> decryptChunkInternal(const std::vector<uint8_t>& data, bool isLast);

    std::vector<uint8_t> applyPadding(const std::vector<uint8_t>& data) const;
    std::vector<uint8_t> removePadding(const std::vector<uint8_t>& data) const;

    void   ensureCipher() const;
    size_t probeBlockSize() const;
    bool   isStreamMode() const;
    void   resetStreamState();
    static std::vector<uint8_t> randomBlock(size_t n);

    template <typename Fn>
    static void parallelFor(size_t count, Fn&& fn);
};

namespace cipher_ctx_detail {

inline constexpr size_t DEFAULT_CHUNK = 1u << 20; // 1 MiB

inline void xorInto(std::vector<uint8_t>& dst, const std::vector<uint8_t>& src) {
    const size_t n = std::min(dst.size(), src.size());
    for (size_t i = 0; i < n; ++i)
        dst[i] = static_cast<uint8_t>(dst[i] ^ src[i]);
}

inline void incrementBE(std::vector<uint8_t>& ctr) {
    for (size_t i = ctr.size(); i-- > 0; ) {
        if (++ctr[i] != 0) break;
    }
}

inline std::vector<uint8_t> readAll(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("CipherContext: cannot open input file: " + path);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                 std::istreambuf_iterator<char>());
}

inline void writeAll(const std::string& path, const std::vector<uint8_t>& data) {
    std::ofstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("CipherContext: cannot open output file: " + path);
    if (!data.empty())
        f.write(reinterpret_cast<const char*>(data.data()),
                static_cast<std::streamsize>(data.size()));
}

inline std::vector<uint8_t>
joinBlocks(const std::vector<std::vector<uint8_t>>& blocks) {
    size_t total = 0;
    for (auto& b : blocks) total += b.size();
    std::vector<uint8_t> out;
    out.reserve(total);
    for (auto& b : blocks)
        out.insert(out.end(), b.begin(), b.end());
    return out;
}

template <typename Callback>
void readChunks(const std::string& path, size_t chunkSize, Callback&& cb) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("CipherContext: cannot open input file: " + path);

    std::vector<uint8_t> buf(chunkSize);
    while (f) {
        f.read(reinterpret_cast<char*>(buf.data()),
               static_cast<std::streamsize>(buf.size()));
        std::streamsize got = f.gcount();
        if (got <= 0) break;
        std::vector<uint8_t> piece(buf.begin(), buf.begin() + got);
        cb(piece);
    }
}

class ChunkWriter {
public:
    explicit ChunkWriter(const std::string& path)
        : f_(path, std::ios::binary) {
        if (!f_) throw std::runtime_error("CipherContext: cannot open output file: " + path);
    }

    void write(const std::vector<uint8_t>& data) {
        if (!data.empty())
            f_.write(reinterpret_cast<const char*>(data.data()),
                     static_cast<std::streamsize>(data.size()));
        if (!f_) throw std::runtime_error("CipherContext: write failed");
    }

private:
    std::ofstream f_;
};

}

inline CipherContext::CipherContext(const std::vector<uint8_t>& key,
                                    CipherMode mode,
                                    PaddingMode padding,
                                    const std::vector<uint8_t>& iv,
                                    const std::vector<std::any>& extraArgs)
    : cipher_(nullptr)
    , mode_(mode)
    , padding_(padding)
    , iv_(iv)
    , extraArgs_(extraArgs)
    , key_(key)
{}

inline void CipherContext::setCipher(std::shared_ptr<ISymmetricCipher> cipher) {
    if (!cipher)
        throw std::invalid_argument("CipherContext: null cipher");
    cipher_ = std::move(cipher);
    cipher_->setKey(key_);
    blockSize_ = probeBlockSize();
    if (blockSize_ == 0)
        throw std::runtime_error("CipherContext: cannot determine block size");
    if (iv_.empty())
        iv_ = randomBlock(blockSize_);
    else if (iv_.size() != blockSize_)
        throw std::invalid_argument("CipherContext: IV size != block size");
}

inline void CipherContext::setCipher(std::shared_ptr<ISymmetricCipher> cipher,
                                     const std::vector<uint8_t>& key) {
    key_ = key;
    setCipher(std::move(cipher));
}

inline std::future<std::vector<uint8_t>>
CipherContext::encryptAsync(const std::vector<uint8_t>& data) {
    return std::async(std::launch::async,
                      [this, data] { return processEncrypt(data); });
}

inline std::future<std::vector<uint8_t>>
CipherContext::decryptAsync(const std::vector<uint8_t>& data) {
    return std::async(std::launch::async,
                      [this, data] { return processDecrypt(data); });
}

inline std::future<void>
CipherContext::encryptFileAsync(const std::string& inPath,
                                const std::string& outPath) {
    return std::async(std::launch::async, [this, inPath, outPath] {
        ensureCipher();
        const size_t bs = blockSize_;

        size_t chunk = std::max<size_t>(bs, cipher_ctx_detail::DEFAULT_CHUNK);
        chunk -= chunk % bs;
        if (chunk == 0) chunk = bs;

        resetStreamState();
        cipher_ctx_detail::ChunkWriter writer(outPath);

        std::vector<uint8_t> pending;
        bool havePending = false;

        cipher_ctx_detail::readChunks(inPath, chunk,
            [&](const std::vector<uint8_t>& piece) {
                if (havePending) {
                    auto enc = encryptChunkInternal(pending, /*isLast=*/false);
                    writer.write(enc);
                }
                pending = piece;
                havePending = true;
            });

        if (havePending) {
            auto enc = encryptChunkInternal(pending, /*isLast=*/true);
            writer.write(enc);
        } else {
            if (!isStreamMode()) {
                std::vector<uint8_t> empty;
                auto enc = encryptChunkInternal(empty, /*isLast=*/true);
                writer.write(enc);
            }
        }
    });
}

inline std::future<void>
CipherContext::decryptFileAsync(const std::string& inPath,
                                const std::string& outPath) {
    return std::async(std::launch::async, [this, inPath, outPath] {
        ensureCipher();
        const size_t bs = blockSize_;

        size_t chunk = std::max<size_t>(bs, cipher_ctx_detail::DEFAULT_CHUNK);
        chunk -= chunk % bs;
        if (chunk == 0) chunk = bs;

        resetStreamState();
        cipher_ctx_detail::ChunkWriter writer(outPath);

        std::vector<uint8_t> pending;
        bool havePending = false;

        cipher_ctx_detail::readChunks(inPath, chunk,
            [&](const std::vector<uint8_t>& piece) {
                if (havePending) {
                    auto dec = decryptChunkInternal(pending, /*isLast=*/false);
                    writer.write(dec);
                }
                pending = piece;
                havePending = true;
            });

        if (havePending) {
            auto dec = decryptChunkInternal(pending, /*isLast=*/true);
            writer.write(dec);
        }
    });
}

inline void CipherContext::ensureCipher() const {
    if (!cipher_)
        throw std::logic_error("CipherContext: cipher is not set");
}

inline size_t CipherContext::probeBlockSize() const {
    auto probe = [&](size_t bs) -> bool {
        try {
            std::vector<uint8_t> blk(bs, 0);
            cipher_->encryptBlock(blk);
            return true;
        } catch (...) {
            return false;
        }
    };
    if (probe(8))  return 8;
    if (probe(16)) return 16;
    return 0;
}

inline bool CipherContext::isStreamMode() const {
    return mode_ == CipherMode::CFB
        || mode_ == CipherMode::OFB
        || mode_ == CipherMode::CTR
        || mode_ == CipherMode::RANDOM_DELTA;
}

inline void CipherContext::resetStreamState() {
    const size_t bs = blockSize_;
    streamPrev_.assign(bs, 0);
    if (!iv_.empty()) streamPrev_ = iv_;
    streamCtr_   = iv_;
    streamDelta_ = iv_;
    if (!extraArgs_.empty()) {
        try {
            auto d = std::any_cast<std::vector<uint8_t>>(extraArgs_[0]);
            if (!d.empty()) {
                if (d.size() != bs)
                    throw std::invalid_argument("delta size != block size");
                streamDelta_ = d;
            }
        } catch (const std::bad_any_cast&) {}
    }
    streamBlockIndex_ = 0;
}

inline std::vector<uint8_t> CipherContext::randomBlock(size_t n) {
    std::vector<uint8_t> v(n);
    std::random_device rd;
    std::mt19937_64 gen(rd());
    std::uniform_int_distribution<int> d(0, 255);
    for (auto& b : v) b = static_cast<uint8_t>(d(gen));
    return v;
}

template <typename Fn>
void CipherContext::parallelFor(size_t count, Fn&& fn) {
    if (count == 0) return;
    const unsigned hw = std::max(1u, std::thread::hardware_concurrency());
    const size_t chunk = std::max<size_t>(1, count / hw);
    std::vector<std::future<void>> futures;
    futures.reserve((count + chunk - 1) / chunk);
    for (size_t start = 0; start < count; start += chunk) {
        size_t end = std::min(start + chunk, count);
        futures.push_back(std::async(std::launch::async,
            [&fn, start, end] {
                for (size_t i = start; i < end; ++i) fn(i);
            }));
    }
    for (auto& f : futures) f.get();
}

inline std::vector<uint8_t>
CipherContext::applyPadding(const std::vector<uint8_t>& d) const {
    const size_t bs = blockSize_;
    const size_t rem = d.size() % bs;
    if (rem == 0 && !d.empty()) return d;

    const size_t pad = bs - rem;
    std::vector<uint8_t> out = d;
    switch (padding_) {
    case PaddingMode::ZEROS:
        out.resize(d.size() + pad, 0x00);
        break;
    case PaddingMode::PKCS7:
        out.resize(d.size() + pad, static_cast<uint8_t>(pad));
        break;
    case PaddingMode::ANSI_X923:
        out.resize(d.size() + pad, 0x00);
        out.back() = static_cast<uint8_t>(pad);
        break;
    case PaddingMode::ISO_10126: {
        out.resize(d.size() + pad, 0x00);
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<int> dist(0, 255);
        for (size_t i = 0; i + 1 < pad; ++i)
            out[d.size() + i] = static_cast<uint8_t>(dist(gen));
        out.back() = static_cast<uint8_t>(pad);
        break;
    }
    }
    return out;
}

inline std::vector<uint8_t>
CipherContext::removePadding(const std::vector<uint8_t>& d) const {
    if (d.empty()) return d;
    switch (padding_) {
    case PaddingMode::ZEROS: {
        size_t end = d.size();
        while (end > 0 && d[end - 1] == 0x00) --end;
        return std::vector<uint8_t>(d.begin(), d.begin() + end);
    }
    case PaddingMode::PKCS7:
    case PaddingMode::ANSI_X923:
    case PaddingMode::ISO_10126: {
        size_t pad = d.back();
        if (pad == 0 || pad > blockSize_ || pad > d.size())
            throw std::runtime_error("CipherContext: invalid padding");
        return std::vector<uint8_t>(d.begin(), d.end() - pad);
    }
    }
    return d;
}

inline std::vector<uint8_t>
CipherContext::processEncrypt(const std::vector<uint8_t>& raw) {
    resetStreamState();
    return encryptChunkInternal(raw, /*isLast=*/true);
}

inline std::vector<uint8_t>
CipherContext::processDecrypt(const std::vector<uint8_t>& raw) {
    resetStreamState();
    return decryptChunkInternal(raw, /*isLast=*/true);
}

inline std::vector<uint8_t>
CipherContext::encryptChunkInternal(const std::vector<uint8_t>& raw, bool isLast) {
    ensureCipher();
    const size_t bs = blockSize_;

    std::vector<uint8_t> data = raw;
    if (!isStreamMode()) {
        if (isLast && (data.size() % bs != 0 || data.empty()))
            data = applyPadding(data);
    }

    if (data.empty()) return {};

    switch (mode_) {

    case CipherMode::ECB: {
        const size_t nBlocks = data.size() / bs;
        std::vector<std::vector<uint8_t>> outBlocks(nBlocks);
        parallelFor(nBlocks, [&](size_t i) {
            std::vector<uint8_t> blk(data.begin() + i * bs,
                                     data.begin() + (i + 1) * bs);
            outBlocks[i] = cipher_->encryptBlock(blk);
        });
        return cipher_ctx_detail::joinBlocks(outBlocks);
    }

    case CipherMode::CBC: {
        const size_t nBlocks = data.size() / bs;
        std::vector<uint8_t> out;
        out.reserve(data.size());
        for (size_t i = 0; i < nBlocks; ++i) {
            std::vector<uint8_t> blk(data.begin() + i * bs,
                                     data.begin() + (i + 1) * bs);
            cipher_ctx_detail::xorInto(blk, streamPrev_);
            auto enc = cipher_->encryptBlock(blk);
            out.insert(out.end(), enc.begin(), enc.end());
            streamPrev_ = enc;
        }
        return out;
    }

    case CipherMode::PCBC: {
        const size_t nBlocks = data.size() / bs;
        std::vector<uint8_t> out;
        out.reserve(data.size());
        for (size_t i = 0; i < nBlocks; ++i) {
            std::vector<uint8_t> plain(data.begin() + i * bs,
                                       data.begin() + (i + 1) * bs);
            std::vector<uint8_t> blk = plain;
            cipher_ctx_detail::xorInto(blk, streamPrev_);
            auto enc = cipher_->encryptBlock(blk);
            out.insert(out.end(), enc.begin(), enc.end());
            for (size_t k = 0; k < bs; ++k)
                streamPrev_[k] = static_cast<uint8_t>(plain[k] ^ enc[k]);
        }
        return out;
    }

    case CipherMode::CFB: {
        std::vector<uint8_t> out(data.size());
        for (size_t i = 0; i < data.size(); i += bs) {
            auto ks = cipher_->encryptBlock(streamPrev_);
            size_t n = std::min(bs, data.size() - i);
            for (size_t k = 0; k < n; ++k)
                out[i + k] = static_cast<uint8_t>(data[i + k] ^ ks[k]);
            if (n == bs) {
                streamPrev_ = std::vector<uint8_t>(out.begin() + i, out.begin() + i + bs);
            } else {
                std::vector<uint8_t> next(bs, 0);
                std::copy(out.begin() + i, out.begin() + i + n,
                          next.begin() + (bs - n));
                streamPrev_ = std::move(next);
            }
        }
        return out;
    }

    case CipherMode::OFB: {
        std::vector<uint8_t> out(data.size());
        for (size_t i = 0; i < data.size(); i += bs) {
            streamPrev_ = cipher_->encryptBlock(streamPrev_);
            size_t n = std::min(bs, data.size() - i);
            for (size_t k = 0; k < n; ++k)
                out[i + k] = static_cast<uint8_t>(data[i + k] ^ streamPrev_[k]);
        }
        return out;
    }

    case CipherMode::CTR: {
        std::vector<uint8_t> out(data.size());
        for (size_t i = 0; i < data.size(); i += bs, ++streamBlockIndex_) {
            auto gamma = cipher_->encryptBlock(streamCtr_);
            size_t n = std::min(bs, data.size() - i);
            for (size_t k = 0; k < n; ++k)
                out[i + k] = static_cast<uint8_t>(data[i + k] ^ gamma[k]);
            cipher_ctx_detail::incrementBE(streamCtr_);
        }
        return out;
    }

    case CipherMode::RANDOM_DELTA: {
        std::vector<uint8_t> out(data.size());
        for (size_t i = 0; i < data.size(); i += bs, ++streamBlockIndex_) {
            auto a = cipher_->encryptBlock(streamCtr_);
            auto b = cipher_->encryptBlock(streamDelta_);
            for (size_t k = 0; k < bs; ++k)
                a[k] = static_cast<uint8_t>(a[k] ^ b[k]);
            size_t n = std::min(bs, data.size() - i);
            for (size_t k = 0; k < n; ++k)
                out[i + k] = static_cast<uint8_t>(data[i + k] ^ a[k]);
            cipher_ctx_detail::incrementBE(streamCtr_);
            cipher_ctx_detail::incrementBE(streamDelta_);
        }
        return out;
    }
    }
    throw std::logic_error("CipherContext: unsupported mode");
}

inline std::vector<uint8_t>
CipherContext::decryptChunkInternal(const std::vector<uint8_t>& raw, bool isLast) {
    ensureCipher();
    const size_t bs = blockSize_;

    if (raw.empty()) return {};

    switch (mode_) {

    case CipherMode::ECB: {
        const size_t nBlocks = raw.size() / bs;
        std::vector<std::vector<uint8_t>> outBlocks(nBlocks);
        parallelFor(nBlocks, [&](size_t i) {
            std::vector<uint8_t> blk(raw.begin() + i * bs,
                                     raw.begin() + (i + 1) * bs);
            outBlocks[i] = cipher_->decryptBlock(blk);
        });
        auto out = cipher_ctx_detail::joinBlocks(outBlocks);
        return isLast ? removePadding(out) : out;
    }

    case CipherMode::CBC: {
        const size_t nBlocks = raw.size() / bs;
        std::vector<uint8_t> out;
        out.reserve(raw.size());
        for (size_t i = 0; i < nBlocks; ++i) {
            std::vector<uint8_t> blk(raw.begin() + i * bs,
                                     raw.begin() + (i + 1) * bs);
            auto dec = cipher_->decryptBlock(blk);
            cipher_ctx_detail::xorInto(dec, streamPrev_);
            out.insert(out.end(), dec.begin(), dec.end());
            streamPrev_ = blk;
        }
        return isLast ? removePadding(out) : out;
    }

    case CipherMode::PCBC: {
        const size_t nBlocks = raw.size() / bs;
        std::vector<uint8_t> out;
        out.reserve(raw.size());
        for (size_t i = 0; i < nBlocks; ++i) {
            std::vector<uint8_t> blk(raw.begin() + i * bs,
                                     raw.begin() + (i + 1) * bs);
            auto dec = cipher_->decryptBlock(blk);
            cipher_ctx_detail::xorInto(dec, streamPrev_);
            out.insert(out.end(), dec.begin(), dec.end());
            for (size_t k = 0; k < bs; ++k)
                streamPrev_[k] = static_cast<uint8_t>(dec[k] ^ blk[k]);
        }
        return isLast ? removePadding(out) : out;
    }

    case CipherMode::CFB: {
        std::vector<uint8_t> out(raw.size());
        for (size_t i = 0; i < raw.size(); i += bs) {
            auto ks = cipher_->encryptBlock(streamPrev_);
            size_t n = std::min(bs, raw.size() - i);
            for (size_t k = 0; k < n; ++k)
                out[i + k] = static_cast<uint8_t>(raw[i + k] ^ ks[k]);
            if (n == bs) {
                streamPrev_ = std::vector<uint8_t>(raw.begin() + i, raw.begin() + i + bs);
            } else {
                std::vector<uint8_t> next(bs, 0);
                std::copy(raw.begin() + i, raw.begin() + i + n,
                          next.begin() + (bs - n));
                streamPrev_ = std::move(next);
            }
        }
        return out;
    }

    case CipherMode::OFB: {
        std::vector<uint8_t> out(raw.size());
        for (size_t i = 0; i < raw.size(); i += bs) {
            streamPrev_ = cipher_->encryptBlock(streamPrev_);
            size_t n = std::min(bs, raw.size() - i);
            for (size_t k = 0; k < n; ++k)
                out[i + k] = static_cast<uint8_t>(raw[i + k] ^ streamPrev_[k]);
        }
        return out;
    }

    case CipherMode::CTR: {
        std::vector<uint8_t> out(raw.size());
        for (size_t i = 0; i < raw.size(); i += bs, ++streamBlockIndex_) {
            auto gamma = cipher_->encryptBlock(streamCtr_);
            size_t n = std::min(bs, raw.size() - i);
            for (size_t k = 0; k < n; ++k)
                out[i + k] = static_cast<uint8_t>(raw[i + k] ^ gamma[k]);
            cipher_ctx_detail::incrementBE(streamCtr_);
        }
        return out;
    }

    case CipherMode::RANDOM_DELTA: {
        std::vector<uint8_t> out(raw.size());
        for (size_t i = 0; i < raw.size(); i += bs, ++streamBlockIndex_) {
            auto a = cipher_->encryptBlock(streamCtr_);
            auto b = cipher_->encryptBlock(streamDelta_);
            for (size_t k = 0; k < bs; ++k)
                a[k] = static_cast<uint8_t>(a[k] ^ b[k]);
            size_t n = std::min(bs, raw.size() - i);
            for (size_t k = 0; k < n; ++k)
                out[i + k] = static_cast<uint8_t>(raw[i + k] ^ a[k]);
            cipher_ctx_detail::incrementBE(streamCtr_);
            cipher_ctx_detail::incrementBE(streamDelta_);
        }
        return out;
    }
    }
    throw std::logic_error("CipherContext: unsupported mode");
}

#endif