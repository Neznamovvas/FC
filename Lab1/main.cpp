#include "./include/cipher_interfaces.h"
#include "./include/des/des.h"
#include "./include/deal/deal.h"

#include <iostream>
#include <iomanip>
#include <random>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <memory>
#include <chrono>


static std::string modeName(CipherMode m) {
    switch (m) {
    case CipherMode::ECB: return "ECB";
    case CipherMode::CBC: return "CBC";
    case CipherMode::PCBC: return "PCBC";
    case CipherMode::CFB: return "CFB";
    case CipherMode::OFB: return "OFB";
    case CipherMode::CTR: return "CTR";
    case CipherMode::RANDOM_DELTA: return "RandomDelta";
    }
    return "?";
}
static std::string padName(PaddingMode p) {
    switch (p) {
    case PaddingMode::ZEROS: return "Zeros";
    case PaddingMode::ANSI_X923: return "ANSI_X923";
    case PaddingMode::PKCS7: return "PKCS7";
    case PaddingMode::ISO_10126: return "ISO_10126";
    }
    return "?";
}

static std::vector<uint8_t> randomBytes(size_t n) {
    std::vector<uint8_t> v(n);
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> d(0, 255);
    for (auto& b : v) b = static_cast<uint8_t>(d(gen));
    return v;
}

static bool equal(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    return a == b;
}

static void dumpHex(const std::string& label, const std::vector<uint8_t>& v, size_t maxBytes = 16) {
    std::cout << label << " (" << v.size() << " bytes): ";
    for (size_t i = 0; i < std::min(v.size(), maxBytes); ++i)
        std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)v[i];
    if (v.size() > maxBytes) std::cout << "...";
    std::cout << std::dec << "\n";
}


static std::shared_ptr<ISymmetricCipher> makeCipher(const std::string& name) {
    if (name == "DES") return std::make_shared<Des>();
    if (name == "DEAL") return std::make_shared<Deal>(16);
    throw std::runtime_error("unknown cipher: " + name);
}


static bool runRoundTrip(const std::string& cipherName,
                         const std::vector<uint8_t>& key,
                         CipherMode mode,
                         PaddingMode pad,
                         const std::vector<uint8_t>& data,
                         const std::vector<uint8_t>& iv,
                         const std::vector<std::any>& extra = {})
{
    CipherContext ctx(key, mode, pad, iv, extra);
    ctx.setCipher(makeCipher(cipherName), key);

    auto encFut = ctx.encryptAsync(data);
    auto decFut = ctx.decryptAsync(encFut.get()); 
    
    auto enc = encFut.get();
    auto dec = decFut.get();

    bool ok = equal(data, dec);
    std::cout << "  [" << cipherName << "/" << modeName(mode)
              << "/" << padName(pad) << "] "
              << (ok ? "OK" : "FAIL")
              << "  (in=" << data.size()
              << ", enc=" << enc.size() << ")\n";
    return ok;
}


static int demoRandomBytes() {
    std::cout << "=== 1. Псевдослучайные данные (побайтовый round-trip) ===\n";
    std::vector<uint8_t> desKey  = randomBytes(8);
    std::vector<uint8_t> dealKey = randomBytes(16);

    
    std::vector<uint8_t> data = randomBytes(1000);

    const std::vector<CipherMode> modes = {
        CipherMode::ECB, CipherMode::CBC, CipherMode::PCBC,
        CipherMode::CFB, CipherMode::OFB, CipherMode::CTR,
        CipherMode::RANDOM_DELTA
    };
    const std::vector<PaddingMode> pads = {
        PaddingMode::ZEROS, PaddingMode::ANSI_X923,
        PaddingMode::PKCS7, PaddingMode::ISO_10126
    };

    int fails = 0;
    for (auto m : modes) {
        std::vector<uint8_t> ivDes  = randomBytes(8);
        std::vector<uint8_t> ivDeal = randomBytes(16);
        std::vector<std::any> extraDes;
        std::vector<std::any> extraDeal;
        if (m == CipherMode::RANDOM_DELTA) {
            extraDes.push_back(randomBytes(8));
            extraDeal.push_back(randomBytes(16));
        }
        for (auto p : pads) {
            
            if (!runRoundTrip("DES",  desKey,  m, p, data, ivDes,  extraDes))  ++fails;
            if (!runRoundTrip("DEAL", dealKey, m, p, data, ivDeal, extraDeal)) ++fails;
        }
    }
    std::cout << (fails == 0 ? "Все round-trip прошли.\n" : "Есть ошибки!\n");
    return fails;
}


static int demoFiles() {
    std::cout << "\n=== 2. Файлы (текст, бинарные, изображение, видео) ===\n";

    
    struct Sample { const char* path; size_t size; const char* kind; };
    const Sample samples[] = {
        {"sample_text.txt", 5000, "text"},
        {"sample_image.bin", 40000, "image(bin)"},
        {"sample_audio.bin", 64000, "audio(bin)"},
        {"sample_video.bin", 200000, "video(bin)"},
    };
    for (auto& s : samples) {
        std::ofstream f(s.path, std::ios::binary);
        auto bytes = randomBytes(s.size);
        
        if (std::string(s.kind) == "text") {
            for (auto& b : bytes) b = static_cast<uint8_t>(32 + (b % 95));
        }
        f.write(reinterpret_cast<const char*>(bytes.data()),
                static_cast<std::streamsize>(bytes.size()));
    }

    std::vector<uint8_t> desKey  = randomBytes(8);
    std::vector<uint8_t> dealKey = randomBytes(16);

    const std::vector<CipherMode> modes = {
        CipherMode::ECB, CipherMode::CBC, CipherMode::PCBC,
        CipherMode::CFB, CipherMode::OFB, CipherMode::CTR,
        CipherMode::RANDOM_DELTA
    };
    const std::vector<PaddingMode> pads = {
        PaddingMode::PKCS7, PaddingMode::ISO_10126
    };

    int fails = 0;
    for (auto& s : samples) {
        std::cout << "-- " << s.path << " (" << s.kind << ")\n";
        for (auto m : modes) {
            for (auto p : pads) {
                std::string tag = std::string(s.path) + "_" +
                                  modeName(m) + "_" + padName(p);

                std::vector<uint8_t> ivDes  = randomBytes(8);
                std::vector<uint8_t> ivDeal = randomBytes(16);
                std::vector<std::any> extraDes, extraDeal;
                if (m == CipherMode::RANDOM_DELTA) {
                    extraDes.push_back(randomBytes(8));
                    extraDeal.push_back(randomBytes(16));
                }

                
                {
                    CipherContext ctx(desKey, m, p, ivDes, extraDes);
                    ctx.setCipher(std::make_shared<Des>(), desKey);
                    std::string enc = tag + "_des.enc";
                    std::string dec = tag + "_des.dec";
                    ctx.encryptFileAsync(s.path, enc).get();
                    ctx.decryptFileAsync(enc, dec).get();

                    auto a = cipher_ctx_detail::readAll(s.path);
                    auto b = cipher_ctx_detail::readAll(dec);
                    bool ok = (a == b);
                    if (!ok) ++fails;
                    std::cout << "    DES  " << modeName(m) << "/" << padName(p)
                              << " : " << (ok ? "OK" : "FAIL") << "\n";
                }
                
                {
                    CipherContext ctx(dealKey, m, p, ivDeal, extraDeal);
                    ctx.setCipher(std::make_shared<Deal>(16), dealKey);
                    std::string enc = tag + "_deal.enc";
                    std::string dec = tag + "_deal.dec";
                    ctx.encryptFileAsync(s.path, enc).get();
                    ctx.decryptFileAsync(enc, dec).get();
                    auto a = cipher_ctx_detail::readAll(s.path);
                    auto b = cipher_ctx_detail::readAll(dec);
                    bool ok = (a == b);
                    if (!ok) ++fails;
                    std::cout << "    DEAL " << modeName(m) << "/" << padName(p)
                              << " : " << (ok ? "OK" : "FAIL") << "\n";
                }
            }
        }
    }
    std::cout << (fails == 0 ? "Все файловые round-trip прошли.\n" : "Есть ошибки!\n");
    return fails;
}

int main(int argc, char** argv) {
    try {
        if (argc == 1) {
            int f1 = demoRandomBytes();
            return f1 == 0 ? 0 : 1;
        }
        if (argc != 4) {
            std::cerr << "usage: " << argv[0]
                      << " <file> <ecb|cbc|pcbc|cfb|ofb|ctr|rd> <des|deal>\n";
            return 1;
        }
        std::string path = argv[1];
        std::string modeStr = argv[2];
        std::string alg = argv[3];

        CipherMode mode;
        if      (modeStr=="ecb")  mode = CipherMode::ECB;
        else if (modeStr=="cbc")  mode = CipherMode::CBC;
        else if (modeStr=="pcbc") mode = CipherMode::PCBC;
        else if (modeStr=="cfb")  mode = CipherMode::CFB;
        else if (modeStr=="ofb")  mode = CipherMode::OFB;
        else if (modeStr=="ctr")  mode = CipherMode::CTR;
        else if (modeStr=="rd")   mode = CipherMode::RANDOM_DELTA;
        else { std::cerr << "bad mode\n"; return 1; }

        bool isDes = (alg == "des");
        size_t keyLen = isDes ? 8 : 16;
        auto key = randomBytes(keyLen);
        auto iv  = randomBytes(keyLen);
        std::vector<std::any> extra;
        if (mode == CipherMode::RANDOM_DELTA) extra.push_back(randomBytes(keyLen));

        CipherContext ctx(key, mode, PaddingMode::PKCS7, iv, extra);
        ctx.setCipher(isDes ? std::shared_ptr<ISymmetricCipher>(std::make_shared<Des>())
                            : std::shared_ptr<ISymmetricCipher>(std::make_shared<Deal>(16)),
                      key);

        std::string enc = path + "." + modeStr + "." + alg + ".enc";
        std::string dec = path + "." + modeStr + "." + alg + ".dec";

        ctx.encryptFileAsync(path, enc).get();
        ctx.decryptFileAsync(enc, dec).get();

        auto a = cipher_ctx_detail::readAll(path);
        auto b = cipher_ctx_detail::readAll(dec);
        std::cout << (a == b ? "OK: round-trip matches\n" : "FAIL: mismatch\n");
        return a == b ? 0 : 1;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception: " << e.what() << "\n";
        return 2;
    }
}