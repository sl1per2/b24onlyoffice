// SPDX-License-Identifier: Apache-2.0
//
// Генерация ключевой пары ed25519 для подписи заданий.
//
// ВНИМАНИЕ: это инструмент для стендов и пилотов. В продуктивной среде
// приватный ключ подписи должен находиться в HSM/Vault, а не в файле
// (docs/06-agent-trust.md §6.1, §6.11).
#include <iostream>
#include <string>

#include "contour/core/Util.h"
#include "contour/crypto/Crypto.h"

int main(int argc, char** argv) {
    std::string privatePath;
    std::string publicPath;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--private" && i + 1 < argc) {
            privatePath = argv[++i];
        } else if (arg == "--public" && i + 1 < argc) {
            publicPath = argv[++i];
        } else if (arg == "--help" || arg == "-h") {
            std::cout << "contour-keygen [--private FILE] [--public FILE]\n";
            return 0;
        }
    }

    auto crypto = contour::crypto::crypto();
    std::array<uint8_t, contour::crypto::kEd25519PrivateKeySize> privateKey{};
    auto st = crypto->fill(std::span<uint8_t>(privateKey.data(), privateKey.size()));
    if (st.isError()) {
        std::cerr << "ошибка генерации: " << st.error().toString() << "\n";
        return 1;
    }
    auto publicKey = crypto->publicKeyFromPrivate(std::span<const uint8_t>(privateKey.data(), privateKey.size()));
    if (publicKey.isError()) {
        std::cerr << "ошибка: " << publicKey.error().toString() << "\n";
        return 1;
    }

    const std::string privateHex =
        contour::util::hexEncode(std::span<const uint8_t>(privateKey.data(), privateKey.size()));
    const std::string publicHex =
        contour::util::hexEncode(std::span<const uint8_t>(publicKey.value().data(), publicKey.value().size()));

    std::cout << "private_key_hex: " << privateHex << "\n"
              << "public_key_hex:  " << publicHex << "\n";

    if (!privatePath.empty()) {
        auto write = contour::util::writeFile(privatePath, privateHex + "\n");
        if (write.isError()) {
            std::cerr << "ошибка записи: " << write.error().toString() << "\n";
            return 1;
        }
        std::cout << "приватный ключ записан в " << privatePath << " (права 0600 обязательны)\n";
    }
    if (!publicPath.empty()) {
        auto write = contour::util::writeFile(publicPath, publicHex + "\n");
        if (write.isError()) {
            std::cerr << "ошибка записи: " << write.error().toString() << "\n";
            return 1;
        }
        std::cout << "публичный ключ записан в " << publicPath << "\n";
    }
    return 0;
}
