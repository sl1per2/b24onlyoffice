// SPDX-License-Identifier: Apache-2.0
//
// Криптографические интерфейсы.
//
// Агент и сервер зависят только от интерфейсов: это позволяет (а) собрать
// сертификационную версию на штатном OpenSSL/ГОСТ-провайдере, (б) подменить
// реализацию в тестах, (в) пройти аудит «какие алгоритмы и где используются».
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

#include "contour/core/Result.h"

namespace contour::crypto {

inline constexpr size_t kEd25519PublicKeySize = 32;
inline constexpr size_t kEd25519PrivateKeySize = 32;
inline constexpr size_t kEd25519SignatureSize = 64;
inline constexpr size_t kSha256Size = 32;
inline constexpr size_t kSha512Size = 64;

using Sha256Digest = std::array<uint8_t, kSha256Size>;
using Sha512Digest = std::array<uint8_t, kSha512Size>;

class IDigest {
  public:
    virtual ~IDigest() = default;
    virtual Sha256Digest sha256(std::span<const uint8_t> data) const = 0;
    virtual Sha512Digest sha512(std::span<const uint8_t> data) const = 0;
};

class IRandom {
  public:
    virtual ~IRandom() = default;
    virtual Status fill(std::span<uint8_t> out) const = 0;
};

// Ed25519 (RFC 8032). Проверка подписи — на агенте, подпись — на сервере
// (в целевой архитектуре ключ подписи находится в HSM, см. docs/06-agent-trust.md).
class IEd25519 {
  public:
    virtual ~IEd25519() = default;

    virtual Status verify(std::span<const uint8_t> publicKey,
                          std::span<const uint8_t> message,
                          std::span<const uint8_t> signature) const = 0;

    virtual Status sign(std::span<const uint8_t> privateKey,
                        std::span<const uint8_t> message,
                        std::span<uint8_t> signatureOut) const = 0;

    virtual Result<std::array<uint8_t, kEd25519PublicKeySize>> publicKeyFromPrivate(
        std::span<const uint8_t> privateKey) const = 0;
};

class OpenSslCrypto final : public IDigest, public IRandom, public IEd25519 {
  public:
    Sha256Digest sha256(std::span<const uint8_t> data) const override;
    Sha512Digest sha512(std::span<const uint8_t> data) const override;
    Status fill(std::span<uint8_t> out) const override;
    Status verify(std::span<const uint8_t> publicKey, std::span<const uint8_t> message,
                  std::span<const uint8_t> signature) const override;
    Status sign(std::span<const uint8_t> privateKey, std::span<const uint8_t> message,
                std::span<uint8_t> signatureOut) const override;
    Result<std::array<uint8_t, kEd25519PublicKeySize>> publicKeyFromPrivate(
        std::span<const uint8_t> privateKey) const override;
};

// Единственный экземпляр на процесс: OpenSSL не требует состояния, но так
// удобнее передавать зависимости в агент (внедрение зависимостей).
std::shared_ptr<const OpenSslCrypto> crypto();

}  // namespace contour::crypto
