// SPDX-License-Identifier: Apache-2.0
#include "contour/crypto/Crypto.h"

#include <cstring>
#include <limits>
#include <mutex>

#include "OpenSslShim.h"

namespace contour::crypto {
namespace {

using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

bool fitsInt(size_t n) { return n <= static_cast<size_t>(std::numeric_limits<int>::max()); }

}  // namespace

Sha256Digest OpenSslCrypto::sha256(std::span<const uint8_t> data) const {
    Sha256Digest out{};
    SHA256(data.data(), data.size(), out.data());
    return out;
}

Sha512Digest OpenSslCrypto::sha512(std::span<const uint8_t> data) const {
    Sha512Digest out{};
    SHA512(data.data(), data.size(), out.data());
    return out;
}

Status OpenSslCrypto::fill(std::span<uint8_t> out) const {
    if (out.empty()) return Status::ok();
    if (!fitsInt(out.size())) {
        return Status::fail(ErrorCode::CryptoError, "random request too large");
    }
    if (RAND_bytes(out.data(), static_cast<int>(out.size())) != 1) {
        return Status::fail(ErrorCode::CryptoError, "RAND_bytes failed");
    }
    return Status::ok();
}

Status OpenSslCrypto::verify(std::span<const uint8_t> publicKey, std::span<const uint8_t> message,
                             std::span<const uint8_t> signature) const {
    if (publicKey.size() != kEd25519PublicKeySize) {
        return Status::fail(ErrorCode::InvalidArgument, "ed25519 public key must be 32 bytes");
    }
    if (signature.size() != kEd25519SignatureSize) {
        return Status::fail(ErrorCode::SignatureInvalid, "ed25519 signature must be 64 bytes");
    }

    EvpPkeyPtr key(EVP_PKEY_new_raw_public_key(shim::kEd25519KeyType, nullptr, publicKey.data(),
                                               publicKey.size()),
                   &EVP_PKEY_free);
    if (!key) {
        return Status::fail(ErrorCode::CryptoError, "cannot import ed25519 public key");
    }

    EvpMdCtxPtr ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx) {
        return Status::fail(ErrorCode::CryptoError, "cannot allocate EVP_MD_CTX");
    }
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
        return Status::fail(ErrorCode::CryptoError, "EVP_DigestVerifyInit failed");
    }
    const int rc = EVP_DigestVerify(ctx.get(), signature.data(), signature.size(), message.data(),
                                    message.size());
    if (rc != 1) {
        // 0 — подпись неверна, <0 — ошибка. Для вызывающего это один исход:
        // доверять нельзя. Различие фиксируется в логе вызывающего кода.
        return Status::fail(ErrorCode::SignatureInvalid, "ed25519 signature verification failed");
    }
    return Status::ok();
}

Status OpenSslCrypto::sign(std::span<const uint8_t> privateKey, std::span<const uint8_t> message,
                           std::span<uint8_t> signatureOut) const {
    if (privateKey.size() != kEd25519PrivateKeySize) {
        return Status::fail(ErrorCode::InvalidArgument, "ed25519 private key must be 32 bytes");
    }
    if (signatureOut.size() != kEd25519SignatureSize) {
        return Status::fail(ErrorCode::InvalidArgument, "signature buffer must be 64 bytes");
    }

    EvpPkeyPtr key(EVP_PKEY_new_raw_private_key(shim::kEd25519KeyType, nullptr, privateKey.data(),
                                                privateKey.size()),
                   &EVP_PKEY_free);
    if (!key) {
        return Status::fail(ErrorCode::CryptoError, "cannot import ed25519 private key");
    }

    EvpMdCtxPtr ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx) {
        return Status::fail(ErrorCode::CryptoError, "cannot allocate EVP_MD_CTX");
    }
    if (EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
        return Status::fail(ErrorCode::CryptoError, "EVP_DigestSignInit failed");
    }
    size_t sigLen = signatureOut.size();
    if (EVP_DigestSign(ctx.get(), signatureOut.data(), &sigLen, message.data(), message.size()) != 1) {
        return Status::fail(ErrorCode::CryptoError, "EVP_DigestSign failed");
    }
    if (sigLen != kEd25519SignatureSize) {
        return Status::fail(ErrorCode::CryptoError, "unexpected signature length");
    }
    return Status::ok();
}

Result<std::array<uint8_t, kEd25519PublicKeySize>> OpenSslCrypto::publicKeyFromPrivate(
    std::span<const uint8_t> privateKey) const {
    if (privateKey.size() != kEd25519PrivateKeySize) {
        return Result<std::array<uint8_t, kEd25519PublicKeySize>>::fail(
            ErrorCode::InvalidArgument, "ed25519 private key must be 32 bytes");
    }
    EvpPkeyPtr key(EVP_PKEY_new_raw_private_key(shim::kEd25519KeyType, nullptr, privateKey.data(),
                                                privateKey.size()),
                   &EVP_PKEY_free);
    if (!key) {
        return Result<std::array<uint8_t, kEd25519PublicKeySize>>::fail(ErrorCode::CryptoError,
                                                                        "cannot import private key");
    }
    std::array<uint8_t, kEd25519PublicKeySize> pub{};
    size_t len = pub.size();
    if (EVP_PKEY_get_raw_public_key(key.get(), pub.data(), &len) != 1 || len != pub.size()) {
        return Result<std::array<uint8_t, kEd25519PublicKeySize>>::fail(ErrorCode::CryptoError,
                                                                        "cannot derive public key");
    }
    return Result<std::array<uint8_t, kEd25519PublicKeySize>>::ok(pub);
}

std::shared_ptr<const OpenSslCrypto> crypto() {
    static const auto instance = std::make_shared<const OpenSslCrypto>();
    return instance;
}

}  // namespace contour::crypto
