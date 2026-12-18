// SPDX-License-Identifier: Apache-2.0
#include <array>

#include "TestHarness.h"
#include "contour/core/Util.h"
#include "contour/crypto/Crypto.h"

using contour::crypto::crypto;

namespace {

std::vector<uint8_t> h(const std::string& hex) {
    auto decoded = contour::util::hexDecode(hex);
    if (!decoded.isOk()) throw contour_test::Failure("bad hex in test vector");
    return decoded.take();
}

}  // namespace

TEST(sha256_known_vector) {
    const std::string text = "abc";
    const auto digest = crypto()->sha256(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(text.data()), text.size()));
    CHECK_EQ(contour::util::hexEncode(std::span<const uint8_t>(digest.data(), digest.size())),
             std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
}

TEST(sha512_known_vector) {
    const std::string text = "abc";
    const auto digest = crypto()->sha512(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(text.data()), text.size()));
    CHECK_EQ(contour::util::hexEncode(std::span<const uint8_t>(digest.data(), digest.size())),
             std::string("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                         "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"));
}

// RFC 8032, §7.1, тест 1 — эталон для проверки Ed25519.
TEST(ed25519_rfc8032_test_vector_1) {
    const auto seed = h("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    const auto expectedPublic = h("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    const auto expectedSignature = h(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");

    auto publicKey = crypto()->publicKeyFromPrivate(seed);
    CHECK_OK(publicKey);
    CHECK(std::equal(publicKey.value().begin(), publicKey.value().end(), expectedPublic.begin()));

    std::array<uint8_t, 64> signature{};
    const std::string message;  // пустое сообщение
    auto st = crypto()->sign(seed, std::span<const uint8_t>(
                                       reinterpret_cast<const uint8_t*>(message.data()), message.size()),
                             std::span<uint8_t>(signature.data(), signature.size()));
    CHECK_OK(st);
    CHECK(std::equal(signature.begin(), signature.end(), expectedSignature.begin()));

    auto verify = crypto()->verify(publicKey.value(),
                                   std::span<const uint8_t>(
                                       reinterpret_cast<const uint8_t*>(message.data()), message.size()),
                                   std::span<const uint8_t>(signature.data(), signature.size()));
    CHECK_OK(verify);
}

TEST(ed25519_rejects_tampered_message_and_signature) {
    std::array<uint8_t, 32> seed{};
    CHECK_OK(crypto()->fill(std::span<uint8_t>(seed.data(), seed.size())));
    auto publicKey = crypto()->publicKeyFromPrivate(std::span<const uint8_t>(seed.data(), seed.size()));
    CHECK_OK(publicKey);

    const std::string original = "contour.job/v1 payload";
    const std::string tampered = "contour.job/v1 payloaD";
    std::array<uint8_t, 64> signature{};
    CHECK_OK(crypto()->sign(std::span<const uint8_t>(seed.data(), seed.size()),
                            std::span<const uint8_t>(
                                reinterpret_cast<const uint8_t*>(original.data()), original.size()),
                            std::span<uint8_t>(signature.data(), signature.size())));

    auto validVerify = crypto()->verify(
        publicKey.value(),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(original.data()), original.size()),
        std::span<const uint8_t>(signature.data(), signature.size()));
    CHECK_OK(validVerify);

    auto tamperedVerify = crypto()->verify(
        publicKey.value(),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(tampered.data()), tampered.size()),
        std::span<const uint8_t>(signature.data(), signature.size()));
    CHECK_ERR(tamperedVerify, contour::ErrorCode::SignatureInvalid);

    auto brokenSignature = signature;
    brokenSignature[0] ^= 0xFF;
    CHECK_ERR(crypto()->verify(publicKey.value(),
                               std::span<const uint8_t>(
                                   reinterpret_cast<const uint8_t*>(original.data()), original.size()),
                               std::span<const uint8_t>(brokenSignature.data(), brokenSignature.size())),
              contour::ErrorCode::SignatureInvalid);
}

TEST(ed25519_rejects_bad_key_sizes) {
    std::array<uint8_t, 31> shortKey{};
    std::array<uint8_t, 64> signature{};
    const std::string message = "x";
    CHECK_ERR(crypto()->verify(std::span<const uint8_t>(shortKey.data(), shortKey.size()),
                               std::span<const uint8_t>(
                                   reinterpret_cast<const uint8_t*>(message.data()), message.size()),
                               std::span<const uint8_t>(signature.data(), signature.size())),
              contour::ErrorCode::InvalidArgument);
}

TEST(base64_roundtrip_and_errors) {
    std::vector<uint8_t> data{0x00, 0x01, 0x02, 0xFD, 0xFE, 0xFF};
    const auto encoded = contour::util::base64Encode(std::span<const uint8_t>(data.data(), data.size()));
    CHECK_EQ(encoded, std::string("AAEC/f7/"));
    auto decoded = contour::util::base64Decode(encoded);
    CHECK_OK(decoded);
    CHECK(decoded.value() == data);
    CHECK_ERR(contour::util::base64Decode("!!!!"), contour::ErrorCode::ParseError);
}

TEST(hex_roundtrip) {
    auto decoded = contour::util::hexDecode("deadBEEF");
    CHECK_OK(decoded);
    CHECK_EQ(contour::util::hexEncode(std::span<const uint8_t>(decoded.value().data(), decoded.value().size())),
             std::string("deadbeef"));
    CHECK_ERR(contour::util::hexDecode("abc"), contour::ErrorCode::ParseError);
    CHECK_ERR(contour::util::hexDecode("zz"), contour::ErrorCode::ParseError);
}
