// SPDX-License-Identifier: Apache-2.0
//
// Совместимость с OpenSSL.
//
// В целевой (сертификационной) сборке используются штатные заголовки
// libssl-dev. В средах, где заголовков нет (например, минимальный контейнер
// сборки), объявляется минимальный набор ABI-стабильных символов libcrypto.so.3.
// Реализация криптографии при этом одна и та же — библиотека OpenSSL.
#pragma once

#include <cstddef>

#if defined(CONTOUR_HAVE_OPENSSL_HEADERS)

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

namespace contour::crypto::shim {
// NID_ED25519
constexpr int kEd25519KeyType = 1087;
}  // namespace contour::crypto::shim

#else

extern "C" {

struct evp_md_ctx_st;
struct evp_pkey_st;
struct evp_pkey_ctx_st;
struct engine_st;

using EVP_MD_CTX = struct evp_md_ctx_st;
using EVP_PKEY = struct evp_pkey_st;
using EVP_PKEY_CTX = struct evp_pkey_ctx_st;
using ENGINE = struct engine_st;
// const EVP_MD* передаётся как void* (для Ed25519 всегда nullptr)
using EVP_MD = void;

EVP_MD_CTX* EVP_MD_CTX_new(void);
void EVP_MD_CTX_free(EVP_MD_CTX* ctx);

EVP_PKEY* EVP_PKEY_new_raw_public_key(int type, ENGINE* e, const unsigned char* key, size_t keylen);
EVP_PKEY* EVP_PKEY_new_raw_private_key(int type, ENGINE* e, const unsigned char* key, size_t keylen);
int EVP_PKEY_get_raw_public_key(const EVP_PKEY* pkey, unsigned char* pub, size_t* len);
void EVP_PKEY_free(EVP_PKEY* pkey);

int EVP_DigestVerifyInit(EVP_MD_CTX* ctx, EVP_PKEY_CTX** pctx, const EVP_MD* type, ENGINE* e, EVP_PKEY* pkey);
int EVP_DigestVerify(EVP_MD_CTX* ctx, const unsigned char* sigret, size_t siglen, const unsigned char* tbs,
                     size_t tbslen);
int EVP_DigestSignInit(EVP_MD_CTX* ctx, EVP_PKEY_CTX** pctx, const EVP_MD* type, ENGINE* e, EVP_PKEY* pkey);
int EVP_DigestSign(EVP_MD_CTX* ctx, unsigned char* sigret, size_t* siglen, const unsigned char* tbs,
                   size_t tbslen);

unsigned char* SHA256(const unsigned char* d, size_t n, unsigned char* md);
unsigned char* SHA512(const unsigned char* d, size_t n, unsigned char* md);
int RAND_bytes(unsigned char* buf, int num);

}  // extern "C"

namespace contour::crypto::shim {
constexpr int kEd25519KeyType = 1087;  // NID_ED25519
}  // namespace contour::crypto::shim

#endif
