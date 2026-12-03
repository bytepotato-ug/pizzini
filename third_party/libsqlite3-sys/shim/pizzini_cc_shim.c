/* SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Pizzini: implementation of the CommonCrypto calls of the SQLCipher provider
 * (see shim/include/CommonCrypto/CommonCrypto.h) on top of a table of four
 * functions that the Rust crate `pizzini-storage` installs before it opens a
 * database. No cryptography is written in C here: the table is filled with
 * ring (HMAC, PBKDF2, random) and RustCrypto aes + cbc (AES-256-CBC).
 *
 * Why a table and not direct calls into Rust: this library is linked from a
 * dependency of the Rust crate, and a static library may only resolve symbols
 * from libraries that come after it on the link line. A function pointer table
 * needs no such order. Until the table is installed every call fails, which
 * SQLCipher reports as an error; a database opened WITHOUT a key never calls
 * any of them (Arti's directory cache).
 */
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "CommonCrypto/CommonCrypto.h"
#include "Security/SecRandom.h"

typedef struct {
    int (*random)(uint8_t *buf, size_t len);
    int (*hmac)(int alg, const uint8_t *key, size_t key_len, const uint8_t *m1, size_t n1,
                const uint8_t *m2, size_t n2, uint8_t *out);
    int (*pbkdf2)(int alg, const uint8_t *pass, size_t pass_len, const uint8_t *salt, size_t salt_len,
                  uint32_t rounds, uint8_t *out, size_t out_len);
    int (*aes256_cbc)(int encrypt, const uint8_t *key, const uint8_t *iv, const uint8_t *in, size_t len,
                      uint8_t *out);
} pizzini_cc_ops;

static pizzini_cc_ops g_ops;

/* A wipe the compiler may not drop as a dead store before free() or at the end of a lifetime. */
static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}
static volatile int g_installed = 0;

/* Returns 0. Idempotent; the table is copied. */
int pizzini_cc_shim_install(const pizzini_cc_ops *ops) {
    if (!ops || !ops->random || !ops->hmac || !ops->pbkdf2 || !ops->aes256_cbc) return -1;
    g_ops = *ops;
    g_installed = 1;
    return 0;
}

int pizzini_cc_shim_installed(void) { return g_installed; }

int SecRandomCopyBytes(SecRandomRef rnd, size_t count, void *bytes) {
    (void)rnd;
    if (!g_installed) return -1;
    return g_ops.random((uint8_t *)bytes, count) == 0 ? kCCSuccess : -1;
}

void CCHmacInit(CCHmacContext *ctx, CCHmacAlgorithm alg, const void *key, size_t key_len) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->alg = alg;
    if (key_len > sizeof(ctx->key)) { ctx->bad = 1; return; }
    memcpy(ctx->key, key, key_len);
    ctx->key_len = key_len;
}

void CCHmacUpdate(CCHmacContext *ctx, const void *data, size_t len) {
    if (ctx->parts >= 2) { ctx->bad = 1; return; }
    ctx->part[ctx->parts] = (const uint8_t *)data;
    ctx->part_len[ctx->parts] = len;
    ctx->parts++;
}

void CCHmacFinal(CCHmacContext *ctx, void *mac_out) {
    size_t n = ctx->alg == kCCHmacAlgSHA1 ? CC_SHA1_DIGEST_LENGTH
             : ctx->alg == kCCHmacAlgSHA256 ? CC_SHA256_DIGEST_LENGTH : CC_SHA512_DIGEST_LENGTH;
    if (ctx->bad || !g_installed
        || g_ops.hmac((int)ctx->alg, ctx->key, ctx->key_len,
                      ctx->parts > 0 ? ctx->part[0] : (const uint8_t *)"", ctx->parts > 0 ? ctx->part_len[0] : 0,
                      ctx->parts > 1 ? ctx->part[1] : (const uint8_t *)"", ctx->parts > 1 ? ctx->part_len[1] : 0,
                      (uint8_t *)mac_out) != 0) {
        /* An all zero MAC never matches the stored one, so the page fails its check. */
        memset(mac_out, 0, n);
        ctx->bad = 1;
    }
    wipe(ctx->key, sizeof(ctx->key));
}

int CCKeyDerivationPBKDF(CCPBKDFAlgorithm algorithm, const char *password, size_t password_len,
                         const uint8_t *salt, size_t salt_len, CCPseudoRandomAlgorithm prf,
                         uint32_t rounds, uint8_t *derived_key, size_t derived_key_len) {
    if (algorithm != kCCPBKDF2 || !g_installed) return kCCParamError;
    int alg;
    switch (prf) {
        case kCCPRFHmacAlgSHA1: alg = kCCHmacAlgSHA1; break;
        case kCCPRFHmacAlgSHA256: alg = kCCHmacAlgSHA256; break;
        case kCCPRFHmacAlgSHA512: alg = kCCHmacAlgSHA512; break;
        default: return kCCParamError;
    }
    return g_ops.pbkdf2(alg, (const uint8_t *)password, password_len, salt, salt_len, rounds,
                        derived_key, derived_key_len) == 0 ? kCCSuccess : kCCParamError;
}

struct PizziniCCCryptor {
    int encrypt;
    uint8_t key[32];
    uint8_t iv[16];
};

CCCryptorStatus CCCryptorCreate(CCOperation op, CCAlgorithm alg, CCOptions options, const void *key,
                                size_t key_len, const void *iv, CCCryptorRef *cryptor_ref) {
    /* SQLCipher: AES-256, CBC (the default mode), no padding (options 0). */
    if (alg != kCCAlgorithmAES128 || options != 0 || key_len != 32 || !iv || !cryptor_ref) return kCCParamError;
    struct PizziniCCCryptor *c = (struct PizziniCCCryptor *)malloc(sizeof(*c));
    if (!c) return kCCParamError;
    c->encrypt = op == kCCEncrypt;
    memcpy(c->key, key, 32);
    memcpy(c->iv, iv, 16);
    *cryptor_ref = c;
    return kCCSuccess;
}

CCCryptorStatus CCCryptorUpdate(CCCryptorRef c, const void *data_in, size_t data_in_len, void *data_out,
                                size_t data_out_available, size_t *data_out_moved) {
    if (!c || !g_installed || data_in_len % 16 != 0 || data_out_available < data_in_len) return kCCParamError;
    /* CBC carries over between calls: the next IV is the last ciphertext block. Read it before the call,
       because data_out may alias data_in when decrypting in place. SQLCipher calls Update once per
       cryptor today; this keeps a second call correct instead of silently wrong. */
    uint8_t next_iv[16];
    if (data_in_len > 0 && !c->encrypt) memcpy(next_iv, (const uint8_t *)data_in + data_in_len - 16, 16);
    if (g_ops.aes256_cbc(c->encrypt, c->key, c->iv, (const uint8_t *)data_in, data_in_len,
                         (uint8_t *)data_out) != 0) { wipe(next_iv, sizeof(next_iv)); return kCCParamError; }
    if (data_in_len > 0) {
        if (c->encrypt) memcpy(c->iv, (const uint8_t *)data_out + data_in_len - 16, 16);
        else memcpy(c->iv, next_iv, 16);
    }
    *data_out_moved = data_in_len;
    return kCCSuccess;
}

CCCryptorStatus CCCryptorFinal(CCCryptorRef c, void *data_out, size_t data_out_available, size_t *data_out_moved) {
    (void)c; (void)data_out; (void)data_out_available;
    *data_out_moved = 0; /* no padding, nothing is left over */
    return kCCSuccess;
}

CCCryptorStatus CCCryptorRelease(CCCryptorRef c) {
    if (c) { wipe(c, sizeof(*c)); free(c); }
    return kCCSuccess;
}
