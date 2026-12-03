/* Pizzini: the part of Apple's CommonCrypto that the SQLCipher CommonCrypto
 * provider (crypto_cc.c inside pizzini_sqlcipher.c) uses, answered by
 * pizzini_cc_shim.c. Used only for targets without CommonCrypto (Android, Linux)
 * and for host tests of the Android crypto path. The names are macro mapped so
 * that a build that also sees Apple's own symbols can never collide with them. */
#ifndef PIZZINI_COMMONCRYPTO_SHIM_H
#define PIZZINI_COMMONCRYPTO_SHIM_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int32_t CCCryptorStatus;
enum { kCCSuccess = 0, kCCParamError = -4300 };

typedef uint32_t CCOperation;
enum { kCCEncrypt = 0, kCCDecrypt = 1 };
typedef uint32_t CCAlgorithm;
enum { kCCAlgorithmAES128 = 0 };
typedef uint32_t CCOptions;
enum { kCCKeySizeAES256 = 32, kCCBlockSizeAES128 = 16 };

#define CC_SHA1_DIGEST_LENGTH 20
#define CC_SHA256_DIGEST_LENGTH 32
#define CC_SHA512_DIGEST_LENGTH 64

typedef uint32_t CCHmacAlgorithm;
enum { kCCHmacAlgSHA1 = 0, kCCHmacAlgSHA256 = 2, kCCHmacAlgSHA512 = 4 };
typedef uint32_t CCPseudoRandomAlgorithm;
enum { kCCPRFHmacAlgSHA1 = 1, kCCPRFHmacAlgSHA256 = 3, kCCPRFHmacAlgSHA512 = 5 };
typedef uint32_t CCPBKDFAlgorithm;
enum { kCCPBKDF2 = 2 };

/* HMAC, streaming API of CommonCrypto. SQLCipher calls Init, Update (once or
 * twice) and Final back to back with buffers that stay alive in between, so the
 * context only remembers the pointers. */
typedef struct {
    CCHmacAlgorithm alg;
    uint8_t key[128];
    size_t key_len;
    const uint8_t *part[2];
    size_t part_len[2];
    int parts;
    int bad;
} CCHmacContext;

#define CCHmacInit pizzini_CCHmacInit
#define CCHmacUpdate pizzini_CCHmacUpdate
#define CCHmacFinal pizzini_CCHmacFinal
#define CCKeyDerivationPBKDF pizzini_CCKeyDerivationPBKDF
#define CCCryptorCreate pizzini_CCCryptorCreate
#define CCCryptorUpdate pizzini_CCCryptorUpdate
#define CCCryptorFinal pizzini_CCCryptorFinal
#define CCCryptorRelease pizzini_CCCryptorRelease

void CCHmacInit(CCHmacContext *ctx, CCHmacAlgorithm alg, const void *key, size_t key_len);
void CCHmacUpdate(CCHmacContext *ctx, const void *data, size_t len);
void CCHmacFinal(CCHmacContext *ctx, void *mac_out);

int CCKeyDerivationPBKDF(CCPBKDFAlgorithm algorithm, const char *password, size_t password_len,
                         const uint8_t *salt, size_t salt_len, CCPseudoRandomAlgorithm prf,
                         uint32_t rounds, uint8_t *derived_key, size_t derived_key_len);

typedef struct PizziniCCCryptor *CCCryptorRef;
CCCryptorStatus CCCryptorCreate(CCOperation op, CCAlgorithm alg, CCOptions options, const void *key,
                                size_t key_len, const void *iv, CCCryptorRef *cryptor_ref);
CCCryptorStatus CCCryptorUpdate(CCCryptorRef cryptor, const void *data_in, size_t data_in_len,
                                void *data_out, size_t data_out_available, size_t *data_out_moved);
CCCryptorStatus CCCryptorFinal(CCCryptorRef cryptor, void *data_out, size_t data_out_available,
                               size_t *data_out_moved);
CCCryptorStatus CCCryptorRelease(CCCryptorRef cryptor);

#ifdef __cplusplus
}
#endif
#endif
