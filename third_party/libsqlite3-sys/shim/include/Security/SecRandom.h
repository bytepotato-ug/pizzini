/* Pizzini: SecRandomCopyBytes stand-in, see CommonCrypto/CommonCrypto.h. */
#ifndef PIZZINI_SECRANDOM_SHIM_H
#define PIZZINI_SECRANDOM_SHIM_H
#include <stddef.h>
#include <stdint.h>
typedef const void *SecRandomRef;
#define kSecRandomDefault ((SecRandomRef)0)
#define SecRandomCopyBytes pizzini_SecRandomCopyBytes
int SecRandomCopyBytes(SecRandomRef rnd, size_t count, void *bytes);
#endif
