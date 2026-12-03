/* Pizzini: (almost) empty. The CommonCrypto provider only uses CoreFoundation inside
 * `#if TARGET_OS_MAC`, to read a version string. With this shim, which exists for
 * Android and Linux and for host tests of that path, the branch must not be taken
 * even on a Mac, because there is no CoreFoundation to call. */
#ifndef PIZZINI_COREFOUNDATION_SHIM_H
#define PIZZINI_COREFOUNDATION_SHIM_H
#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif
#undef TARGET_OS_MAC
#define TARGET_OS_MAC 0
#endif
