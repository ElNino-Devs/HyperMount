#ifndef SM_DLC_CRYPTO_H
#define SM_DLC_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Derive the AES-XTS tweak/data keys of a PS5 debug/finalized outer PFS from
// the package content ID (48 bytes, zero padded) and the superblock seed.
bool sm_pfs_derive_outer_xts_keys(const uint8_t content_id[48],
                                  const uint8_t seed[16],
                                  uint8_t tweak_key[16],
                                  uint8_t data_key[16]);

// Encrypt or decrypt one AES-128-XTS data unit in place. buf must be a
// multiple of 16 bytes; tweak is the data unit number in little-endian form.
void sm_aes128_xts_crypt(const uint8_t tweak_key[16],
                         const uint8_t data_key[16], uint64_t tweak,
                         uint8_t *buf, size_t len, bool encrypt);

#endif
