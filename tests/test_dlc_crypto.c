#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "sm_dlc_crypto.h"

static int check(const char *name, const uint8_t *got, const uint8_t *want,
                 size_t len) {
  if (memcmp(got, want, len) == 0) return 0;
  fprintf(stderr, "%s mismatch\n", name);
  return 1;
}

int main(void) {
  uint8_t cid[48] = {0};
  const char *content_id = "UP9000-PPSA03671_00-MWOLVPREORDER000";
  memcpy(cid, content_id, strlen(content_id));
  const uint8_t seed[16] = {0xfb, 0xbe, 0xb2, 0xab, 0xa4, 0x8f, 0xec, 0x34,
                            0x5c, 0x0f, 0x01, 0xc3, 0x72, 0xaa, 0x85, 0x75};
  const uint8_t expected_tweak[16] = {0xba, 0x00, 0x24, 0x18, 0xe9, 0x86,
                                      0xd0, 0xcb, 0x2d, 0xfc, 0xbe, 0x01,
                                      0xe3, 0x71, 0xd0, 0xbb};
  const uint8_t expected_data[16] = {0xf1, 0xd4, 0xf1, 0xd7, 0x24, 0xc8,
                                     0xdb, 0x2d, 0xd4, 0x01, 0x4c, 0xb0,
                                     0x2d, 0xad, 0x17, 0x86};
  uint8_t tweak_key[16], data_key[16];
  int failed = 0;
  if (!sm_pfs_derive_outer_xts_keys(cid, seed, tweak_key, data_key)) {
    fprintf(stderr, "key derivation failed\n");
    return 1;
  }
  failed |= check("tweak_key", tweak_key, expected_tweak, 16);
  failed |= check("data_key", data_key, expected_data, 16);

  const uint8_t ciphertext[16] = {0x08, 0x6a, 0x8d, 0x10, 0x3f, 0x03,
                                  0xcd, 0x11, 0xdb, 0x97, 0x3d, 0x85,
                                  0x76, 0x1b, 0x29, 0x7e};
  const uint8_t plaintext[16] = {0x6d, 0x41, 0x01, 0x00, 0x0c, 0x00,
                                 0x02, 0x00, 0x00, 0x00, 0x01, 0x00,
                                 0x00, 0x00, 0x00, 0x00};
  uint8_t buf[16];
  memcpy(buf, ciphertext, sizeof(buf));
  sm_aes128_xts_crypt(tweak_key, data_key, (1ull << 47) | 3ull, buf,
                      sizeof(buf), false);
  failed |= check("xts decrypt", buf, plaintext, sizeof(buf));
  sm_aes128_xts_crypt(tweak_key, data_key, (1ull << 47) | 3ull, buf,
                      sizeof(buf), true);
  failed |= check("xts encrypt", buf, ciphertext, sizeof(buf));
  if (!failed) printf("PASS\n");
  return failed ? 1 : 0;
}
