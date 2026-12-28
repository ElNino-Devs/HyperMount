#include "sm_dlc_crypto.h"

#include <string.h>

/* ---------------- SHA-256 ---------------- */

typedef struct {
  uint32_t h[8];
  uint64_t length;
  uint8_t buffer[64];
  size_t used;
} Sha256;

static const uint32_t g_k256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
    0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
    0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
    0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
    0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
    0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
    0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
    0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

static uint32_t rotr32(uint32_t v, unsigned n) {
  return (v >> n) | (v << (32u - n));
}

static void sha256_compress(uint32_t h[8], const uint8_t block[64]) {
  uint32_t w[64];
  for (int i = 0; i < 16; ++i)
    w[i] = ((uint32_t)block[i * 4] << 24) |
           ((uint32_t)block[i * 4 + 1] << 16) |
           ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
  for (int i = 16; i < 64; ++i) {
    uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^
                  (w[i - 15] >> 3);
    uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^
                  (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
  uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
  for (int i = 0; i < 64; ++i) {
    uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
    uint32_t ch = (e & f) ^ (~e & g);
    uint32_t t1 = hh + s1 + ch + g_k256[i] + w[i];
    uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t t2 = s0 + maj;
    hh = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }
  h[0] += a;
  h[1] += b;
  h[2] += c;
  h[3] += d;
  h[4] += e;
  h[5] += f;
  h[6] += g;
  h[7] += hh;
}

static void sha256_init(Sha256 *ctx) {
  ctx->h[0] = 0x6a09e667u;
  ctx->h[1] = 0xbb67ae85u;
  ctx->h[2] = 0x3c6ef372u;
  ctx->h[3] = 0xa54ff53au;
  ctx->h[4] = 0x510e527fu;
  ctx->h[5] = 0x9b05688cu;
  ctx->h[6] = 0x1f83d9abu;
  ctx->h[7] = 0x5be0cd19u;
  ctx->length = 0;
  ctx->used = 0;
}

static void sha256_update(Sha256 *ctx, const uint8_t *data, size_t len) {
  ctx->length += (uint64_t)len;
  while (len > 0) {
    size_t space = sizeof(ctx->buffer) - ctx->used;
    size_t take = len < space ? len : space;
    memcpy(ctx->buffer + ctx->used, data, take);
    ctx->used += take;
    data += take;
    len -= take;
    if (ctx->used == sizeof(ctx->buffer)) {
      sha256_compress(ctx->h, ctx->buffer);
      ctx->used = 0;
    }
  }
}

static void sha256_final(Sha256 *ctx, uint8_t out[32]) {
  uint64_t bits = ctx->length * 8u;
  uint8_t pad = 0x80;
  sha256_update(ctx, &pad, 1);
  uint8_t zero = 0;
  while (ctx->used != 56)
    sha256_update(ctx, &zero, 1);
  uint8_t len_be[8];
  for (int i = 0; i < 8; ++i)
    len_be[i] = (uint8_t)(bits >> (56 - i * 8));
  sha256_update(ctx, len_be, sizeof(len_be));
  for (int i = 0; i < 8; ++i) {
    out[i * 4] = (uint8_t)(ctx->h[i] >> 24);
    out[i * 4 + 1] = (uint8_t)(ctx->h[i] >> 16);
    out[i * 4 + 2] = (uint8_t)(ctx->h[i] >> 8);
    out[i * 4 + 3] = (uint8_t)ctx->h[i];
  }
}

static void hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *part1, size_t len1,
                        const uint8_t *part2, size_t len2, uint8_t out[32]) {
  uint8_t block[64];
  memset(block, 0, sizeof(block));
  if (key_len > sizeof(block)) {
    Sha256 ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, key, key_len);
    sha256_final(&ctx, block);
  } else {
    memcpy(block, key, key_len);
  }
  uint8_t ipad[64], opad[64];
  for (size_t i = 0; i < sizeof(block); ++i) {
    ipad[i] = block[i] ^ 0x36u;
    opad[i] = block[i] ^ 0x5cu;
  }
  Sha256 inner;
  sha256_init(&inner);
  sha256_update(&inner, ipad, sizeof(ipad));
  if (len1) sha256_update(&inner, part1, len1);
  if (len2) sha256_update(&inner, part2, len2);
  uint8_t inner_hash[32];
  sha256_final(&inner, inner_hash);
  Sha256 outer;
  sha256_init(&outer);
  sha256_update(&outer, opad, sizeof(opad));
  sha256_update(&outer, inner_hash, sizeof(inner_hash));
  sha256_final(&outer, out);
}

/* ---------------- SHA3-256 ---------------- */

static const uint64_t g_keccak_rc[24] = {
    0x0000000000000001ull, 0x0000000000008082ull, 0x800000000000808aull,
    0x8000000080008000ull, 0x000000000000808bull, 0x0000000080000001ull,
    0x8000000080008081ull, 0x8000000000008009ull, 0x000000000000008aull,
    0x0000000000000088ull, 0x0000000080008009ull, 0x000000008000000aull,
    0x000000008000808bull, 0x800000000000008bull, 0x8000000000008089ull,
    0x8000000000008003ull, 0x8000000000008002ull, 0x8000000000000080ull,
    0x000000000000800aull, 0x800000008000000aull, 0x8000000080008081ull,
    0x8000000000008080ull, 0x0000000080000001ull, 0x8000000080008008ull};

static const uint8_t g_keccak_rot[25] = {
    0,  1,  62, 28, 27, 36, 44, 6,  55, 20, 3,  10, 43,
    25, 39, 41, 45, 15, 21, 8,  18, 2,  61, 56, 14};

static uint64_t rotl64(uint64_t v, unsigned s) {
  return s ? (v << s) | (v >> (64u - s)) : v;
}

static void keccak_f1600(uint64_t state[25]) {
  uint64_t c[5], d[5], b[25];
  for (int round = 0; round < 24; ++round) {
    for (int x = 0; x < 5; ++x)
      c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^
             state[x + 20];
    for (int x = 0; x < 5; ++x)
      d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
    for (int i = 0; i < 25; ++i) state[i] ^= d[i % 5];
    for (int y = 0; y < 5; ++y)
      for (int x = 0; x < 5; ++x) {
        int dx = y, dy = (2 * x + 3 * y) % 5;
        b[dx + 5 * dy] = rotl64(state[x + 5 * y], g_keccak_rot[x + 5 * y]);
      }
    for (int y = 0; y < 5; ++y) {
      int base = y * 5;
      for (int x = 0; x < 5; ++x)
        state[base + x] =
            b[base + x] ^ (~b[base + (x + 1) % 5] & b[base + (x + 2) % 5]);
    }
    state[0] ^= g_keccak_rc[round];
  }
}

static void keccak_absorb_block(uint64_t state[25], const uint8_t *block,
                                size_t size) {
  for (size_t i = 0; i < size / 8; ++i) {
    uint64_t lane = 0;
    for (int j = 0; j < 8; ++j)
      lane |= (uint64_t)block[i * 8 + j] << (j * 8);
    state[i] ^= lane;
  }
  size_t tail = size % 8;
  if (tail) {
    uint64_t lane = 0;
    for (size_t j = 0; j < tail; ++j)
      lane |= (uint64_t)block[size - tail + j] << (j * 8);
    state[size / 8] ^= lane;
  }
}

static void sha3_256(const uint8_t *data, size_t size, uint8_t out[32]) {
  enum { RATE = 136 };
  uint64_t state[25];
  memset(state, 0, sizeof(state));
  while (size >= RATE) {
    keccak_absorb_block(state, data, RATE);
    keccak_f1600(state);
    data += RATE;
    size -= RATE;
  }
  uint8_t last[RATE];
  memset(last, 0, sizeof(last));
  if (size) memcpy(last, data, size);
  last[size] = 0x06;
  last[RATE - 1] |= 0x80;
  keccak_absorb_block(state, last, RATE);
  keccak_f1600(state);
  for (int i = 0; i < 4; ++i)
    for (int j = 0; j < 8; ++j)
      out[i * 8 + j] = (uint8_t)(state[i] >> (j * 8));
}

/* ---------------- AES-128 ---------------- */

static const uint8_t g_sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b,
    0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26,
    0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
    0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
    0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
    0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
    0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
    0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
    0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f,
    0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
    0xb0, 0x54, 0xbb, 0x16};

static const uint8_t g_inv_sbox[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e,
    0x81, 0xf3, 0xd7, 0xfb, 0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87,
    0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb, 0x54, 0x7b, 0x94, 0x32,
    0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49,
    0x6d, 0x8b, 0xd1, 0x25, 0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16,
    0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92, 0x6c, 0x70, 0x48, 0x50,
    0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05,
    0xb8, 0xb3, 0x45, 0x06, 0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02,
    0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b, 0x3a, 0x91, 0x11, 0x41,
    0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8,
    0x1c, 0x75, 0xdf, 0x6e, 0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89,
    0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b, 0xfc, 0x56, 0x3e, 0x4b,
    0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59,
    0x27, 0x80, 0xec, 0x5f, 0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d,
    0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef, 0xa0, 0xe0, 0x3b, 0x4d,
    0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63,
    0x55, 0x21, 0x0c, 0x7d};

static uint8_t xtime(uint8_t x) {
  return (uint8_t)((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0u));
}

static uint8_t gf_mul(uint8_t a, uint8_t b) {
  uint8_t r = 0;
  while (b) {
    if (b & 1u) r ^= a;
    a = xtime(a);
    b >>= 1;
  }
  return r;
}

static void aes128_expand(const uint8_t key[16], uint8_t round_keys[176]) {
  static const uint8_t rcon[10] = {0x01, 0x02, 0x04, 0x08, 0x10,
                                   0x20, 0x40, 0x80, 0x1b, 0x36};
  memcpy(round_keys, key, 16);
  for (int i = 4; i < 44; ++i) {
    uint8_t t[4];
    memcpy(t, round_keys + (i - 1) * 4, 4);
    if (i % 4 == 0) {
      uint8_t first = t[0];
      t[0] = (uint8_t)(g_sbox[t[1]] ^ rcon[i / 4 - 1]);
      t[1] = g_sbox[t[2]];
      t[2] = g_sbox[t[3]];
      t[3] = g_sbox[first];
    }
    for (int j = 0; j < 4; ++j)
      round_keys[i * 4 + j] = round_keys[(i - 4) * 4 + j] ^ t[j];
  }
}

static void aes128_encrypt_block(const uint8_t round_keys[176],
                                 const uint8_t in[16], uint8_t out[16]) {
  uint8_t s[16];
  for (int i = 0; i < 16; ++i) s[i] = in[i] ^ round_keys[i];
  for (int round = 1; round <= 10; ++round) {
    uint8_t t[16];
    for (int i = 0; i < 16; ++i) t[i] = g_sbox[s[i]];
    /* ShiftRows (column-major state). */
    s[0] = t[0];  s[1] = t[5];  s[2] = t[10]; s[3] = t[15];
    s[4] = t[4];  s[5] = t[9];  s[6] = t[14]; s[7] = t[3];
    s[8] = t[8];  s[9] = t[13]; s[10] = t[2]; s[11] = t[7];
    s[12] = t[12]; s[13] = t[1]; s[14] = t[6]; s[15] = t[11];
    if (round != 10) {
      for (int c = 0; c < 4; ++c) {
        uint8_t *col = s + c * 4;
        uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
        uint8_t x = a0 ^ a1 ^ a2 ^ a3;
        col[0] ^= (uint8_t)(x ^ xtime((uint8_t)(a0 ^ a1)));
        col[1] ^= (uint8_t)(x ^ xtime((uint8_t)(a1 ^ a2)));
        col[2] ^= (uint8_t)(x ^ xtime((uint8_t)(a2 ^ a3)));
        col[3] ^= (uint8_t)(x ^ xtime((uint8_t)(a3 ^ a0)));
      }
    }
    for (int i = 0; i < 16; ++i) s[i] ^= round_keys[round * 16 + i];
  }
  memcpy(out, s, 16);
}

static void aes128_decrypt_block(const uint8_t round_keys[176],
                                 const uint8_t in[16], uint8_t out[16]) {
  uint8_t s[16];
  for (int i = 0; i < 16; ++i) s[i] = in[i] ^ round_keys[160 + i];
  for (int round = 9; round >= 0; --round) {
    uint8_t t[16];
    /* InvShiftRows. */
    t[0] = s[0];  t[1] = s[13]; t[2] = s[10]; t[3] = s[7];
    t[4] = s[4];  t[5] = s[1];  t[6] = s[14]; t[7] = s[11];
    t[8] = s[8];  t[9] = s[5];  t[10] = s[2]; t[11] = s[15];
    t[12] = s[12]; t[13] = s[9]; t[14] = s[6]; t[15] = s[3];
    /* InvSubBytes + AddRoundKey. */
    for (int i = 0; i < 16; ++i)
      s[i] = (uint8_t)(g_inv_sbox[t[i]] ^ round_keys[round * 16 + i]);
    if (round != 0) {
      /* InvMixColumns. */
      for (int c = 0; c < 4; ++c) {
        uint8_t *col = s + c * 4;
        uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
        col[0] = (uint8_t)(gf_mul(a0, 14) ^ gf_mul(a1, 11) ^
                           gf_mul(a2, 13) ^ gf_mul(a3, 9));
        col[1] = (uint8_t)(gf_mul(a0, 9) ^ gf_mul(a1, 14) ^
                           gf_mul(a2, 11) ^ gf_mul(a3, 13));
        col[2] = (uint8_t)(gf_mul(a0, 13) ^ gf_mul(a1, 9) ^
                           gf_mul(a2, 14) ^ gf_mul(a3, 11));
        col[3] = (uint8_t)(gf_mul(a0, 11) ^ gf_mul(a1, 13) ^
                           gf_mul(a2, 9) ^ gf_mul(a3, 14));
      }
    }
  }
  memcpy(out, s, 16);
}

/* ---------------- AES-XTS ---------------- */

static void xts_mul_alpha(uint8_t tweak[16]) {
  uint8_t carry = 0;
  for (int i = 0; i < 16; ++i) {
    uint8_t v = tweak[i];
    tweak[i] = (uint8_t)((v << 1) | carry);
    carry = (uint8_t)(v >> 7);
  }
  if (carry) tweak[0] ^= 0x87u;
}

void sm_aes128_xts_crypt(const uint8_t tweak_key[16],
                         const uint8_t data_key[16], uint64_t tweak,
                         uint8_t *buf, size_t len, bool encrypt) {
  if ((len & 15u) != 0) return;
  uint8_t tweak_rk[176], data_rk[176];
  aes128_expand(tweak_key, tweak_rk);
  aes128_expand(data_key, data_rk);
  uint8_t t[16];
  memset(t, 0, sizeof(t));
  memcpy(t, &tweak, sizeof(tweak));
  aes128_encrypt_block(tweak_rk, t, t);
  for (size_t off = 0; off < len; off += 16) {
    uint8_t block[16];
    for (int i = 0; i < 16; ++i) block[i] = buf[off + i] ^ t[i];
    uint8_t out[16];
    if (encrypt)
      aes128_encrypt_block(data_rk, block, out);
    else
      aes128_decrypt_block(data_rk, block, out);
    for (int i = 0; i < 16; ++i) buf[off + i] = out[i] ^ t[i];
    xts_mul_alpha(t);
  }
}

/* ---------------- PS5 outer PFS keys ---------------- */

bool sm_pfs_derive_outer_xts_keys(const uint8_t content_id[48],
                                  const uint8_t seed[16],
                                  uint8_t tweak_key[16],
                                  uint8_t data_key[16]) {
  uint8_t index_be[4] = {0, 0, 0, 1};
  uint8_t index_hash[32], content_hash[32], ladder[96], ekpfs[32], base[32];
  sha3_256(index_be, sizeof(index_be), index_hash);
  sha3_256(content_id, 48, content_hash);
  memcpy(ladder, index_hash, 32);
  memcpy(ladder + 32, content_hash, 32);
  memset(ladder + 64, '0', 32);
  sha3_256(ladder, sizeof(ladder), ekpfs);
  hmac_sha256(ekpfs, sizeof(ekpfs), seed, 16, NULL, 0, base);
  uint8_t message[20];
  message[0] = 1;
  message[1] = 0;
  message[2] = 0;
  message[3] = 0;
  memcpy(message + 4, seed, 16);
  uint8_t material[32];
  hmac_sha256(base, sizeof(base), message, sizeof(message), NULL, 0,
              material);
  memcpy(tweak_key, material, 16);
  memcpy(data_key, material + 16, 16);
  return true;
}
