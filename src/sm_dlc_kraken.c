#include "sm_dlc_kraken.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

enum { KR_OK = 0, KR_MALFORMED = -1, KR_UNSUPPORTED = -2 };

#define CHUNK_MAX 0x20000u
#define SEED_SIZE 8u
#define CHUNK0_SUB_LIT 0x01u
#define CHUNK0_NEW_LZ 0x02u
#define CHUNK1_SUB_LIT 0x10u
#define CHUNK1_NEW_LZ 0x20u
#define CHUNK1_RESTART 0x40u

static const uint32_t CODE_PREFIX_ORG[12] = {
    0x0, 0x0, 0x2, 0x6, 0xE, 0x1E, 0x3E, 0x7E, 0xFE, 0x1FE, 0x2FE, 0x3FE};

static uint32_t shl32(uint32_t v, int n) {
  return (n >= 0 && n < 32) ? (uint32_t)(v << n) : 0;
}
static uint32_t shr32(uint32_t v, int n) {
  return (n >= 0 && n < 32) ? (uint32_t)(v >> n) : 0;
}
static uint32_t rotl32(uint32_t v, int n) {
  n &= 31;
  return n ? (uint32_t)((v << n) | (v >> (32 - n))) : v;
}
static uint32_t bsr32(uint32_t x) {
  return x ? 31u - (uint32_t)__builtin_clz(x) : 0u;
}
static uint32_t bsf32(uint32_t x) {
  return x ? (uint32_t)__builtin_ctz(x) : 0u;
}
static uint32_t clz32(uint32_t x) {
  return x ? (uint32_t)__builtin_clz(x) : 31u;
}
static uint32_t bswap32(uint32_t x) {
  return ((x & 0x000000FFu) << 24) | ((x & 0x0000FF00u) << 8) |
         ((x & 0x00FF0000u) >> 8) | ((x & 0xFF000000u) >> 24);
}
static uint64_t bswap64(uint64_t x) {
  return ((uint64_t)bswap32((uint32_t)x) << 32) | bswap32((uint32_t)(x >> 32));
}

static uint8_t at_byte(const uint8_t *b, size_t len, size_t i) {
  return i < len ? b[i] : 0;
}
static uint32_t read_le32(const uint8_t *b, size_t len, size_t off) {
  uint32_t r = 0;
  for (int i = 0; i < 4; ++i) r |= (uint32_t)at_byte(b, len, off + i) << (8 * i);
  return r;
}
static uint64_t read_le64(const uint8_t *b, size_t len, size_t off) {
  uint64_t r = 0;
  for (int i = 0; i < 8; ++i) r |= (uint64_t)at_byte(b, len, off + i) << (8 * i);
  return r;
}
static void write_le32(uint8_t *b, size_t len, size_t off, uint32_t v) {
  for (int i = 0; i < 4; ++i)
    if (off + i < len) b[off + i] = (uint8_t)(v >> (8 * i));
}
static void write_le64(uint8_t *b, size_t len, size_t off, uint64_t v) {
  for (int i = 0; i < 8; ++i)
    if (off + i < len) b[off + i] = (uint8_t)(v >> (8 * i));
}

typedef struct {
  const uint8_t *b;
  size_t len;
  size_t p;
  size_t bound;
  uint32_t bits;
  int bit_pos;
  bool bwd;
} BitReader;

static void br_refill_f(BitReader *r) {
  while (r->bit_pos > 0) {
    uint32_t byte = r->p < r->bound ? (uint32_t)at_byte(r->b, r->len, r->p) : 0;
    r->bits |= shl32(byte, r->bit_pos);
    r->bit_pos -= 8;
    r->p++;
  }
}
static void br_refill_b(BitReader *r) {
  while (r->bit_pos > 0) {
    if (r->p == 0) r->p = (size_t)-1;
    else r->p--;
    uint32_t byte = (r->p < r->len && r->p >= r->bound)
                        ? (uint32_t)r->b[r->p]
                        : 0;
    r->bits |= shl32(byte, r->bit_pos);
    r->bit_pos -= 8;
  }
}
static BitReader br_forward(const uint8_t *b, size_t len, size_t start, size_t end) {
  BitReader r = {b, len, start, end, 0, 24, false};
  br_refill_f(&r);
  return r;
}
static BitReader br_backward(const uint8_t *b, size_t len, size_t low, size_t high) {
  BitReader r = {b, len, high, low, 0, 24, true};
  br_refill_b(&r);
  return r;
}
static void br_refill(BitReader *r) {
  if (r->bwd) br_refill_b(r);
  else br_refill_f(r);
}
static uint32_t br_read_bit_no_refill(BitReader *r) {
  uint32_t v = r->bits >> 31;
  r->bits <<= 1;
  r->bit_pos += 1;
  return v;
}
static uint32_t br_read_bit(BitReader *r) {
  br_refill(r);
  return br_read_bit_no_refill(r);
}
static uint32_t br_read_bits_no_refill(BitReader *r, uint32_t n) {
  uint32_t v = shr32(r->bits, 32 - (int)n);
  r->bits = shl32(r->bits, (int)n);
  r->bit_pos += (int)n;
  return v;
}
static uint32_t br_read_bits_no_refill_zero(BitReader *r, uint32_t n) {
  uint32_t v = shr32(r->bits >> 1, 31 - (int)n);
  r->bits = shl32(r->bits, (int)n);
  r->bit_pos += (int)n;
  return v;
}
static int32_t br_read_fluff(BitReader *r, int32_t num_symbols) {
  if (num_symbols == 256) return 0;
  int32_t mn = (257 - num_symbols) < num_symbols ? (257 - num_symbols)
                                                 : num_symbols;
  int32_t x = mn * 2;
  uint32_t y = bsr32((uint32_t)(x - 1)) + 1;
  uint32_t v = shr32(r->bits, 32 - (int)y);
  uint32_t z = (1u << y) - (uint32_t)x;
  if ((v >> 1) >= z) {
    r->bits = shl32(r->bits, (int)y);
    r->bit_pos += (int)y;
    return (int32_t)(v - z);
  }
  r->bits = shl32(r->bits, (int)y - 1);
  r->bit_pos += (int)y - 1;
  return (int32_t)(v >> 1);
}
static uint32_t br_read_more_than_24(BitReader *r, uint32_t n) {
  uint32_t rv;
  if (n <= 24) {
    rv = br_read_bits_no_refill_zero(r, n);
  } else {
    uint32_t hi = br_read_bits_no_refill(r, 24) << (n - 24);
    br_refill(r);
    rv = hi + br_read_bits_no_refill(r, n - 24);
  }
  br_refill(r);
  return rv;
}
static uint32_t br_read_distance(BitReader *r, uint8_t v) {
  uint32_t vv = v;
  uint32_t rv;
  if (vv < 0xF0) {
    int n = (int)(vv >> 4) + 4;
    uint32_t w = rotl32(r->bits | 1u, n);
    r->bit_pos += n;
    uint32_t m = (2u << n) - 1u;
    r->bits = w & ~m;
    rv = ((w & m) << 4) + (vv & 0xFu) - 248u;
  } else {
    int n = (int)(vv - 0xF0u + 4u);
    uint32_t w = rotl32(r->bits | 1u, n);
    r->bit_pos += n;
    uint32_t m = (2u << n) - 1u;
    r->bits = w & ~m;
    rv = 8322816u + ((w & m) << 12);
    br_refill(r);
    rv += r->bits >> 20;
    r->bit_pos += 12;
    r->bits <<= 12;
  }
  br_refill(r);
  return rv;
}
static bool br_read_length(BitReader *r, uint32_t *v) {
  int n = 31 - (int)bsr32(r->bits);
  if (n > 12) return false;
  r->bit_pos += n;
  r->bits = shl32(r->bits, n);
  br_refill(r);
  n += 7;
  r->bit_pos += n;
  *v = shr32(r->bits, 32 - n) - 64u;
  r->bits = shl32(r->bits, n);
  br_refill(r);
  return true;
}

typedef struct {
  size_t p;
  size_t p_end;
  int bit_pos;
} BitReader2;

static const uint32_t RICE_VAL[256] = {
    0x80000000u, 0x00000007u, 0x10000006u, 0x00000006u, 0x20000005u, 0x00000105u, 0x10000005u, 0x00000005u,
    0x30000004u, 0x00000204u, 0x10000104u, 0x00000104u, 0x20000004u, 0x00010004u, 0x10000004u, 0x00000004u,
    0x40000003u, 0x00000303u, 0x10000203u, 0x00000203u, 0x20000103u, 0x00010103u, 0x10000103u, 0x00000103u,
    0x30000003u, 0x00020003u, 0x10010003u, 0x00010003u, 0x20000003u, 0x01000003u, 0x10000003u, 0x00000003u,
    0x50000002u, 0x00000402u, 0x10000302u, 0x00000302u, 0x20000202u, 0x00010202u, 0x10000202u, 0x00000202u,
    0x30000102u, 0x00020102u, 0x10010102u, 0x00010102u, 0x20000102u, 0x01000102u, 0x10000102u, 0x00000102u,
    0x40000002u, 0x00030002u, 0x10020002u, 0x00020002u, 0x20010002u, 0x01010002u, 0x10010002u, 0x00010002u,
    0x30000002u, 0x02000002u, 0x11000002u, 0x01000002u, 0x20000002u, 0x00000012u, 0x10000002u, 0x00000002u,
    0x60000001u, 0x00000501u, 0x10000401u, 0x00000401u, 0x20000301u, 0x00010301u, 0x10000301u, 0x00000301u,
    0x30000201u, 0x00020201u, 0x10010201u, 0x00010201u, 0x20000201u, 0x01000201u, 0x10000201u, 0x00000201u,
    0x40000101u, 0x00030101u, 0x10020101u, 0x00020101u, 0x20010101u, 0x01010101u, 0x10010101u, 0x00010101u,
    0x30000101u, 0x02000101u, 0x11000101u, 0x01000101u, 0x20000101u, 0x00000111u, 0x10000101u, 0x00000101u,
    0x50000001u, 0x00040001u, 0x10030001u, 0x00030001u, 0x20020001u, 0x01020001u, 0x10020001u, 0x00020001u,
    0x30010001u, 0x02010001u, 0x11010001u, 0x01010001u, 0x20010001u, 0x00010011u, 0x10010001u, 0x00010001u,
    0x40000001u, 0x03000001u, 0x12000001u, 0x02000001u, 0x21000001u, 0x01000011u, 0x11000001u, 0x01000001u,
    0x30000001u, 0x00000021u, 0x10000011u, 0x00000011u, 0x20000001u, 0x00001001u, 0x10000001u, 0x00000001u,
    0x70000000u, 0x00000600u, 0x10000500u, 0x00000500u, 0x20000400u, 0x00010400u, 0x10000400u, 0x00000400u,
    0x30000300u, 0x00020300u, 0x10010300u, 0x00010300u, 0x20000300u, 0x01000300u, 0x10000300u, 0x00000300u,
    0x40000200u, 0x00030200u, 0x10020200u, 0x00020200u, 0x20010200u, 0x01010200u, 0x10010200u, 0x00010200u,
    0x30000200u, 0x02000200u, 0x11000200u, 0x01000200u, 0x20000200u, 0x00000210u, 0x10000200u, 0x00000200u,
    0x50000100u, 0x00040100u, 0x10030100u, 0x00030100u, 0x20020100u, 0x01020100u, 0x10020100u, 0x00020100u,
    0x30010100u, 0x02010100u, 0x11010100u, 0x01010100u, 0x20010100u, 0x00010110u, 0x10010100u, 0x00010100u,
    0x40000100u, 0x03000100u, 0x12000100u, 0x02000100u, 0x21000100u, 0x01000110u, 0x11000100u, 0x01000100u,
    0x30000100u, 0x00000120u, 0x10000110u, 0x00000110u, 0x20000100u, 0x00001100u, 0x10000100u, 0x00000100u,
    0x60000000u, 0x00050000u, 0x10040000u, 0x00040000u, 0x20030000u, 0x01030000u, 0x10030000u, 0x00030000u,
    0x30020000u, 0x02020000u, 0x11020000u, 0x01020000u, 0x20020000u, 0x00020010u, 0x10020000u, 0x00020000u,
    0x40010000u, 0x03010000u, 0x12010000u, 0x02010000u, 0x21010000u, 0x01010010u, 0x11010000u, 0x01010000u,
    0x30010000u, 0x00010020u, 0x10010010u, 0x00010010u, 0x20010000u, 0x00011000u, 0x10010000u, 0x00010000u,
    0x50000000u, 0x04000000u, 0x13000000u, 0x03000000u, 0x22000000u, 0x02000010u, 0x12000000u, 0x02000000u,
    0x31000000u, 0x01000020u, 0x11000010u, 0x01000010u, 0x21000000u, 0x01001000u, 0x11000000u, 0x01000000u,
    0x40000000u, 0x00000030u, 0x10000020u, 0x00000020u, 0x20000010u, 0x00001010u, 0x10000010u, 0x00000010u,
    0x30000000u, 0x00002000u, 0x10001000u, 0x00001000u, 0x20000000u, 0x00100000u, 0x10000000u, 0x00000000u};

static const uint8_t RICE_LEN[256] = {
    0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4, 1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5,
    1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5, 2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6,
    1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5, 2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6,
    2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6, 3, 4, 4, 5, 4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7,
    1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5, 2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6,
    2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6, 3, 4, 4, 5, 4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7,
    2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6, 3, 4, 4, 5, 4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7,
    3, 4, 4, 5, 4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7, 4, 5, 5, 6, 5, 6, 6, 7, 5, 6, 6, 7, 6, 7, 7, 8};

static bool decode_golomb_rice_lengths(const uint8_t *src, size_t src_len,
                                       uint8_t *dst, size_t dst_len,
                                       size_t size, BitReader2 *br) {
  size_t p = br->p;
  size_t p_end = br->p_end;
  size_t dst_pos = 0;
  if (p >= p_end) return false;
  int32_t count = -br->bit_pos;
  uint32_t v = (uint32_t)at_byte(src, src_len, p) & shr32(255u, br->bit_pos > 0 ? br->bit_pos : 0);
  p++;
  for (;;) {
    if (v == 0) {
      count += 8;
    } else {
      uint32_t x = RICE_VAL[v];
      write_le32(dst, dst_len, dst_pos, (uint32_t)count + (x & 0x0F0F0F0Fu));
      write_le32(dst, dst_len, dst_pos + 4, (x >> 4) & 0x0F0F0F0Fu);
      dst_pos += RICE_LEN[v];
      if (dst_pos >= size) break;
      count = (int32_t)(x >> 28);
    }
    if (p >= p_end) return false;
    v = at_byte(src, src_len, p);
    p++;
  }
  if (dst_pos > size) {
    for (size_t i = 0; i < dst_pos - size; ++i) v &= v - 1u;
  }
  int bitpos = 0;
  if ((v & 1u) == 0) {
    p--;
    bitpos = 8 - (int)bsf32(v);
  }
  br->p = p;
  br->bit_pos = bitpos;
  return true;
}

static bool decode_golomb_rice_bits(const uint8_t *src, size_t src_len,
                                    uint8_t *dst, size_t dst_len, size_t size,
                                    int bitcount, BitReader2 *br) {
  if (bitcount == 0) return true;
  size_t dst_pos = 0;
  size_t p = br->p;
  int bitpos = br->bit_pos;
  size_t bits_required = (size_t)(bitpos > 0 ? bitpos : 0) + (size_t)bitcount * size;
  size_t bytes_required = (bits_required + 7) / 8;
  if (br->p_end < p || bytes_required > br->p_end - p) return false;
  br->p = p + (bits_required >> 3);
  br->bit_pos = (int)(bits_required & 7);
  uint64_t bak = read_le64(dst, dst_len, size);
  while (dst_pos < size) {
    uint64_t cur = read_le64(dst, dst_len, dst_pos);
    uint64_t spread;
    if (bitcount == 1) {
      uint32_t w = bswap32(read_le32(src, src_len, p));
      uint64_t bits = (uint64_t)(uint8_t)shr32(w, 24 - bitpos);
      p++;
      bits = (bits | (bits << 28)) & 0xF0000000Full;
      bits = (bits | (bits << 14)) & 0x3000300030003ull;
      bits = (bits | (bits << 7)) & 0x0101010101010101ull;
      spread = cur * 2u + bswap64(bits);
    } else if (bitcount == 2) {
      uint32_t w = bswap32(read_le32(src, src_len, p));
      uint64_t bits = (uint64_t)(uint16_t)shr32(w, 16 - bitpos);
      p += 2;
      bits = (bits | (bits << 24)) & 0xFF000000FFull;
      bits = (bits | (bits << 12)) & 0xF000F000F000Full;
      bits = (bits | (bits << 6)) & 0x0303030303030303ull;
      spread = cur * 4u + bswap64(bits);
    } else {
      uint32_t w = bswap32(read_le32(src, src_len, p));
      uint64_t bits = (uint64_t)(shr32(w, 8 - bitpos) & 0xFFFFFFu);
      p += 3;
      bits = (bits | (bits << 20)) & 0xFFF00000FFFull;
      bits = (bits | (bits << 10)) & 0x3F003F003F003Full;
      bits = (bits | (bits << 5)) & 0x0707070707070707ull;
      spread = cur * 8u + bswap64(bits);
    }
    write_le64(dst, dst_len, dst_pos, spread);
    dst_pos += 8;
  }
  write_le64(dst, dst_len, size, bak);
  return true;
}

static bool decode_bytes_core(const uint8_t *src, size_t src_len, uint8_t *out,
                              size_t out_len, size_t out_off, size_t out_end,
                              size_t src_off, size_t src_end0,
                              size_t src_mid_org, const uint8_t *bits2len,
                              const uint8_t *bits2sym) {
  if (out_end > out_len || out_off > out_end) return false;
  size_t src_i = src_off;
  uint32_t src_bits = 0;
  int src_bitpos = 0;
  size_t src_mid = src_mid_org;
  uint32_t src_mid_bits = 0;
  int src_mid_bitpos = 0;
  size_t src_end = src_end0;
  uint32_t src_end_bits = 0;
  int src_end_bitpos = 0;
  size_t dst = out_off;
  if (src_i > src_mid || src_mid > src_end || src_end > src_len) return false;
  while (dst < out_end) {
    int bp = src_bitpos & 31;
    if (src_mid - src_i <= 1) {
      if (src_mid - src_i == 1)
        src_bits |= shl32(at_byte(src, src_len, src_i), bp);
    } else {
      uint32_t vv = (uint32_t)at_byte(src, src_len, src_i) |
                    ((uint32_t)at_byte(src, src_len, src_i + 1) << 8);
      src_bits |= shl32(vv, bp);
    }
    size_t k = src_bits & 0x7FFu;
    int n = bits2len[k];
    src_bitpos -= n;
    src_bits = shr32(src_bits, n);
    out[dst] = bits2sym[k];
    dst++;
    src_i += (size_t)((7 - src_bitpos) >> 3);
    src_bitpos &= 7;
    if (dst < out_end) {
      int ebp = src_end_bitpos & 31;
      int mbp = src_mid_bitpos & 31;
      if (src_end - src_mid <= 1) {
        if (src_end - src_mid == 1) {
          uint32_t byte = at_byte(src, src_len, src_mid);
          src_end_bits |= shl32(byte, ebp);
          src_mid_bits |= shl32(byte, mbp);
        }
      } else {
        uint32_t vv = (uint32_t)at_byte(src, src_len, src_end - 2) |
                      ((uint32_t)at_byte(src, src_len, src_end - 1) << 8);
        uint32_t swapped = ((vv >> 8) | (vv << 8)) & 0xFFFFu;
        src_end_bits |= shl32(swapped, ebp);
        uint32_t mv = (uint32_t)at_byte(src, src_len, src_mid) |
                      ((uint32_t)at_byte(src, src_len, src_mid + 1) << 8);
        src_mid_bits |= shl32(mv, mbp);
      }
      k = src_end_bits & 0x7FFu;
      n = bits2len[k];
      out[dst] = bits2sym[k];
      dst++;
      src_end_bitpos -= n;
      src_end_bits = shr32(src_end_bits, n);
      src_end -= (size_t)((7 - src_end_bitpos) >> 3);
      src_end_bitpos &= 7;
      if (dst < out_end) {
        k = src_mid_bits & 0x7FFu;
        n = bits2len[k];
        out[dst] = bits2sym[k];
        dst++;
        src_mid_bitpos -= n;
        src_mid_bits = shr32(src_mid_bits, n);
        src_mid += (size_t)((7 - src_mid_bitpos) >> 3);
        src_mid_bitpos &= 7;
      }
    }
    if (src_i > src_mid || src_mid > src_end) return false;
  }
  return src_i == src_mid_org && src_end == src_mid;
}

static int huff_make_lut(const uint32_t prefix_cur[12], uint8_t *bits2len,
                         uint8_t *bits2sym, const uint8_t *syms) {
  size_t currslot = 0;
  for (int i = 1; i < 11; ++i) {
    size_t start = CODE_PREFIX_ORG[i];
    size_t count = prefix_cur[i] - CODE_PREFIX_ORG[i];
    if (count != 0) {
      size_t stepsize = (size_t)1 << (11 - i);
      size_t num_to_set = count << (11 - i);
      if (currslot + num_to_set > 2048) return 0;
      memset(bits2len + currslot, (uint8_t)i, num_to_set);
      size_t p = currslot;
      for (size_t j = 0; j < count; ++j) {
        memset(bits2sym + p, syms[start + j], stepsize);
        p += stepsize;
      }
      currslot += num_to_set;
    }
  }
  size_t num_to_set = prefix_cur[11] - CODE_PREFIX_ORG[11];
  if (num_to_set != 0) {
    if (currslot + num_to_set > 2048) return 0;
    size_t start = CODE_PREFIX_ORG[11];
    memset(bits2len + currslot, 11, num_to_set);
    memcpy(bits2sym + currslot, syms + start, num_to_set);
    currslot += num_to_set;
  }
  return currslot == 2048;
}

static uint32_t reverse11(uint32_t v) {
  uint32_t r = 0;
  for (int i = 0; i < 11; ++i) {
    r = (r << 1) | (v & 1u);
    v >>= 1;
  }
  return r;
}

static int huff_read_code_lengths_old(BitReader *bits, uint8_t *syms,
                                      uint32_t *code_prefix) {
  if (br_read_bit_no_refill(bits) != 0) {
    int32_t sym = 0;
    int32_t num_symbols = 0;
    int32_t avg = 32;
    int32_t forced = (int32_t)br_read_bits_no_refill(bits, 2);
    uint32_t thres = 1u << (31 - (20u >> forced));
    bool skip = br_read_bit(bits) != 0;
    for (;;) {
      if (!skip) {
        if ((bits->bits & 0xFF000000u) == 0) return -1;
        sym += (int32_t)br_read_bits_no_refill(
                   bits, (uint32_t)(2 * (clz32(bits->bits) + 1u))) -
               2 + 1;
        if (sym >= 256) break;
      }
      skip = false;
      br_refill(bits);
      if ((bits->bits & 0xFF000000u) == 0) return -1;
      int32_t n = (int32_t)br_read_bits_no_refill(
                      bits, (uint32_t)(2 * (clz32(bits->bits) + 1u))) -
                  2 + 1;
      if (sym + n > 256) return -1;
      br_refill(bits);
      num_symbols += n;
      while (n != 0) {
        n--;
        if (bits->bits < thres) return -1;
        uint32_t lz = clz32(bits->bits);
        int32_t v = (int32_t)br_read_bits_no_refill(
            bits, lz + (uint32_t)forced + 1u);
        int32_t vv = v + (((int32_t)lz - 1) << forced);
        int32_t codelen = (-(vv & 1) ^ (vv >> 1)) + ((avg + 2) >> 2);
        if (codelen < 1 || codelen > 11) return -1;
        avg = codelen + ((3 * avg + 2) >> 2);
        br_refill(bits);
        uint32_t cp = code_prefix[codelen];
        code_prefix[codelen] = cp + 1;
        if (cp >= 1280) return -1;
        syms[cp] = (uint8_t)sym;
        sym++;
      }
      if (sym == 256) break;
    }
    return (sym == 256 && num_symbols >= 2) ? num_symbols : -1;
  }
  int32_t num_symbols = (int32_t)br_read_bits_no_refill(bits, 8);
  if (num_symbols == 0) return -1;
  if (num_symbols == 1) {
    syms[0] = (uint8_t)br_read_bits_no_refill(bits, 8);
  } else {
    uint32_t codelen_bits = br_read_bits_no_refill(bits, 3);
    if (codelen_bits > 4) return -1;
    for (int32_t i = 0; i < num_symbols; ++i) {
      br_refill(bits);
      uint32_t sym = br_read_bits_no_refill(bits, 8);
      uint32_t codelen = br_read_bits_no_refill_zero(bits, codelen_bits) + 1;
      if (codelen > 11) return -1;
      uint32_t cp = code_prefix[codelen];
      code_prefix[codelen] = cp + 1;
      if (cp >= 1280) return -1;
      syms[cp] = (uint8_t)sym;
    }
  }
  return num_symbols;
}

static int huff_convert_to_ranges(int32_t range[128][2], int32_t num_symbols,
                                  int32_t p, const uint8_t *symlen,
                                  size_t start, BitReader *bits) {
  int32_t num_ranges = p >> 1;
  int32_t sym_idx = 0;
  size_t off = start;
  if (p & 1) {
    br_refill(bits);
    int32_t v = symlen[off];
    off++;
    if (v >= 8) return -1;
    uint32_t n = (uint32_t)(v + 1);
    sym_idx = (int32_t)(br_read_bits_no_refill(bits, n) + (1u << n) - 1u);
  }
  if (num_ranges >= 128) return -1;
  int32_t syms_used = 0;
  for (int32_t i = 0; i < num_ranges; ++i) {
    br_refill(bits);
    uint32_t v = symlen[off];
    if (v >= 9) return -1;
    int32_t num = (int32_t)(br_read_bits_no_refill_zero(bits, v) + (1u << v));
    uint32_t v2 = symlen[off + 1];
    if (v2 >= 8) return -1;
    int32_t space = (int32_t)(br_read_bits_no_refill(bits, v2 + 1) +
                              (1u << (v2 + 1)) - 1u);
    range[i][0] = sym_idx;
    range[i][1] = num;
    syms_used += num;
    sym_idx += num + space;
    off += 2;
  }
  if (sym_idx >= 256 || syms_used >= num_symbols ||
      sym_idx + num_symbols - syms_used > 256)
    return -1;
  range[num_ranges][0] = sym_idx;
  range[num_ranges][1] = num_symbols - syms_used;
  return num_ranges + 1;
}

static int huff_read_code_lengths_new(BitReader *bits, uint8_t *syms,
                                      uint32_t *code_prefix) {
  int32_t forced_bits = (int32_t)br_read_bits_no_refill(bits, 2);
  int32_t num_symbols = (int32_t)br_read_bits_no_refill(bits, 8) + 1;
  int32_t fluff = br_read_fluff(bits, num_symbols);
  uint8_t code_len[1024];
  memset(code_len, 0, sizeof(code_len));
  int adj = (24 - bits->bit_pos + 7) >> 3;
  BitReader2 br2 = {bits->p - (size_t)adj, bits->bound, (bits->bit_pos - 24) & 7};
  if (!decode_golomb_rice_lengths(bits->b, bits->len, code_len,
                                  sizeof(code_len), (size_t)(num_symbols + fluff),
                                  &br2))
    return -1;
  if (!decode_golomb_rice_bits(bits->b, bits->len, code_len, sizeof(code_len),
                               (size_t)num_symbols, forced_bits, &br2))
    return -1;
  bits->bit_pos = 24;
  bits->p = br2.p;
  bits->bits = 0;
  br_refill(bits);
  bits->bits = shl32(bits->bits, br2.bit_pos);
  bits->bit_pos += br2.bit_pos;

  uint32_t running_sum = 0x1e;
  for (int32_t i = 0; i < num_symbols; ++i) {
    int32_t v = code_len[i];
    v = -(v & 1) ^ (v >> 1);
    int32_t cl = v + (int32_t)(running_sum >> 2) + 1;
    if (cl < 1 || cl > 11) return -1;
    code_len[i] = (uint8_t)cl;
    running_sum = (uint32_t)((int32_t)running_sum + v);
  }
  int32_t ranges[128][2];
  int n_ranges = huff_convert_to_ranges(ranges, num_symbols, fluff, code_len,
                                        (size_t)num_symbols, bits);
  if (n_ranges <= 0) return -1;
  size_t cp = 0;
  for (int i = 0; i < n_ranges; ++i) {
    int32_t sym = ranges[i][0];
    int32_t nn = ranges[i][1];
    while (nn != 0) {
      nn--;
      uint32_t clen = code_len[cp];
      cp++;
      uint32_t slot = code_prefix[clen];
      code_prefix[clen] = slot + 1;
      if (slot >= 1280) return -1;
      syms[slot] = (uint8_t)sym;
      sym++;
    }
  }
  return num_symbols;
}

static bool decode_huff(const uint8_t *src, size_t src_len, uint8_t *output,
                        size_t out_len, uint32_t type_div) {
  uint32_t prefix[12];
  memcpy(prefix, CODE_PREFIX_ORG, sizeof(prefix));
  uint8_t syms[1280];
  memset(syms, 0, sizeof(syms));
  BitReader bits = br_forward(src, src_len, 0, src_len);
  int num_syms;
  if (br_read_bit_no_refill(&bits) == 0) {
    num_syms = huff_read_code_lengths_old(&bits, syms, prefix);
  } else if (br_read_bit_no_refill(&bits) == 0) {
    num_syms = huff_read_code_lengths_new(&bits, syms, prefix);
  } else {
    return false;
  }
  if (num_syms < 1) return false;
  int adj = (24 - bits.bit_pos) / 8;
  size_t sp = (size_t)((int64_t)bits.p - adj);
  if (num_syms == 1) {
    memset(output, syms[0], out_len);
    return true;
  }
  uint8_t lut_len[2064], lut_sym[2064];
  memset(lut_len, 0, sizeof(lut_len));
  memset(lut_sym, 0, sizeof(lut_sym));
  if (!huff_make_lut(prefix, lut_len, lut_sym, syms)) return false;
  uint8_t rev_len[2064], rev_sym[2064];
  for (uint32_t i = 0; i < 2048; ++i) {
    uint32_t ri = reverse11(i);
    rev_len[i] = lut_len[ri];
    rev_sym[i] = lut_sym[ri];
  }
  if (type_div == 1) {
    if (sp + 3 > src_len) return false;
    size_t split_mid = (size_t)src[sp] | ((size_t)src[sp + 1] << 8);
    sp += 2;
    return decode_bytes_core(src, src_len, output, out_len, 0, out_len, sp,
                             src_len, sp + split_mid, rev_len, rev_sym);
  }
  if (sp + 6 > src_len) return false;
  size_t half = (out_len + 1) >> 1;
  size_t split_mid = (size_t)src[sp] | ((size_t)src[sp + 1] << 8) |
                     ((size_t)src[sp + 2] << 16);
  sp += 3;
  if (split_mid > src_len - sp) return false;
  size_t src_mid = sp + split_mid;
  size_t split_left = (size_t)src[sp] | ((size_t)src[sp + 1] << 8);
  sp += 2;
  if (src_mid < sp || src_mid - sp < split_left + 2 || src_len - src_mid < 3)
    return false;
  size_t split_right = (size_t)src[src_mid] | ((size_t)src[src_mid + 1] << 8);
  if (src_len - (src_mid + 2) < split_right + 2) return false;
  return decode_bytes_core(src, src_len, output, out_len, 0, half, sp, src_mid,
                           sp + split_left, rev_len, rev_sym) &&
         decode_bytes_core(src, src_len, output, out_len, half, out_len,
                           src_mid + 2, src_len, src_mid + 2 + split_right,
                           rev_len, rev_sym);
}

static int decode_bytes(const uint8_t *src, size_t src_len, size_t output_cap,
                        uint8_t **out, size_t *out_len, size_t *used) {
  if (src_len < 2) return KR_MALFORMED;
  uint32_t chunk_type = ((uint32_t)src[0] >> 4) & 7u;
  if (chunk_type == 0) {
    size_t size;
    size_t sp;
    if (src[0] >= 0x80) {
      size = (((size_t)src[0] << 8) | src[1]) & 0xFFFu;
      sp = 2;
    } else {
      if (src_len < 3) return KR_MALFORMED;
      size = ((size_t)src[0] << 16) | ((size_t)src[1] << 8) | src[2];
      if (size & ~(size_t)0x3FFFF) return KR_MALFORMED;
      sp = 3;
    }
    if (size > output_cap || src_len - sp < size) return KR_MALFORMED;
    uint8_t *buf = malloc(size ? size : 1);
    if (!buf) return KR_MALFORMED;
    memcpy(buf, src + sp, size);
    *out = buf;
    *out_len = size;
    *used = sp + size;
    return KR_OK;
  }
  size_t src_size, dst_size, sp;
  if (src[0] >= 0x80) {
    if (src_len < 3) return KR_MALFORMED;
    uint32_t bits = ((uint32_t)src[0] << 16) | ((uint32_t)src[1] << 8) |
                    (uint32_t)src[2];
    src_size = bits & 0x3FFu;
    dst_size = src_size + ((bits >> 10) & 0x3FFu) + 1u;
    sp = 3;
  } else {
    if (src_len < 5) return KR_MALFORMED;
    uint32_t bits = ((uint32_t)src[1] << 24) | ((uint32_t)src[2] << 16) |
                    ((uint32_t)src[3] << 8) | (uint32_t)src[4];
    src_size = bits & 0x3FFFFu;
    dst_size = (((bits >> 18) | ((uint32_t)src[0] << 14)) & 0x3FFFFu) + 1u;
    if (src_size >= dst_size) return KR_MALFORMED;
    sp = 5;
  }
  if (src_len - sp < src_size || dst_size > output_cap) return KR_MALFORMED;
  uint8_t *buf = malloc(dst_size ? dst_size : 1);
  if (!buf) return KR_MALFORMED;
  if (chunk_type == 2 || chunk_type == 4) {
    if (!decode_huff(src + sp, src_size, buf, dst_size, chunk_type >> 1)) {
      free(buf);
      return KR_MALFORMED;
    }
  } else {
    free(buf);
    return KR_UNSUPPORTED;
  }
  *out = buf;
  *out_len = dst_size;
  *used = sp + src_size;
  return KR_OK;
}

typedef struct {
  uint8_t *lit;
  size_t lit_len;
  uint8_t *cmd;
  size_t cmd_len;
  int32_t *offs;
  size_t offs_len;
  int32_t *lens;
  size_t lens_len;
} LzTable;

static void lz_free(LzTable *t) {
  free(t->lit);
  free(t->cmd);
  free(t->offs);
  free(t->lens);
  memset(t, 0, sizeof(*t));
}

static bool unpack_offsets(const uint8_t *src, size_t src_len, size_t bs_begin,
                           size_t bs_end, bool excess_flag, size_t excess_count,
                           const uint8_t *packed_offs, size_t packed_offs_len,
                           int32_t offs_scaling, const uint8_t *packed_extra,
                           size_t packed_extra_len, const uint8_t *packed_len,
                           size_t packed_len_len, int32_t *offs_out,
                           size_t offs_out_len, int32_t *len_out,
                           size_t len_out_len) {
  BitReader a = br_forward(src, src_len, bs_begin, bs_end);
  BitReader b = br_backward(src, src_len, bs_begin, bs_end);
  uint32_t u32_len;
  if (!excess_flag) {
    if (b.bits < 0x2000u) return false;
    int nn = 31 - (int)bsr32(b.bits);
    b.bit_pos += nn;
    b.bits = shl32(b.bits, nn);
    br_refill(&b);
    nn += 1;
    u32_len = shr32(b.bits, 32 - nn) - 1u;
    b.bit_pos += nn;
    b.bits = shl32(b.bits, nn);
    br_refill(&b);
  } else {
    u32_len = 0;
    for (size_t i = 0; i < packed_len_len; ++i)
      if (packed_len[i] == 255) u32_len++;
  }
  if (u32_len > 512) return false;
  if (offs_scaling == 0) {
    size_t i = 0;
    while (i < packed_offs_len) {
      offs_out[i] = -(int32_t)br_read_distance(&a, packed_offs[i]);
      i++;
      if (i >= packed_offs_len) break;
      offs_out[i] = -(int32_t)br_read_distance(&b, packed_offs[i]);
      i++;
    }
  } else {
    size_t i = 0;
    while (i < packed_offs_len) {
      uint32_t cmd = packed_offs[i];
      if ((cmd >> 3) > 26) return false;
      uint32_t off = ((8u + (cmd & 7u)) << (cmd >> 3)) |
                     br_read_more_than_24(&a, cmd >> 3);
      offs_out[i] = (int32_t)(8u - off);
      i++;
      if (i >= packed_offs_len) break;
      uint32_t cmd2 = packed_offs[i];
      if ((cmd2 >> 3) > 26) return false;
      uint32_t off2 = ((8u + (cmd2 & 7u)) << (cmd2 >> 3)) |
                      br_read_more_than_24(&b, cmd2 >> 3);
      offs_out[i] = (int32_t)(8u - off2);
      i++;
    }
    if (offs_scaling != 1) {
      if (packed_extra_len != packed_offs_len) return false;
      for (size_t j = 0; j < offs_out_len; ++j) {
        int32_t e = (int32_t)(int8_t)packed_extra[j];
        offs_out[j] = e - (int32_t)((uint32_t)offs_out[j] * (uint32_t)offs_scaling);
      }
    }
  }
  uint32_t u32s[512];
  if (u32_len > 0) {
    BitReader ra, rb;
    if (excess_flag) {
      ra = br_forward(src, src_len, bs_end, bs_end + excess_count);
      rb = br_backward(src, src_len, bs_end, bs_end + excess_count);
    } else {
      ra = a;
      rb = b;
    }
    size_t i = 0;
    while (i + 1 < u32_len) {
      if (!br_read_length(&ra, &u32s[i]) ||
          !br_read_length(&rb, &u32s[i + 1]))
        return false;
      i += 2;
    }
    if (i < u32_len && !br_read_length(&ra, &u32s[i])) return false;
  }
  size_t u = 0;
  for (size_t i = 0; i < packed_len_len; ++i) {
    uint32_t v = packed_len[i];
    if (v == 255) {
      if (u >= u32_len) return false;
      v = u32s[u] + 255u;
      u++;
    }
    len_out[i] = (int32_t)(v + 3u);
  }
  (void)len_out_len;
  return u == u32_len;
}

static int read_lz_table(const uint8_t *src, size_t src_len, size_t *sp_in,
                         size_t dst_size, LzTable *t) {
  size_t sp = *sp_in;
  size_t src_end = src_len;
  bool excess_flag = false;
  size_t excess_count = 0;
  if (sp < src_end && (src[sp] & 0x80u) != 0) {
    uint8_t flag = src[sp];
    if ((flag & 0xC0u) == 0x80u) {
      sp++;
      excess_flag = true;
      excess_count = flag & 0x3Fu;
      if (excess_count > 0x1F) {
        if (sp >= src_end) return KR_MALFORMED;
        excess_count += (size_t)src[sp] * 0x20u;
        sp++;
      }
      if (src_end < sp + excess_count) return KR_MALFORMED;
      src_end -= excess_count;
    }
  }
  if (sp > src_end) return KR_MALFORMED;
  uint8_t *lit = NULL, *cmd = NULL, *packed_offs = NULL, *packed_extra = NULL,
          *packed_len = NULL;
  size_t lit_len = 0, cmd_len = 0, packed_offs_len = 0, packed_extra_len = 0,
         packed_len_len = 0, used = 0;
  int rc = KR_MALFORMED;
  if (sp > src_end) return KR_MALFORMED;
  rc = decode_bytes(src + sp, src_end - sp, dst_size, &lit, &lit_len, &used);
  if (rc) return rc;
  sp += used;
  rc = decode_bytes(src + sp, src_end - sp, dst_size, &cmd, &cmd_len, &used);
  if (rc) goto out;
  sp += used;
  if (src_end < sp || src_end - sp < 3) goto out;
  int32_t offs_scaling = 0;
  if ((src[sp] & 0x80u) != 0) {
    offs_scaling = (int32_t)src[sp] - 127;
    sp++;
    rc = decode_bytes(src + sp, src_end - sp, cmd_len, &packed_offs,
                      &packed_offs_len, &used);
    if (rc) goto out;
    sp += used;
    if (offs_scaling != 1) {
      rc = decode_bytes(src + sp, src_end - sp, packed_offs_len, &packed_extra,
                        &packed_extra_len, &used);
      if (rc) goto out;
      sp += used;
      if (packed_extra_len != packed_offs_len) goto out;
    }
  } else {
    rc = decode_bytes(src + sp, src_end - sp, cmd_len, &packed_offs,
                      &packed_offs_len, &used);
    if (rc) goto out;
    sp += used;
  }
  rc = decode_bytes(src + sp, src_end - sp, dst_size >> 2, &packed_len,
                    &packed_len_len, &used);
  if (rc) goto out;
  sp += used;
  t->lit = lit;
  t->lit_len = lit_len;
  lit = NULL;
  t->cmd = cmd;
  t->cmd_len = cmd_len;
  cmd = NULL;
  t->offs = calloc(packed_offs_len ? packed_offs_len : 1, sizeof(int32_t));
  t->lens = calloc(packed_len_len ? packed_len_len : 1, sizeof(int32_t));
  if (!t->offs || !t->lens) goto out;
  t->offs_len = packed_offs_len;
  t->lens_len = packed_len_len;
  if (!unpack_offsets(src, src_len, sp, src_end, excess_flag, excess_count,
                      packed_offs, packed_offs_len, offs_scaling, packed_extra,
                      packed_extra_len, packed_len, packed_len_len, t->offs,
                      t->offs_len, t->lens, t->lens_len))
    goto out;
  *sp_in = sp;
  rc = KR_OK;
out:
  free(lit);
  free(cmd);
  free(packed_offs);
  free(packed_extra);
  free(packed_len);
  if (rc != KR_OK) lz_free(t);
  return rc;
}

static void copy_match(uint8_t *dst, size_t from, size_t to, size_t len) {
  for (size_t c = 0; c < len; ++c) dst[to + c] = dst[from + c];
}

static bool process_type1(const LzTable *t, uint8_t *dst, size_t dst_len,
                          size_t start, size_t dst_end) {
  size_t cmd_i = 0, len_i = 0, lit_i = 0, offs_i = 0;
  size_t dst_pos = start;
  int32_t recent[7] = {0, 0, 0, -8, -8, -8, 0};
  while (cmd_i < t->cmd_len) {
    uint32_t f = t->cmd[cmd_i++];
    size_t litlen = f & 3u;
    size_t offs_index = f >> 6;
    uint32_t matchlen = (f >> 2) & 0xFu;
    if (litlen == 3) {
      if (len_i >= t->lens_len) return false;
      litlen = (size_t)t->lens[len_i++];
    }
    recent[6] = offs_i < t->offs_len ? t->offs[offs_i] : 0;
    if (litlen != 0) {
      if (lit_i + litlen > t->lit_len || dst_pos + litlen > dst_end)
        return false;
      memcpy(dst + dst_pos, t->lit + lit_i, litlen);
      dst_pos += litlen;
      lit_i += litlen;
    }
    int32_t offset = recent[offs_index + 3];
    recent[offs_index + 3] = recent[offs_index + 2];
    recent[offs_index + 2] = recent[offs_index + 1];
    recent[offs_index + 1] = recent[offs_index];
    recent[3] = offset;
    offs_i += ((offs_index + 1) & 4) >> 2;
    int64_t from = (int64_t)dst_pos + offset;
    if (from < 0 || (size_t)from >= dst_pos) return false;
    size_t actual;
    if (matchlen != 15) {
      actual = matchlen + 2;
    } else {
      if (len_i >= t->lens_len) return false;
      actual = 14 + (size_t)t->lens[len_i++];
    }
    if (dst_pos + actual > dst_end || (size_t)from + actual > dst_len)
      return false;
    copy_match(dst, (size_t)from, dst_pos, actual);
    dst_pos += actual;
  }
  if (offs_i != t->offs_len || len_i != t->lens_len) return false;
  size_t final_len = dst_end - dst_pos;
  if (lit_i > t->lit_len || final_len != t->lit_len - lit_i) return false;
  memcpy(dst + dst_pos, t->lit + lit_i, final_len);
  return true;
}

static void delta_literals(uint8_t *dst, size_t dst_len, size_t at,
                           const uint8_t *lit, size_t lit_len,
                           int32_t last_offset) {
  for (size_t c = 0; c < lit_len; ++c) {
    int64_t back = (int64_t)(at + c) + last_offset;
    uint8_t prev = (back >= 0 && (size_t)back < dst_len) ? dst[(size_t)back] : 0;
    dst[at + c] = (uint8_t)(lit[c] + prev);
  }
}

static bool process_type0(const LzTable *t, uint8_t *dst, size_t dst_len,
                          size_t start, size_t dst_end) {
  size_t cmd_i = 0, len_i = 0, lit_i = 0, offs_i = 0;
  size_t dst_pos = start;
  int32_t recent[7] = {0, 0, 0, -8, -8, -8, 0};
  int32_t last_offset = -8;
  while (cmd_i < t->cmd_len) {
    uint32_t f = t->cmd[cmd_i++];
    size_t litlen = f & 3u;
    size_t offs_index = f >> 6;
    uint32_t matchlen = (f >> 2) & 0xFu;
    if (litlen == 3) {
      if (len_i >= t->lens_len) return false;
      litlen = (size_t)t->lens[len_i++];
    }
    recent[6] = offs_i < t->offs_len ? t->offs[offs_i] : 0;
    if (litlen != 0) {
      if (lit_i + litlen > t->lit_len || dst_pos + litlen > dst_end)
        return false;
      delta_literals(dst, dst_len, dst_pos, t->lit + lit_i, litlen,
                     last_offset);
      dst_pos += litlen;
      lit_i += litlen;
    }
    int32_t offset = recent[offs_index + 3];
    recent[offs_index + 3] = recent[offs_index + 2];
    recent[offs_index + 2] = recent[offs_index + 1];
    recent[offs_index + 1] = recent[offs_index];
    recent[3] = offset;
    last_offset = offset;
    offs_i += ((offs_index + 1) & 4) >> 2;
    size_t actual;
    if (matchlen != 15) {
      actual = matchlen + 2;
    } else {
      if (len_i >= t->lens_len) return false;
      actual = 14 + (size_t)t->lens[len_i++];
    }
    if (dst_pos + actual > dst_end) return false;
    int64_t from = (int64_t)dst_pos + offset;
    if (from < 0 || (size_t)from >= dst_pos || (size_t)from + actual > dst_len)
      return false;
    copy_match(dst, (size_t)from, dst_pos, actual);
    dst_pos += actual;
  }
  if (offs_i != t->offs_len || len_i != t->lens_len) return false;
  size_t rest = t->lit_len - lit_i;
  if (dst_pos + rest != dst_end) return false;
  delta_literals(dst, dst_len, dst_pos, t->lit + lit_i, rest, last_offset);
  return true;
}

static int decode_chunk(const uint8_t *src, size_t src_len, uint8_t *dst,
                        size_t dst_len, size_t dst_start, size_t chunk_len,
                        bool with_seed, uint32_t literal_mode) {
  size_t sp = 0;
  if (with_seed) {
    if (src_len < SEED_SIZE || chunk_len < SEED_SIZE) return KR_MALFORMED;
    memcpy(dst + dst_start, src, SEED_SIZE);
    sp = SEED_SIZE;
  }
  LzTable table;
  memset(&table, 0, sizeof(table));
  int rc = read_lz_table(src, src_len, &sp, chunk_len, &table);
  if (rc) return rc;
  size_t start = dst_start + (with_seed ? SEED_SIZE : 0);
  size_t end = dst_start + chunk_len;
  bool ok;
  if (literal_mode == 1) ok = process_type1(&table, dst, dst_len, start, end);
  else if (literal_mode == 0) ok = process_type0(&table, dst, dst_len, start, end);
  else ok = false;
  lz_free(&table);
  return ok ? KR_OK : KR_MALFORMED;
}

static int decode_sub_chunk(const uint8_t *src, size_t src_len, uint8_t *dst,
                            size_t dst_len, size_t dst_start, size_t chunk_len,
                            bool lz, bool restart, uint32_t literal_mode) {
  if (dst_start + chunk_len > dst_len) return KR_MALFORMED;
  if (src_len == chunk_len) {
    memcpy(dst + dst_start, src, chunk_len);
    return KR_OK;
  }
  if (lz) {
    return decode_chunk(src, src_len, dst, dst_len, dst_start, chunk_len,
                        restart, literal_mode);
  }
  uint8_t *decoded = NULL;
  size_t decoded_len = 0, used = 0;
  int rc = decode_bytes(src, src_len, chunk_len, &decoded, &decoded_len, &used);
  if (rc) return rc;
  if (used != src_len || decoded_len != chunk_len) {
    free(decoded);
    return KR_MALFORMED;
  }
  memcpy(dst + dst_start, decoded, chunk_len);
  free(decoded);
  return KR_OK;
}

int sm_dlc_kraken_decode_block(const uint8_t *payload, size_t payload_len,
                               uint32_t flags, uint32_t first_chunk_comp,
                               uint8_t *dst, size_t dst_len) {
  if (dst_len == 0) return payload_len == 0 ? KR_OK : KR_MALFORMED;
  uint32_t sub_lit = flags & CHUNK0_SUB_LIT ? 0u : 1u;
  bool one_chunk = first_chunk_comp == 0 ||
                   first_chunk_comp >= payload_len || dst_len <= CHUNK_MAX;
  if (one_chunk) {
    return decode_sub_chunk(payload, payload_len, dst, dst_len, 0, dst_len,
                            (flags & CHUNK0_NEW_LZ) != 0, true, sub_lit);
  }
  size_t chunk0_dst = dst_len < CHUNK_MAX ? dst_len : CHUNK_MAX;
  size_t chunk1_dst = dst_len - chunk0_dst;
  size_t chunk0_comp = first_chunk_comp;
  if (chunk0_comp > payload_len) return KR_MALFORMED;
  size_t chunk1_comp = payload_len - chunk0_comp;
  if (chunk1_dst == 0 && chunk1_comp != 0) return KR_MALFORMED;
  int rc = decode_sub_chunk(payload, chunk0_comp, dst, dst_len, 0, chunk0_dst,
                            (flags & CHUNK0_NEW_LZ) != 0, true, sub_lit);
  if (rc) return rc;
  if (chunk1_dst > 0) {
    uint32_t sub_lit1 = flags & CHUNK1_SUB_LIT ? 0u : 1u;
    rc = decode_sub_chunk(payload + chunk0_comp, chunk1_comp, dst, dst_len,
                          chunk0_dst, chunk1_dst,
                          (flags & CHUNK1_NEW_LZ) != 0,
                          (flags & CHUNK1_RESTART) != 0, sub_lit1);
  }
  return rc;
}
