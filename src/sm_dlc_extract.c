#include "sm_dlc_extract.h"
#include "sm_dlc_crypto.h"
#include "sm_dlc_kraken.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define DLC_PFS_MAGIC 20130315ull
#define DLC_KIND_MOUNT 0x40u
#define DLC_UBLOCK_SIZE 0x40000ull
#define DLC_OUTER_BLOCK_SIZE 0x10000ull
#define DLC_CHUNK_MAX 0x20000u
#define DLC_DIRECT_BLOCKS 12
#define DLC_INDIRECT_LEVELS 5
#define DLC_INNER_INODE_SIZE 0xa8
#define DLC_MAX_DIR_SIZE (8ull << 20)
#define DLC_MAX_META_TAIL (1ull << 30)

static void set_err(char *err, size_t cap, const char *fmt, ...) {
  if (!err || cap == 0) return;
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(err, cap, fmt, ap);
  va_end(ap);
}

static uint16_t rd_le16(const uint8_t *p) {
  return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
static uint32_t rd_le32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}
static uint64_t rd_le64(const uint8_t *p) {
  return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}
static uint32_t rd_be32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static uint64_t rd_be64(const uint8_t *p) {
  return ((uint64_t)rd_be32(p) << 32) | (uint64_t)rd_be32(p + 4);
}

typedef struct {
  int fd;
  uint64_t len;
} Src;

static int src_open(Src *s, const char *path, char *err, size_t err_len) {
  memset(s, 0, sizeof(*s));
  s->fd = open(path, O_RDONLY);
  if (s->fd < 0) {
    set_err(err, err_len, "open %s: %s", path, strerror(errno));
    return -1;
  }
  struct stat st;
  if (fstat(s->fd, &st) != 0) {
    set_err(err, err_len, "stat %s: %s", path, strerror(errno));
    close(s->fd);
    s->fd = -1;
    return -1;
  }
  s->len = (uint64_t)st.st_size;
  return 0;
}
static void src_close(Src *s) {
  if (s->fd >= 0) close(s->fd);
  s->fd = -1;
}
static int src_read(Src *s, uint64_t off, void *buf, size_t len, char *err,
                    size_t err_len) {
  if (off > s->len || len > s->len - off) {
    set_err(err, err_len, "read 0x%zx at 0x%llx past 0x%llx-byte package", len,
            (unsigned long long)off, (unsigned long long)s->len);
    return -1;
  }
  uint8_t *out = buf;
  size_t done = 0;
  while (done < len) {
    ssize_t n = pread(s->fd, out + done, len - done, (off_t)(off + done));
    if (n < 0) {
      if (errno == EINTR) continue;
      set_err(err, err_len, "pread 0x%zx at 0x%llx: %s", len,
              (unsigned long long)(off + done), strerror(errno));
      return -1;
    }
    if (n == 0) {
      set_err(err, err_len, "short read at 0x%llx",
              (unsigned long long)(off + done));
      return -1;
    }
    done += (size_t)n;
  }
  return 0;
}

/* ---------------- FIH header ---------------- */
typedef struct {
  uint16_t format_version;
  uint64_t pfs_offset, pfs_size, superblock_offset, cnt_offset;
} Fih;

static int fih_read(Src *src, Fih *fih, char *err, size_t err_len) {
  uint8_t h[0x100];
  if (src_read(src, 0, h, sizeof(h), err, err_len)) return -1;
  if (memcmp(h, "\x7f" "FIH", 4) != 0) {
    set_err(err, err_len, "not a PS5 package (magic %02x %02x %02x %02x)", h[0],
            h[1], h[2], h[3]);
    return -1;
  }
  if (h[5] != 0) {
    set_err(err, err_len, "retail package signed byte 0x%02x", h[5]);
    return -1;
  }
  fih->format_version = rd_le16(h + 6);
  fih->pfs_offset = rd_le64(h + 0x10);
  fih->pfs_size = rd_le64(h + 0x18);
  fih->superblock_offset = rd_le64(h + 0x20);
  fih->cnt_offset = rd_le64(h + 0x58);
  if (fih->pfs_offset == 0 || fih->pfs_size > src->len - fih->pfs_offset) {
    set_err(err, err_len, "PFS segment 0x%llx+0x%llx outside package",
            (unsigned long long)fih->pfs_offset,
            (unsigned long long)fih->pfs_size);
    return -1;
  }
  return 0;
}

/* ---------------- Outer PFS ---------------- */
typedef struct {
  uint16_t mode;
  uint64_t block_size, dinode_count, dinode_block_count, inode_table_block;
  uint8_t seed[16];
} PfsSuperblock;

typedef struct {
  size_t size, first_ptr, stride, ptr_at;
  bool ptr64;
} InodeLayout;

typedef struct {
  uint64_t size;
  uint64_t direct[DLC_DIRECT_BLOCKS];
  uint64_t indirect[DLC_INDIRECT_LEVELS];
} PfsInode;

typedef struct {
  Src *src;
  uint64_t base, size;
  PfsSuperblock sb;
  InodeLayout layout;
  PfsInode *inodes;
  size_t inode_count;
  bool encrypted;
  bool *inner_data_blocks;
  uint64_t sb_block;
  uint64_t block_count;
  uint8_t xts_tweak_key[16];
  uint8_t xts_data_key[16];
  uint8_t *block_cache;
  uint64_t cache_block;
  bool cache_valid;
} OuterPfs;

typedef struct {
  Src *src;
  OuterPfs *pfs;
  uint64_t base, block_size, size;
  uint64_t *blocks;
  size_t block_count;
} OuterFile;

static bool sb_parse(const uint8_t *buf, size_t len, PfsSuperblock *sb) {
  if (len < 0x380) return false;
  uint64_t version = rd_le64(buf);
  uint64_t magic = rd_le64(buf + 8);
  if (magic != DLC_PFS_MAGIC || (version != 1 && version != 2)) return false;
  uint64_t bs = rd_le32(buf + 0x20);
  if (bs == 0 || bs > (1ull << 20) || (bs & 0xfff) != 0) return false;
  sb->mode = rd_le16(buf + 0x1c);
  sb->block_size = bs;
  sb->dinode_count = rd_le64(buf + 0x30);
  sb->dinode_block_count = rd_le64(buf + 0x40);
  if (sb->dinode_block_count == 0) sb->dinode_block_count = 1;
  sb->inode_table_block = rd_le64(buf + 0xd8);
  memcpy(sb->seed, buf + 0x370, 16);
  return true;
}

static InodeLayout inode_layout(const PfsSuperblock *sb) {
  InodeLayout l;
  bool sgn = (sb->mode & 1) != 0;
  bool p64 = (sb->mode & 2) != 0;
  if (sgn && !p64) {
    l.size = 0x2c8; l.first_ptr = 0x64; l.stride = 36; l.ptr_at = 32; l.ptr64 = false;
  } else if (sgn && p64) {
    l.size = 0x310; l.first_ptr = 0x68; l.stride = 40; l.ptr_at = 32; l.ptr64 = true;
  } else if (!sgn && !p64) {
    l.size = 0xa8; l.first_ptr = 0x64; l.stride = 4; l.ptr_at = 0; l.ptr64 = false;
  } else {
    l.size = 0x100; l.first_ptr = 0x68; l.stride = 8; l.ptr_at = 0; l.ptr64 = true;
  }
  return l;
}

static bool layout_pointer(const InodeLayout *l, const uint8_t *buf, size_t len,
                           size_t index, uint64_t *out) {
  size_t at = index * l->stride + l->ptr_at;
  if (at + (l->ptr64 ? 8 : 4) > len) return false;
  *out = l->ptr64 ? rd_le64(buf + at) : (uint64_t)rd_le32(buf + at);
  return true;
}

static bool parse_inode(const uint8_t *rec, size_t rec_len,
                        const InodeLayout *layout, PfsInode *out) {
  memset(out, 0, sizeof(*out));
  if (rec_len < layout->first_ptr) return false;
  out->size = rd_le64(rec + 8);
  const uint8_t *ptrs = rec + layout->first_ptr;
  size_t ptrs_len = rec_len - layout->first_ptr;
  for (int i = 0; i < DLC_DIRECT_BLOCKS; ++i)
    if (!layout_pointer(layout, ptrs, ptrs_len, (size_t)i, &out->direct[i]))
      return false;
  for (int i = 0; i < DLC_INDIRECT_LEVELS; ++i)
    if (!layout_pointer(layout, ptrs, ptrs_len, DLC_DIRECT_BLOCKS + (size_t)i,
                        &out->indirect[i]))
      return false;
  return true;
}

static int outer_block_read(OuterPfs *p, uint64_t block, const uint8_t **out,
                            char *err, size_t err_len) {
  if (block >= p->block_count) {
    set_err(err, err_len, "outer block %llu out of range",
            (unsigned long long)block);
    return -1;
  }
  if (p->cache_valid && p->cache_block == block) {
    *out = p->block_cache;
    return 0;
  }
  if (!p->block_cache) {
    p->block_cache = malloc((size_t)p->sb.block_size);
    if (!p->block_cache) {
      set_err(err, err_len, "out of memory for outer block");
      return -1;
    }
  }
  if (src_read(p->src, p->base + block * p->sb.block_size, p->block_cache,
               (size_t)p->sb.block_size, err, err_len))
    return -1;
  if (p->encrypted && block != p->sb_block) {
    bool inner_data = p->inner_data_blocks && p->inner_data_blocks[block];
    uint64_t tweak = inner_data ? block : ((1ull << 47) | block);
    sm_aes128_xts_crypt(p->xts_tweak_key, p->xts_data_key, tweak,
                        p->block_cache, (size_t)p->sb.block_size, false);
  }
  p->cache_block = block;
  p->cache_valid = true;
  *out = p->block_cache;
  return 0;
}

static void outer_drop_block_cache(OuterPfs *p) { p->cache_valid = false; }

static int outer_open(OuterPfs *p, Src *src, const Fih *fih, char *err,
                      size_t err_len) {
  memset(p, 0, sizeof(*p));
  p->src = src;
  p->base = fih->pfs_offset;
  p->size = fih->pfs_size;
  uint8_t sb_buf[0x400];
  bool in_seg = fih->superblock_offset >= fih->pfs_offset &&
                fih->superblock_offset <= fih->pfs_offset + fih->pfs_size &&
                fih->pfs_offset + fih->pfs_size - fih->superblock_offset >= 0x400;
  uint64_t at = in_seg ? fih->superblock_offset : fih->pfs_offset;
  if (src_read(src, at, sb_buf, sizeof(sb_buf), err, err_len)) return -1;
  if (!sb_parse(sb_buf, sizeof(sb_buf), &p->sb)) {
    set_err(err, err_len, "no PFS superblock at 0x%llx",
            (unsigned long long)at);
    return -1;
  }
  bool plain = memcmp(p->sb.seed, "PPRPLAIN-NOAUTH!", 16) == 0;
  p->block_count = p->size / p->sb.block_size;
  if (p->block_count == 0 || p->size % p->sb.block_size != 0) {
    set_err(err, err_len, "outer PFS segment is not block aligned");
    return -1;
  }
  if (at >= p->base && (at - p->base) % p->sb.block_size == 0)
    p->sb_block = (at - p->base) / p->sb.block_size;
  else
    p->sb_block = UINT64_MAX;
  if ((p->sb.mode & 4) && !plain) {
    if (p->sb_block >= p->block_count) {
      set_err(err, err_len, "outer superblock is not on a PFS block");
      return -1;
    }
    if (fih->cnt_offset == 0 || fih->cnt_offset > src->len ||
        src->len - fih->cnt_offset < 0x100) {
      set_err(err, err_len, "package CNT header is outside the file");
      return -1;
    }
    uint8_t cnt[0x100];
    if (src_read(src, fih->cnt_offset, cnt, sizeof(cnt), err, err_len))
      return -1;
    if (memcmp(cnt, "\x7f" "CNT", 4) != 0) {
      set_err(err, err_len, "package CNT header magic mismatch");
      return -1;
    }
    uint8_t content_id[48];
    memset(content_id, 0, sizeof(content_id));
    size_t content_len = 0;
    while (content_len < sizeof(content_id) && cnt[0x40 + content_len] != 0)
      content_len++;
    if (content_len < 16) {
      set_err(err, err_len, "package CNT content id is invalid");
      return -1;
    }
    memcpy(content_id, cnt + 0x40, content_len);
    sm_pfs_derive_outer_xts_keys(content_id, p->sb.seed, p->xts_tweak_key,
                                 p->xts_data_key);
    p->encrypted = true;
  }
  if (p->sb.dinode_count == 0 || p->sb.dinode_count > (1u << 20)) {
    set_err(err, err_len, "invalid outer inode count %llu",
            (unsigned long long)p->sb.dinode_count);
    return -1;
  }
  p->layout = inode_layout(&p->sb);
  uint64_t per_block = p->sb.block_size / p->layout.size;
  if (per_block == 0) {
    set_err(err, err_len, "outer block too small for inode layout");
    return -1;
  }
  if (p->sb.dinode_block_count > p->block_count ||
      p->sb.inode_table_block > p->block_count - p->sb.dinode_block_count) {
    set_err(err, err_len, "outer inode table outside PFS segment");
    return -1;
  }
  uint64_t table_len = p->sb.dinode_block_count * p->sb.block_size;
  uint8_t *table = malloc((size_t)table_len);
  if (!table) {
    set_err(err, err_len, "out of memory for outer inode table");
    return -1;
  }
  for (uint64_t k = 0; k < p->sb.dinode_block_count; ++k) {
    const uint8_t *blk = NULL;
    if (outer_block_read(p, p->sb.inode_table_block + k, &blk, err, err_len)) {
      free(table);
      return -1;
    }
    memcpy(table + k * p->sb.block_size, blk, (size_t)p->sb.block_size);
  }
  if (p->encrypted) {
    p->inner_data_blocks =
        calloc((size_t)p->block_count, sizeof(bool));
    if (!p->inner_data_blocks) {
      free(table);
      set_err(err, err_len, "out of memory for outer block map");
      return -1;
    }
  }
  p->inode_count = (size_t)p->sb.dinode_count;
  p->inodes = calloc(p->inode_count, sizeof(PfsInode));
  if (!p->inodes) {
    free(table);
    set_err(err, err_len, "out of memory for outer inodes");
    return -1;
  }
  for (size_t i = 0; i < p->inode_count; ++i) {
    size_t off = (size_t)((i / per_block) * p->sb.block_size +
                          (i % per_block) * p->layout.size);
    if (off + p->layout.size > table_len ||
        !parse_inode(table + off, p->layout.size, &p->layout, &p->inodes[i])) {
      free(table);
      set_err(err, err_len, "outer inode table is short");
      return -1;
    }
  }
  free(table);
  return 0;
}

static void outer_close(OuterPfs *p) {
  free(p->inodes);
  free(p->inner_data_blocks);
  free(p->block_cache);
  p->inodes = NULL;
  p->inner_data_blocks = NULL;
  p->block_cache = NULL;
  p->inode_count = 0;
  p->cache_valid = false;
}

static int outer_walk_indirect(OuterPfs *p, uint64_t block, size_t depth,
                               uint64_t count, size_t per_block,
                               uint64_t *out, size_t *out_count, char *err,
                               size_t err_len) {
  const uint8_t *cached = NULL;
  if (outer_block_read(p, block, &cached, err, err_len)) return -1;
  uint8_t *buf = malloc((size_t)p->sb.block_size);
  if (!buf) {
    set_err(err, err_len, "out of memory for indirect block");
    return -1;
  }
  memcpy(buf, cached, (size_t)p->sb.block_size);
  for (size_t i = 0; i < per_block && *out_count < count; ++i) {
    uint64_t ptr;
    if (!layout_pointer(&p->layout, buf, (size_t)p->sb.block_size, i, &ptr)) {
      free(buf);
      set_err(err, err_len, "outer indirect pointer out of range");
      return -1;
    }
    if (depth == 0) {
      out[(*out_count)++] = ptr;
    } else if (outer_walk_indirect(p, ptr, depth - 1, count, per_block, out,
                                   out_count, err, err_len)) {
      free(buf);
      return -1;
    }
  }
  free(buf);
  return 0;
}

static int outer_file_open(OuterPfs *p, uint32_t ino, OuterFile *f,
                           char *err, size_t err_len) {
  memset(f, 0, sizeof(*f));
  if (ino >= p->inode_count) {
    set_err(err, err_len, "outer inode %u out of range", ino);
    return -1;
  }
  const PfsInode *in = &p->inodes[ino];
  if (in->size > p->size) {
    set_err(err, err_len, "outer inode %u larger than PFS segment", ino);
    return -1;
  }
  f->src = p->src;
  f->pfs = p;
  f->base = p->base;
  f->block_size = p->sb.block_size;
  f->size = in->size;
  uint64_t count = (in->size + f->block_size - 1) / f->block_size;
  if (count > SIZE_MAX / sizeof(uint64_t)) {
    set_err(err, err_len, "outer inode %u has too many blocks", ino);
    return -1;
  }
  f->blocks = calloc((size_t)count ? (size_t)count : 1, sizeof(uint64_t));
  if (!f->blocks) {
    set_err(err, err_len, "out of memory for outer block list");
    return -1;
  }
  size_t out_count = 0;
  for (int i = 0; i < DLC_DIRECT_BLOCKS && out_count < count; ++i)
    f->blocks[out_count++] = in->direct[i];
  size_t per_block = (size_t)(f->block_size / p->layout.stride);
  int level = 0;
  while (out_count < count) {
    if (level >= 3) {
      set_err(err, err_len, "outer file needs more than triple-indirect blocks");
      free(f->blocks); f->blocks = NULL;
      return -1;
    }
    if (outer_walk_indirect(p, in->indirect[level], (size_t)level, count,
                            per_block, f->blocks, &out_count, err, err_len)) {
      free(f->blocks); f->blocks = NULL;
      return -1;
    }
    level++;
  }
  f->block_count = out_count;
  return 0;
}

static void outer_file_close(OuterFile *f) {
  free(f->blocks);
  f->blocks = NULL;
  f->block_count = 0;
}

static int outer_file_read(const OuterFile *f, uint64_t offset, void *buf,
                           size_t len, char *err, size_t err_len) {
  if (offset > f->size || len > f->size - offset) {
    set_err(err, err_len, "read 0x%zx at 0x%llx past outer file of 0x%llx",
            len, (unsigned long long)offset, (unsigned long long)f->size);
    return -1;
  }
  uint8_t *out = buf;
  size_t done = 0;
  OuterPfs *pfs = f->pfs;
  if (pfs && pfs->encrypted) {
    while (done < len) {
      uint64_t pos = offset + done;
      size_t index = (size_t)(pos / f->block_size);
      uint64_t within = pos % f->block_size;
      const uint8_t *blk = NULL;
      if (index >= f->block_count) {
        set_err(err, err_len, "outer file block index out of range");
        return -1;
      }
      if (outer_block_read(pfs, f->blocks[index], &blk, err, err_len))
        return -1;
      size_t avail = (size_t)(f->block_size - within);
      size_t n = avail < (len - done) ? avail : (len - done);
      memcpy(out + done, blk + within, n);
      done += n;
    }
    return 0;
  }
  while (done < len) {
    uint64_t pos = offset + done;
    size_t index = (size_t)(pos / f->block_size);
    uint64_t within = pos % f->block_size;
    size_t run = 1;
    while (index + run < f->block_count &&
           f->blocks[index + run] == f->blocks[index] + run)
      run++;
    uint64_t avail = (uint64_t)run * f->block_size - within;
    size_t n = (size_t)(avail < (len - done) ? avail : (len - done));
    uint64_t at = f->base + f->blocks[index] * f->block_size + within;
    if (src_read(f->src, at, out + done, n, err, err_len)) return -1;
    done += n;
  }
  return 0;
}

static int outer_read_all(const OuterFile *f, uint8_t **out, char *err,
                          size_t err_len) {
  *out = NULL;
  if (f->size > SIZE_MAX - 1) {
    set_err(err, err_len, "outer file too large");
    return -1;
  }
  uint8_t *buf = malloc((size_t)f->size ? (size_t)f->size : 1);
  if (!buf) {
    set_err(err, err_len, "out of memory for outer file");
    return -1;
  }
  if (f->size && outer_file_read(f, 0, buf, (size_t)f->size, err, err_len)) {
    free(buf);
    return -1;
  }
  *out = buf;
  return 0;
}

typedef struct {
  const uint8_t *buf;
  size_t len;
  size_t pos;
  size_t block_size;
  bool failed;
  char *err;
  size_t err_len;
} Dirents;

static void dirents_init(Dirents *d, const uint8_t *buf, size_t len,
                         size_t block_size, char *err, size_t err_len) {
  d->buf = buf; d->len = len; d->pos = 0; d->block_size = block_size;
  d->failed = false; d->err = err; d->err_len = err_len;
}
/* returns 1 entry, 0 end, -1 error */
static int dirents_next(Dirents *d, uint32_t *ino, uint32_t *kind,
                        const uint8_t **name, size_t *name_len) {
  while (!d->failed && d->pos < d->len) {
    const uint8_t *rest = d->buf + d->pos;
    size_t rest_len = d->len - d->pos;
    if (rest_len < 16) {
      bool all_zero = true;
      for (size_t i = 0; i < rest_len; ++i) if (rest[i]) { all_zero = false; break; }
      if (all_zero) return 0;
      set_err(d->err, d->err_len, "truncated directory record");
      d->failed = true;
      return -1;
    }
    uint32_t ino_v = rd_le32(rest), kind_v = rd_le32(rest + 4);
    size_t nlen = rd_le32(rest + 8);
    size_t rec_size = rd_le32(rest + 12);
    if (ino_v == 0 && kind_v == 0 && nlen == 0 && rec_size == 0) {
      size_t skip = d->block_size - (d->pos % d->block_size);
      if (skip > rest_len) skip = rest_len;
      d->pos += skip;
      continue;
    }
    if (rec_size < 16 || rec_size > 0x1000 || nlen > rec_size - 16 ||
        rec_size > rest_len) {
      set_err(d->err, d->err_len, "bad directory record at 0x%zx", d->pos);
      d->failed = true;
      return -1;
    }
    const uint8_t *nm = rest + 16;
    size_t found = nlen;
    for (size_t i = 0; i < nlen; ++i) if (nm[i] == 0) { found = i; break; }
    d->pos += rec_size;
    if (found == 0) {
      set_err(d->err, d->err_len, "directory record without a name");
      d->failed = true;
      return -1;
    }
    *ino = ino_v; *kind = kind_v; *name = nm; *name_len = found;
    return 1;
  }
  return 0;
}

static int outer_find(OuterPfs *p, const char *name, uint32_t *out_ino,
                      bool *found, char *err, size_t err_len) {
  *found = false;
  uint32_t *stack = malloc(p->inode_count * sizeof(uint32_t));
  bool *seen = calloc(p->inode_count, sizeof(bool));
  if (!stack || !seen) {
    free(stack); free(seen);
    set_err(err, err_len, "out of memory in outer directory walk");
    return -1;
  }
  size_t sp = 0;
  stack[sp++] = 0;
  size_t name_len = strlen(name);
  while (sp) {
    uint32_t dir = stack[--sp];
    if (dir >= p->inode_count || seen[dir]) continue;
    seen[dir] = true;
    OuterFile f;
    if (outer_file_open(p, dir, &f, err, err_len)) { free(stack); free(seen); return -1; }
    if (f.size > DLC_MAX_DIR_SIZE) {
      outer_file_close(&f); free(stack); free(seen);
      set_err(err, err_len, "outer directory inode %u too large", dir);
      return -1;
    }
    uint8_t *bytes = NULL;
    if (outer_read_all(&f, &bytes, err, err_len)) {
      outer_file_close(&f); free(stack); free(seen); return -1;
    }
    outer_file_close(&f);
    Dirents d;
    dirents_init(&d, bytes, (size_t)p->inodes[dir].size,
                 (size_t)p->sb.block_size, err, err_len);
    for (;;) {
      uint32_t ino_v, kind_v;
      const uint8_t *nm;
      size_t nlen;
      int rc = dirents_next(&d, &ino_v, &kind_v, &nm, &nlen);
      if (rc < 0) { free(bytes); free(stack); free(seen); return -1; }
      if (rc == 0) break;
      if (ino_v >= p->inode_count) continue;
      if ((nlen == 1 && nm[0] == '.') ||
          (nlen == 2 && nm[0] == '.' && nm[1] == '.')) continue;
      if (kind_v == 3) {
        if (sp < p->inode_count) stack[sp++] = ino_v;
      } else if (kind_v == 2 && nlen == name_len && memcmp(nm, name, nlen) == 0) {
        *out_ino = ino_v; *found = true;
        free(bytes); free(stack); free(seen);
        return 0;
      }
    }
    free(bytes);
  }
  free(stack); free(seen);
  return 0;
}

static int outer_mark_inner_image_blocks(OuterPfs *p, char *err,
                                         size_t err_len) {
  if (!p->encrypted) return 0;
  uint32_t ino = 0;
  bool found = false;
  if (outer_find(p, "pfs_image.dat", &ino, &found, err, err_len)) return -1;
  if (!found) return 0;
  OuterFile f;
  if (outer_file_open(p, ino, &f, err, err_len)) return -1;
  for (size_t i = 0; i < f.block_count; ++i)
    if (f.blocks[i] < p->block_count) p->inner_data_blocks[f.blocks[i]] = true;
  outer_file_close(&f);
  outer_drop_block_cache(p);
  return 0;
}

/* ---------------- NAPS layout ---------------- */
typedef struct {
  uint32_t num_files, compression_type, num_keys, num_shuffle, num_ublocks;
  uint32_t num_outer_blocks, num_cblock_info;
} NapsCounts;

typedef struct {
  uint8_t kind;
  uint64_t uncompressed_offset;
} NapsFileOffset;

typedef struct {
  bool is_run_base;
  uint32_t coffset_mod;
  uint32_t clen_even_minus1;
  uint8_t kde_predictor;
  uint8_t shuffle_idx;
  uint32_t coffset_start_256k;
} NapsCblock;

typedef struct {
  size_t start;
  NapsCblock *records;
  size_t count;
} NapsCandidate;

typedef struct {
  NapsCounts counts;
  NapsFileOffset *file_offsets;
  size_t file_count;
  NapsCandidate candidates[2];
  int candidate_count;
} NapsLayout;

static void naps_free(NapsLayout *l) {
  free(l->file_offsets);
  for (int i = 0; i < l->candidate_count; ++i) free(l->candidates[i].records);
  memset(l, 0, sizeof(*l));
}

static bool naps_decode_cblock(const uint8_t *raw, NapsCblock *out) {
  uint64_t lo = rd_le64(raw);
  uint64_t hi = raw[8];
  uint32_t coffset_mod = (uint32_t)(lo & 0x3ffffu);
  if (((lo >> 18) & 1u) == 0) {
    memset(out, 0, sizeof(*out));
    out->is_run_base = false;
    out->coffset_mod = coffset_mod;
    out->clen_even_minus1 = (uint32_t)((lo >> 38) & 0x1ffffu);
    out->kde_predictor = (uint8_t)((lo >> 56) & 7u);
    out->shuffle_idx = (uint8_t)((lo >> 59) & 0xfu);
    return true;
  }
  memset(out, 0, sizeof(*out));
  out->is_run_base = true;
  out->coffset_mod = coffset_mod;
  out->coffset_start_256k = (uint32_t)(((lo >> 49) & 0x7fffu) |
                                       ((hi & 0x1ffu) << 15));
  return true;
}
static uint32_t naps_even_comp(const NapsCblock *c) { return c->clen_even_minus1 + 1; }
static bool naps_kraken(const NapsCblock *c) { return (c->kde_predictor & 2u) != 0; }
static uint32_t naps_kraken_flags(const NapsCblock *c) {
  return (uint32_t)c->kde_predictor | ((uint32_t)c->shuffle_idx << 4);
}
static uint64_t naps_run_on_disk(const NapsCblock *c, const NapsCblock *first) {
  return (uint64_t)(c->coffset_start_256k / 2u) * DLC_UBLOCK_SIZE +
         (uint64_t)first->coffset_mod;
}

static int naps_read_cblocks(const uint8_t *blob, size_t blob_len, size_t start,
                             size_t count, uint64_t image_size,
                             NapsCblock **out, char *err, size_t err_len) {
  *out = NULL;
  if (count > (SIZE_MAX - start) / 9 || start + count * 9 > blob_len) {
    set_err(err, err_len, "%zu records end past the 0x%zx-byte layout", count,
            blob_len);
    return -1;
  }
  NapsCblock *recs = calloc(count ? count : 1, sizeof(NapsCblock));
  if (!recs) {
    set_err(err, err_len, "out of memory for NAPS records");
    return -1;
  }
  for (size_t i = 0; i < count; ++i)
    naps_decode_cblock(blob + start + i * 9, &recs[i]);
  for (size_t i = 0; i < count; ++i) {
    if (!recs[i].is_run_base) continue;
    if (i + 1 >= count || recs[i + 1].is_run_base) {
      free(recs);
      set_err(err, err_len, "run base %zu is not followed by a data record", i);
      return -1;
    }
    uint64_t at = naps_run_on_disk(&recs[i], &recs[i + 1]);
    if (at >= image_size) {
      free(recs);
      set_err(err, err_len, "run base %zu points at 0x%llx past 0x%llx image",
              i, (unsigned long long)at, (unsigned long long)image_size);
      return -1;
    }
  }
  *out = recs;
  return 0;
}

static void stable_sort_file_offsets(NapsFileOffset *a, size_t n) {
  for (size_t i = 1; i < n; ++i) {
    NapsFileOffset key = a[i];
    size_t j = i;
    while (j > 0 && a[j - 1].uncompressed_offset > key.uncompressed_offset) {
      a[j] = a[j - 1];
      j--;
    }
    a[j] = key;
  }
}

static int naps_parse(const uint8_t *blob, size_t blob_len, NapsLayout *l,
                      char *err, size_t err_len) {
  memset(l, 0, sizeof(*l));
  if (blob_len < 16) {
    set_err(err, err_len, "NAPS header is truncated");
    return -1;
  }
  uint64_t w0 = rd_le64(blob), w1 = rd_le64(blob + 8);
  NapsCounts *c = &l->counts;
  c->num_files = (uint32_t)(w0 & 0xffffffu) + 1u;
  c->compression_type = (uint32_t)((w0 >> 24) & 3u);
  c->num_keys = (uint32_t)((w0 >> 26) & 3u) + 1u;
  c->num_shuffle = (uint32_t)((w0 >> 28) & 0xfu);
  c->num_ublocks = (uint32_t)((w0 >> 32) & 0xffffffu);
  c->num_outer_blocks = (uint32_t)(w1 & 0xffffffu);
  c->num_cblock_info = (uint32_t)((w1 >> 24) & 0xffffffu) + 2u;
  size_t pos = 16 + (size_t)c->num_outer_blocks * 8 +
               (size_t)c->num_shuffle * 8;
  if (pos > blob_len) {
    set_err(err, err_len, "NAPS tables truncated");
    return -1;
  }
  size_t n_files = c->num_files;
  if (n_files > (blob_len - pos) / 6) {
    set_err(err, err_len, "NAPS file-offset table is truncated");
    return -1;
  }
  l->file_offsets = calloc(n_files ? n_files : 1, sizeof(NapsFileOffset));
  if (!l->file_offsets) {
    set_err(err, err_len, "out of memory for NAPS file offsets");
    return -1;
  }
  l->file_count = n_files;
  for (size_t i = 0; i < n_files; ++i) {
    const uint8_t *rec = blob + pos + i * 6;
    uint64_t off = (uint64_t)rec[0] | ((uint64_t)rec[1] << 8) |
                   ((uint64_t)rec[2] << 16) | ((uint64_t)rec[3] << 24) |
                   ((uint64_t)rec[4] << 32);
    l->file_offsets[i].uncompressed_offset = off;
    l->file_offsets[i].kind = rec[5];
  }
  size_t fidx_end = pos + n_files * 6;
  size_t num_u2c = ((size_t)c->num_ublocks + 8) >> 3;
  size_t starts[2];
  size_t start_count = 0;
  size_t s1 = fidx_end + 15;
  s1 &= ~(size_t)15;
  size_t st1 = s1 + num_u2c * 10;
  st1 = (st1 + 7) & ~(size_t)7;
  size_t st2 = fidx_end + num_u2c * 10;
  st2 = (st2 + 7) & ~(size_t)7;
  starts[start_count++] = st1;
  if (st2 != st1) starts[start_count++] = st2;
  uint64_t image_size = (uint64_t)c->num_outer_blocks * DLC_OUTER_BLOCK_SIZE;
  char problems[256] = {0};
  for (size_t i = 0; i < start_count; ++i) {
    NapsCblock *recs = NULL;
    char e2[128] = {0};
    if (naps_read_cblocks(blob, blob_len, starts[i], c->num_cblock_info,
                          image_size, &recs, e2, sizeof(e2)) == 0) {
      l->candidates[l->candidate_count].start = starts[i];
      l->candidates[l->candidate_count].records = recs;
      l->candidates[l->candidate_count].count = c->num_cblock_info;
      l->candidate_count++;
    } else {
      size_t used = strlen(problems);
      snprintf(problems + used, sizeof(problems) - used, "%s%s at 0x%zx",
               used ? "; " : "", e2, starts[i]);
    }
  }
  if (l->candidate_count == 0) {
    set_err(err, err_len, "no valid NAPS CblockInfo table (%s)", problems);
    naps_free(l);
    return -1;
  }
  stable_sort_file_offsets(l->file_offsets, l->file_count);
  return 0;
}

static uint64_t naps_mount_size(const NapsLayout *l) {
  for (size_t i = l->file_count; i > 0; --i)
    if (l->file_offsets[i - 1].kind == DLC_KIND_MOUNT)
      return l->file_offsets[i - 1].uncompressed_offset;
  return 0;
}
static uint64_t naps_next_boundary(const NapsLayout *l, uint64_t cur,
                                   uint64_t mount) {
  for (size_t i = 0; i < l->file_count; ++i)
    if (l->file_offsets[i].uncompressed_offset > cur)
      return l->file_offsets[i].uncompressed_offset < mount
                 ? l->file_offsets[i].uncompressed_offset
                 : mount;
  return mount;
}
static bool naps_first_at_or_after(const NapsLayout *l, uint64_t offset,
                                   NapsFileOffset *out) {
  for (size_t i = 0; i < l->file_count; ++i)
    if (l->file_offsets[i].uncompressed_offset >= offset) {
      *out = l->file_offsets[i];
      return true;
    }
  return false;
}

/* ---------------- Inner image ---------------- */
typedef struct {
  uint64_t logical, on_disk;
  uint32_t comp, uncomp;
  bool kraken;
  uint32_t even_comp, flags;
} UBlock;

typedef struct {
  uint16_t mode;
  uint64_t logical, size;
} InnerInode;

typedef struct {
  OuterFile image;
  UBlock *blocks;
  size_t block_count;
  uint64_t *boundaries;
  size_t boundary_count;
  uint64_t mount;
  size_t cache_index;
  bool cache_valid;
  uint8_t *cache_out;
  size_t cache_out_cap;
  uint8_t *cache_payload;
  size_t cache_payload_cap;
  InnerInode *inodes;
  size_t inode_count;
  uint64_t tail_base;
  uint8_t *tail;
  size_t tail_len;
  size_t tree_block_size;
  bool tree_ready;
} InnerImage;

static void inner_free(InnerImage *im) {
  outer_file_close(&im->image);
  free(im->blocks);
  free(im->boundaries);
  free(im->cache_out);
  free(im->cache_payload);
  free(im->inodes);
  free(im->tail);
  memset(im, 0, sizeof(*im));
}

static int inner_append_sparse(const NapsLayout *l, uint64_t mount,
                               uint64_t *uncomp, UBlock **out,
                               size_t *count, size_t *cap,
                               char *err, size_t err_len) {
  while (*uncomp < mount) {
    NapsFileOffset entry;
    if (!naps_first_at_or_after(l, *uncomp, &entry) ||
        entry.kind != DLC_KIND_MOUNT ||
        entry.uncompressed_offset != *uncomp)
      return 0;
    uint64_t end = naps_next_boundary(l, *uncomp, mount);
    uint64_t len = end - *uncomp;
    if (len > DLC_UBLOCK_SIZE) len = DLC_UBLOCK_SIZE;
    if (len == 0) {
      set_err(err, err_len, "empty sparse region at 0x%llx",
              (unsigned long long)*uncomp);
      return -1;
    }
    if (*count == *cap) {
      size_t ncap = *cap ? *cap * 2 : 64;
      UBlock *nb = realloc(*out, ncap * sizeof(UBlock));
      if (!nb) { set_err(err, err_len, "out of memory for blocks"); return -1; }
      *out = nb; *cap = ncap;
    }
    UBlock *b = &(*out)[(*count)++];
    memset(b, 0, sizeof(*b));
    b->logical = *uncomp;
    b->uncomp = (uint32_t)len;
    *uncomp += len;
  }
  return 0;
}

static int inner_walk_blocks(const NapsLayout *l, const NapsCblock *recs,
                             size_t rec_count, uint64_t mount, UBlock **out,
                             size_t *out_count, char *err, size_t err_len) {
  *out = NULL; *out_count = 0;
  size_t cap = (size_t)l->counts.num_ublocks + 16;
  UBlock *blocks = calloc(cap ? cap : 1, sizeof(UBlock));
  if (!blocks) { set_err(err, err_len, "out of memory for blocks"); return -1; }
  size_t count = 0;
  uint64_t on_disk = 0, uncomp = 0;
  size_t i = 0;
  while (i < rec_count) {
    NapsCblock rec = recs[i];
    if (rec.is_run_base) {
      if (i + 1 >= rec_count || recs[i + 1].is_run_base) {
        free(blocks);
        set_err(err, err_len, "NAPS run base %zu is not followed by a data record", i);
        return -1;
      }
      on_disk = naps_run_on_disk(&rec, &recs[i + 1]);
      i++;
      continue;
    }
    if (inner_append_sparse(l, mount, &uncomp, &blocks, &count, &cap, err, err_len)) {
      free(blocks); return -1;
    }
    if (uncomp >= mount || i + 1 >= rec_count) break;
    uint64_t file_end = naps_next_boundary(l, uncomp, mount);
    uint64_t uncomp_len = file_end > uncomp ? file_end - uncomp : 0;
    if (uncomp_len > DLC_UBLOCK_SIZE) uncomp_len = DLC_UBLOCK_SIZE;
    if (uncomp_len == 0) break;
    int64_t diff = (int64_t)recs[i + 1].coffset_mod - (int64_t)rec.coffset_mod;
    if (diff <= 0) diff += (int64_t)DLC_UBLOCK_SIZE;
    uint32_t comp = (uint32_t)diff;
    if (count == cap) {
      size_t ncap = cap ? cap * 2 : 64;
      UBlock *nb = realloc(blocks, ncap * sizeof(UBlock));
      if (!nb) { free(blocks); set_err(err, err_len, "out of memory for blocks"); return -1; }
      blocks = nb; cap = ncap;
    }
    UBlock *b = &blocks[count++];
    memset(b, 0, sizeof(*b));
    b->logical = uncomp;
    b->on_disk = on_disk;
    b->comp = comp;
    b->uncomp = (uint32_t)uncomp_len;
    b->kraken = naps_kraken(&rec) || comp != (uint32_t)uncomp_len;
    b->even_comp = naps_even_comp(&rec);
    b->flags = naps_kraken_flags(&rec);
    on_disk += comp;
    uncomp += uncomp_len;
    if (uncomp >= mount) break;
    i++;
  }
  if (inner_append_sparse(l, mount, &uncomp, &blocks, &count, &cap, err, err_len)) {
    free(blocks); return -1;
  }
  if (uncomp != mount) {
    free(blocks);
    set_err(err, err_len, "NAPS blocks cover 0x%llx bytes, mount size is 0x%llx",
            (unsigned long long)uncomp, (unsigned long long)mount);
    return -1;
  }
  *out = blocks; *out_count = count;
  return 0;
}

static int inner_open(InnerImage *im, OuterFile image, const uint8_t *naps_blob,
                      size_t naps_len, char *err, size_t err_len) {
  memset(im, 0, sizeof(*im));
  NapsLayout layout;
  if (naps_parse(naps_blob, naps_len, &layout, err, err_len)) return -1;
  uint64_t mount = naps_mount_size(&layout);
  if (mount == 0) {
    naps_free(&layout);
    set_err(err, err_len, "NAPS layout has no mount size entry");
    return -1;
  }
  UBlock *good = NULL;
  size_t good_count = 0;
  int success = 0;
  char problems[512] = {0};
  for (int i = 0; i < layout.candidate_count; ++i) {
    UBlock *blocks = NULL;
    size_t count = 0;
    char e2[256] = {0};
    if (inner_walk_blocks(&layout, layout.candidates[i].records,
                          layout.candidates[i].count, mount, &blocks, &count,
                          e2, sizeof(e2)) == 0) {
      success++;
      if (!good) {
        good = blocks;
        good_count = count;
      } else {
        free(blocks);
      }
    } else {
      size_t used = strlen(problems);
      snprintf(problems + used, sizeof(problems) - used, "%stable at 0x%zx: %s",
               used ? "; " : "", layout.candidates[i].start, e2);
    }
  }
  if (!good) {
    naps_free(&layout);
    set_err(err, err_len, "no NAPS layout maps the image completely (%s)", problems);
    return -1;
  }
  if (success > 1) {
    free(good);
    naps_free(&layout);
    set_err(err, err_len, "two NAPS CblockInfo placements both map the image");
    return -1;
  }
  for (size_t i = 0; i < good_count; ++i) {
    UBlock *b = &good[i];
    if (b->comp != 0 && (b->on_disk > image.size || b->comp > image.size - b->on_disk)) {
      set_err(err, err_len, "block at logical 0x%llx past inner image",
              (unsigned long long)b->logical);
      free(good);
      naps_free(&layout);
      return -1;
    }
  }
  im->blocks = good;
  im->block_count = good_count;
  im->boundaries = calloc(layout.file_count ? layout.file_count : 1, sizeof(uint64_t));
  if (!im->boundaries) {
    naps_free(&layout);
    inner_free(im);
    set_err(err, err_len, "out of memory for NAPS boundaries");
    return -1;
  }
  im->boundary_count = layout.file_count;
  for (size_t i = 0; i < layout.file_count; ++i)
    im->boundaries[i] = layout.file_offsets[i].uncompressed_offset;
  im->mount = mount;
  im->image = image;
  naps_free(&layout);
  return 0;
}

static bool inner_find_block(const InnerImage *im, uint64_t logical, size_t *out) {
  size_t lo = 0, hi = im->block_count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    if (im->blocks[mid].logical + im->blocks[mid].uncomp <= logical) lo = mid + 1;
    else hi = mid;
  }
  if (lo >= im->block_count || im->blocks[lo].logical > logical) return false;
  *out = lo;
  return true;
}

static int inner_load_block(InnerImage *im, size_t index, char *err,
                            size_t err_len) {
  if (im->cache_valid && im->cache_index == index) return 0;
  UBlock *b = &im->blocks[index];
  if (im->cache_out_cap < b->uncomp) {
    uint8_t *nb = realloc(im->cache_out, b->uncomp);
    if (!nb) { set_err(err, err_len, "out of memory for block"); return -1; }
    im->cache_out = nb; im->cache_out_cap = b->uncomp;
  }
  if (b->comp == 0) {
    memset(im->cache_out, 0, b->uncomp);
  } else {
    if (im->cache_payload_cap < b->comp) {
      uint8_t *nb = realloc(im->cache_payload, b->comp);
      if (!nb) { set_err(err, err_len, "out of memory for payload"); return -1; }
      im->cache_payload = nb; im->cache_payload_cap = b->comp;
    }
    if (outer_file_read(&im->image, b->on_disk, im->cache_payload, b->comp,
                        err, err_len))
      return -1;
    if (b->comp == b->uncomp) {
      memcpy(im->cache_out, im->cache_payload, b->uncomp);
    } else {
      int rc = sm_dlc_kraken_decode_block(im->cache_payload, b->comp, b->flags,
                                          b->even_comp, im->cache_out,
                                          b->uncomp);
      if (rc != 0) {
        set_err(err, err_len, "Kraken decode failed (%d) at logical 0x%llx stored 0x%llx %u->%u flags 0x%x even %u",
                rc, (unsigned long long)b->logical,
                (unsigned long long)b->on_disk, b->comp, b->uncomp, b->flags, b->even_comp);
        return -1;
      }
    }
  }
  im->cache_index = index;
  im->cache_valid = true;
  return 0;
}

static int inner_read_at(InnerImage *im, uint64_t logical, void *buf,
                         size_t len, char *err, size_t err_len) {
  uint8_t *out = buf;
  size_t done = 0;
  while (done < len) {
    uint64_t pos = logical + done;
    size_t idx;
    if (!inner_find_block(im, pos, &idx)) {
      set_err(err, err_len, "no block covers logical 0x%llx",
              (unsigned long long)pos);
      return -1;
    }
    UBlock *b = &im->blocks[idx];
    size_t within = (size_t)(pos - b->logical);
    size_t n = b->uncomp - within;
    if (n > len - done) n = len - done;
    if (inner_load_block(im, idx, err, err_len)) return -1;
    memcpy(out + done, im->cache_out + within, n);
    done += n;
  }
  return 0;
}

static uint64_t find_inner_superblock(const uint8_t *buf, size_t len,
                                      uint64_t mount) {
  if (len < 0x40) return UINT64_MAX;
  for (size_t off = 0; off + 0x40 <= len; off += 0x10000) {
    uint64_t version = rd_le64(buf + off);
    uint64_t magic = rd_le64(buf + off + 8);
    uint32_t bs = rd_le32(buf + off + 0x20);
    uint64_t count = rd_le64(buf + off + 0x30);
    uint64_t data_blocks = rd_le64(buf + off + 0x38);
    if (version == 2 && magic == DLC_PFS_MAGIC && count > 0 &&
        data_blocks * (uint64_t)bs == mount)
      return off;
  }
  return UINT64_MAX;
}

static int build_inner_tree(InnerImage *im, char *err, size_t err_len) {
  uint64_t meta_base = 0;
  for (size_t i = 0; i < im->boundary_count; ++i)
    if (im->boundaries[i] > 0 && im->boundaries[i] < im->mount &&
        im->boundaries[i] > meta_base)
      meta_base = im->boundaries[i];
  size_t first = 0;
  while (first < im->block_count &&
         im->blocks[first].logical + im->blocks[first].uncomp <= meta_base)
    first++;
  if (first >= im->block_count) {
    set_err(err, err_len, "no blocks after the last file");
    return -1;
  }
  im->tail_base = im->blocks[first].logical;
  uint64_t tail_len = im->mount - im->tail_base;
  if (tail_len > DLC_MAX_META_TAIL) {
    set_err(err, err_len, "inner metadata tail too large");
    return -1;
  }
  im->tail_len = (size_t)tail_len;
  im->tail = malloc(im->tail_len ? im->tail_len : 1);
  if (!im->tail) { set_err(err, err_len, "out of memory for metadata tail"); return -1; }
  if (inner_read_at(im, im->tail_base, im->tail, im->tail_len, err, err_len))
    return -1;
  uint64_t sb_off = find_inner_superblock(im->tail, im->tail_len, im->mount);
  if (sb_off == UINT64_MAX) {
    set_err(err, err_len, "no inner superblock covering mount size");
    return -1;
  }
  const uint8_t *sb = im->tail + sb_off;
  size_t block_size = rd_le32(sb + 0x20);
  uint64_t count = rd_le64(sb + 0x30);
  uint16_t mode = rd_le16(sb + 0x1c);
  if (block_size == 0 || (block_size & 0xfff) != 0 || count == 0 ||
      count > 1000000) {
    set_err(err, err_len, "invalid inner superblock");
    return -1;
  }
  if ((mode & 0x13) != 0x10) {
    set_err(err, err_len, "unsupported inner PFS mode 0x%x", mode);
    return -1;
  }
  size_t per_block = block_size / DLC_INNER_INODE_SIZE;
  if (per_block == 0) { set_err(err, err_len, "inner block too small"); return -1; }
  size_t table = (size_t)sb_off + block_size;
  im->inodes = calloc((size_t)count, sizeof(InnerInode));
  if (!im->inodes) { set_err(err, err_len, "out of memory for inner inodes"); return -1; }
  im->inode_count = (size_t)count;
  for (size_t i = 0; i < im->inode_count; ++i) {
    size_t at = table + (i / per_block) * block_size +
                (i % per_block) * DLC_INNER_INODE_SIZE;
    if (at + DLC_INNER_INODE_SIZE > im->tail_len) {
      set_err(err, err_len, "inner inode table is truncated");
      return -1;
    }
    const uint8_t *rec = im->tail + at;
    im->inodes[i].mode = rd_le16(rec);
    im->inodes[i].logical = rd_le64(rec + 0x60);
    im->inodes[i].size = rd_le64(rec + 8);
  }
  im->tree_block_size = block_size;
  im->tree_ready = true;
  return 0;
}


typedef struct {
  char *path;
  uint64_t logical, size;
} FileRecord;

static int inner_walk_dir(InnerImage *im, uint32_t ino, const char *path,
                          bool under_uroot, FileRecord **files, size_t *count,
                          size_t *cap, bool *seen, char *err, size_t err_len,
                          int depth) {
  if (depth > 64) { set_err(err, err_len, "inner directory too deep"); return -1; }
  if (ino >= im->inode_count) {
    set_err(err, err_len, "inner inode %u out of range", ino);
    return -1;
  }
  if (seen[ino]) return 0;
  seen[ino] = true;
  uint16_t mode = im->inodes[ino].mode;
  uint64_t dir_size = im->inodes[ino].size;
  uint64_t dir_logical = im->inodes[ino].logical;
  if ((mode & 0xf000) != 0x4000 || dir_size == 0 || dir_size > DLC_MAX_DIR_SIZE) {
    set_err(err, err_len, "inner inode %u is not a readable directory", ino);
    return -1;
  }
  uint8_t *bytes = malloc((size_t)dir_size);
  if (!bytes) { set_err(err, err_len, "out of memory for directory"); return -1; }
  if (dir_logical >= im->tail_base &&
      dir_logical + dir_size <= im->tail_base + im->tail_len) {
    memcpy(bytes, im->tail + (dir_logical - im->tail_base), (size_t)dir_size);
  } else if (inner_read_at(im, dir_logical, bytes, (size_t)dir_size, err, err_len)) {
    free(bytes); return -1;
  }
  Dirents d;
  dirents_init(&d, bytes, (size_t)dir_size, im->tree_block_size, err, err_len);
  int rc_out = 0;
  for (;;) {
    uint32_t child_ino, kind; const uint8_t *nm; size_t nlen;
    int rc = dirents_next(&d, &child_ino, &kind, &nm, &nlen);
    if (rc < 0) { rc_out = -1; break; }
    if (rc == 0) break;
    if ((nlen == 1 && nm[0] == '.') ||
        (nlen == 2 && nm[0] == '.' && nm[1] == '.')) continue;
    for (size_t i = 0; i < nlen; ++i)
      if (nm[i] == '/' || nm[i] == '\\' || nm[i] == ':') {
        set_err(err, err_len, "inner file name contains a path separator");
        rc_out = -1; break;
      }
    if (rc_out) break;
    if (child_ino >= im->inode_count) {
      set_err(err, err_len, "inner inode %u out of range", child_ino);
      rc_out = -1; break;
    }
    char *name = malloc(nlen + 1);
    if (!name) { set_err(err, err_len, "out of memory for name"); rc_out = -1; break; }
    memcpy(name, nm, nlen); name[nlen] = 0;
    bool is_uroot = path[0] == 0 && strcmp(name, "uroot") == 0;
    size_t plen = strlen(path);
    char *child_path = malloc((is_uroot ? 0 : plen + (plen ? 1 : 0) + nlen) + 1);
    if (!child_path) { free(name); set_err(err, err_len, "out of memory for path"); rc_out = -1; break; }
    if (is_uroot || plen == 0) strcpy(child_path, is_uroot ? "" : name);
    else { strcpy(child_path, path); strcat(child_path, "/"); strcat(child_path, name); }
    if (kind == 3) {
      if (inner_walk_dir(im, child_ino, child_path, under_uroot || is_uroot,
                         files, count, cap, seen, err, err_len, depth + 1))
        rc_out = -1;
    } else if (kind == 2 && under_uroot) {
      uint64_t logical = im->inodes[child_ino].logical;
      uint64_t size = im->inodes[child_ino].size;
      if (logical > im->mount || size > im->mount - logical) {
        set_err(err, err_len, "%s runs past inner image", child_path);
        rc_out = -1;
      } else {
        if (*count == *cap) {
          size_t ncap = *cap ? *cap * 2 : 32;
          FileRecord *nf = realloc(*files, ncap * sizeof(FileRecord));
          if (!nf) { set_err(err, err_len, "out of memory for files"); rc_out = -1; }
          else { *files = nf; *cap = ncap; }
        }
        if (!rc_out) {
          (*files)[*count].path = strdup(child_path);
          (*files)[*count].logical = logical;
          (*files)[*count].size = size;
          if (!(*files)[*count].path) { set_err(err, err_len, "out of memory for path"); rc_out = -1; }
          else (*count)++;
        }
      }
    }
    free(child_path);
    free(name);
    if (rc_out) break;
  }
  free(bytes);
  return rc_out;
}

static int inner_list_files(InnerImage *im, FileRecord **files,
                            size_t *count, char *err, size_t err_len) {
  *files = NULL; *count = 0;
  if (!im->tree_ready && build_inner_tree(im, err, err_len)) return -1;
  bool *seen = calloc(im->inode_count, sizeof(bool));
  if (!seen) { set_err(err, err_len, "out of memory for seen map"); return -1; }
  FileRecord *out = NULL; size_t n = 0, cap = 0;
  int rc = inner_walk_dir(im, 0, "", false, &out, &n, &cap, seen, err, err_len, 0);
  free(seen);
  if (rc) {
    for (size_t i = 0; i < n; ++i) free(out[i].path);
    free(out);
    return -1;
  }
  *files = out; *count = n;
  return 0;
}

static int inner_copy_file(InnerImage *im, const FileRecord *f, int out_fd,
                           char *err, size_t err_len) {
  uint64_t pos = f->logical;
  uint64_t end = f->logical + f->size;
  while (pos < end) {
    size_t idx;
    if (!inner_find_block(im, pos, &idx)) {
      set_err(err, err_len, "no block covers logical 0x%llx",
              (unsigned long long)pos);
      return -1;
    }
    UBlock *b = &im->blocks[idx];
    size_t within = (size_t)(pos - b->logical);
    size_t n = b->uncomp - within;
    if (n > end - pos) n = (size_t)(end - pos);
    if (inner_load_block(im, idx, err, err_len)) return -1;
    const uint8_t *src = im->cache_out + within;
    size_t done = 0;
    while (done < n) {
      ssize_t w = write(out_fd, src + done, n - done);
      if (w < 0) {
        if (errno == EINTR) continue;
        set_err(err, err_len, "write %s: %s", f->path, strerror(errno));
        return -1;
      }
      done += (size_t)w;
    }
    pos += n;
  }
  return 0;
}

static int mkdir_p(const char *path, char *err, size_t err_len) {
  char tmp[1024];
  size_t len = strlen(path);
  if (len == 0 || len >= sizeof(tmp)) {
    set_err(err, err_len, "path too long");
    return -1;
  }
  memcpy(tmp, path, len + 1);
  for (size_t i = 1; i <= len; ++i) {
    if (i == len || tmp[i] == '/') {
      char saved = tmp[i];
      tmp[i] = 0;
      if (tmp[0] && mkdir(tmp, 0777) != 0 && errno != EEXIST) {
        set_err(err, err_len, "mkdir %s: %s", tmp, strerror(errno));
        return -1;
      }
      tmp[i] = saved;
    }
  }
  return 0;
}

static bool safe_rel_path(const char *path) {
  if (!path || !path[0] || path[0] == '/') return false;
  const char *p = path;
  while (*p) {
    const char *slash = strchr(p, '/');
    size_t len = slash ? (size_t)(slash - p) : strlen(p);
    if (len == 0 || (len == 1 && p[0] == '.') ||
        (len == 2 && p[0] == '.' && p[1] == '.'))
      return false;
    if (!slash) break;
    p = slash + 1;
  }
  return true;
}

/* ---------------- CNT metadata container ---------------- */
#define DLC_CNT_HEADER_SIZE 0x80u
#define DLC_CNT_ENTRY_SIZE 0x20u
#define DLC_CNT_MAX_ENTRIES 4096u
#define DLC_CNT_ID_NAMES 0x0200u
#define DLC_CNT_ENCRYPTED 0x80000000u

static const char *cnt_well_known_name(uint32_t id) {
  switch (id) {
  case 0x0001: return "digests.bin";
  case 0x0010: return "entry_keys.bin";
  case 0x0020: return "image_key.bin";
  case 0x0080: return "general_digests.bin";
  case 0x0100: return "metas.bin";
  case 0x0200: return "entry_names.bin";
  case 0x0400: return "license.dat";
  case 0x0401: return "license.info";
  case 0x0402: return "nptitle.dat";
  case 0x040a: return "imagedigs.dat";
  case 0x1001: return "playgo-chunk.dat";
  case 0x1200: return "icon0.png";
  case 0x1220: return "pic0.png";
  case 0x1240: return "snd0.at9";
  case 0x1280: return "icon0.dds";
  case 0x12a0: return "pic0.dds";
  case 0x2000: return "param.json";
  case 0x2010: return "playgo-hash-table.dat";
  case 0x2011: return "playgo-ficm.dat";
  default: return NULL;
  }
}

static void cnt_entry_name(const uint8_t *names, size_t names_len,
                           uint32_t name_offset, uint32_t id, char *out,
                           size_t cap) {
  size_t len = 0;
  if (names && name_offset > 0 && name_offset < names_len) {
    while (name_offset + len < names_len && names[name_offset + len] != 0 &&
           len + 1 < cap) {
      out[len] = (char)names[name_offset + len];
      len++;
    }
  }
  out[len] = '\0';
  if (len == 0) {
    const char *known = cnt_well_known_name(id);
    if (known) {
      size_t klen = strlen(known);
      if (klen >= cap) klen = cap - 1;
      memcpy(out, known, klen);
      out[klen] = '\0';
    }
  }
  char *lead = out;
  while (*lead == '/' || *lead == '\\') lead++;
  if (lead != out) memmove(out, lead, strlen(lead) + 1);
  if (strncmp(out, "sce_sys/", 8) == 0)
    memmove(out, out + 8, strlen(out + 8) + 1);
}

static bool cnt_plain_rel_path(const char *path) {
  if (!path[0] || strchr(path, '\\') || strchr(path, ':')) return false;
  const char *p = path;
  for (;;) {
    const char *slash = strchr(p, '/');
    size_t len = slash ? (size_t)(slash - p) : strlen(p);
    if (len == 0 || (len == 1 && p[0] == '.') ||
        (len == 2 && p[0] == '.' && p[1] == '.'))
      return false;
    if (!slash) break;
    p = slash + 1;
  }
  return true;
}

static int extract_cnt_metadata(Src *src, const Fih *fih, const char *out_dir,
                                int (*filter)(const char *path, void *user),
                                void *user, char *err, size_t err_len) {
  uint8_t header[DLC_CNT_HEADER_SIZE];
  if (fih->cnt_offset == 0 || fih->cnt_offset > src->len ||
      src->len - fih->cnt_offset < DLC_CNT_HEADER_SIZE)
    return 0;
  if (src_read(src, fih->cnt_offset, header, sizeof(header), err, err_len))
    return -1;
  if (memcmp(header, "\x7f" "CNT", 4) != 0) return 0;
  uint32_t entry_count = rd_be32(header + 16);
  uint32_t table_offset = rd_be32(header + 24);
  uint64_t body_offset = rd_be64(header + 0x20);
  uint64_t body_size = rd_be64(header + 0x28);
  if (entry_count == 0 || entry_count > DLC_CNT_MAX_ENTRIES) {
    set_err(err, err_len, "implausible CNT entry count %u", entry_count);
    return -1;
  }
  if (body_offset > UINT64_MAX - body_size) {
    set_err(err, err_len, "CNT body range overflows");
    return -1;
  }
  uint64_t cnt_size = body_offset + body_size;
  if (cnt_size > src->len - fih->cnt_offset) {
    set_err(err, err_len, "CNT body 0x%llx outside package",
            (unsigned long long)cnt_size);
    return -1;
  }
  uint64_t table_bytes = (uint64_t)entry_count * DLC_CNT_ENTRY_SIZE;
  if ((uint64_t)table_offset > cnt_size ||
      table_bytes > cnt_size - (uint64_t)table_offset) {
    set_err(err, err_len, "CNT entry table outside container");
    return -1;
  }
  uint8_t *table = malloc((size_t)table_bytes);
  if (!table) {
    set_err(err, err_len, "out of memory for CNT table");
    return -1;
  }
  if (src_read(src, fih->cnt_offset + table_offset, table,
               (size_t)table_bytes, err, err_len)) {
    free(table);
    return -1;
  }
  uint8_t *names = NULL;
  size_t names_len = 0;
  for (uint32_t i = 0; i < entry_count; ++i) {
    const uint8_t *rec = table + (size_t)i * DLC_CNT_ENTRY_SIZE;
    uint32_t id = rd_be32(rec);
    uint32_t flags1 = rd_be32(rec + 8);
    uint32_t offset = rd_be32(rec + 16);
    uint32_t size = rd_be32(rec + 20);
    if (id != DLC_CNT_ID_NAMES || (flags1 & DLC_CNT_ENCRYPTED) || size == 0)
      continue;
    if ((uint64_t)offset > cnt_size || (uint64_t)size > cnt_size - offset) {
      set_err(err, err_len, "CNT names entry outside container");
      free(table);
      return -1;
    }
    names = malloc(size);
    if (!names) {
      set_err(err, err_len, "out of memory for CNT names");
      free(table);
      return -1;
    }
    if (src_read(src, fih->cnt_offset + offset, names, size, err, err_len)) {
      free(names);
      free(table);
      return -1;
    }
    names_len = size;
    break;
  }
  int rc = 0;
  for (uint32_t i = 0; i < entry_count && rc == 0; ++i) {
    const uint8_t *rec = table + (size_t)i * DLC_CNT_ENTRY_SIZE;
    uint32_t id = rd_be32(rec);
    uint32_t name_offset = rd_be32(rec + 4);
    uint32_t flags1 = rd_be32(rec + 8);
    uint32_t offset = rd_be32(rec + 16);
    uint32_t size = rd_be32(rec + 20);
    if (size == 0 || (flags1 & DLC_CNT_ENCRYPTED)) continue;
    char name[256];
    cnt_entry_name(names, names_len, name_offset, id, name, sizeof(name));
    if (!name[0] || (strcmp(name, "unnamed.bin") == 0 && id != 0x040au))
      continue;
    if (!cnt_plain_rel_path(name)) {
      set_err(err, err_len, "unsafe CNT entry name %s", name);
      rc = -1;
      break;
    }
    char rel[300];
    int rlen = snprintf(rel, sizeof(rel), "sce_sys/%s", name);
    if (rlen <= 0 || (size_t)rlen >= sizeof(rel)) {
      set_err(err, err_len, "CNT entry path too long");
      rc = -1;
      break;
    }
    if (filter && !filter(rel, user)) continue;
    if ((uint64_t)offset > cnt_size || (uint64_t)size > cnt_size - offset) {
      set_err(err, err_len, "CNT entry %s outside container", rel);
      rc = -1;
      break;
    }
    uint8_t *bytes = malloc(size);
    if (!bytes) {
      set_err(err, err_len, "out of memory for CNT entry");
      rc = -1;
      break;
    }
    if (src_read(src, fih->cnt_offset + offset, bytes, size, err, err_len)) {
      free(bytes);
      rc = -1;
      break;
    }
    char target[2048];
    int written = snprintf(target, sizeof(target), "%s/%s", out_dir, rel);
    if (written <= 0 || (size_t)written >= sizeof(target)) {
      set_err(err, err_len, "output path too long");
      free(bytes);
      rc = -1;
      break;
    }
    char dir[2048];
    snprintf(dir, sizeof(dir), "%s", target);
    char *slash = strrchr(dir, '/');
    if (slash) {
      *slash = 0;
      if (mkdir_p(dir, err, err_len)) {
        free(bytes);
        rc = -1;
        break;
      }
    }
    int fd = open(target, O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (fd < 0) {
      set_err(err, err_len, "create %s: %s", target, strerror(errno));
      free(bytes);
      rc = -1;
      break;
    }
    size_t done = 0;
    while (done < size) {
      ssize_t w = write(fd, bytes + done, size - done);
      if (w < 0) {
        if (errno == EINTR) continue;
        set_err(err, err_len, "write %s: %s", target, strerror(errno));
        rc = -1;
        break;
      }
      if (w == 0) {
        set_err(err, err_len, "write %s: no progress", target);
        rc = -1;
        break;
      }
      done += (size_t)w;
    }
    if (close(fd) != 0 && rc == 0) {
      set_err(err, err_len, "close %s: %s", target, strerror(errno));
      rc = -1;
    }
    free(bytes);
  }
  free(names);
  free(table);
  return rc;
}

int sm_dlc_extract_pkg(const char *pkg_path, const char *out_dir,
                       int (*filter)(const char *path, void *user),
                       void *user, char *err, size_t err_len) {
  Src src;
  if (src_open(&src, pkg_path, err, err_len)) return -1;
  Fih fih;
  if (fih_read(&src, &fih, err, err_len)) { src_close(&src); return -1; }
  OuterPfs outer;
  if (outer_open(&outer, &src, &fih, err, err_len)) { src_close(&src); return -1; }
  if (outer_mark_inner_image_blocks(&outer, err, err_len)) {
    outer_close(&outer);
    src_close(&src);
    return -1;
  }
  int rc = -1;
  uint8_t *naps_blob = NULL;
  OuterFile image;
  memset(&image, 0, sizeof(image));
  bool image_open = false;
  InnerImage inner;
  memset(&inner, 0, sizeof(inner));
  FileRecord *files = NULL;
  size_t file_count = 0;
  bool found = false;
  uint32_t ino = 0;
  if (outer_find(&outer, "pfs_image.dat", &ino, &found, err, err_len)) goto done;
  if (!found) { set_err(err, err_len, "outer PFS has no pfs_image.dat"); goto done; }
  if (outer_file_open(&outer, ino, &image, err, err_len)) goto done;
  image_open = true;
  if (outer_find(&outer, "naps_pkg_layout.dat", &ino, &found, err, err_len)) goto done;
  if (!found) { set_err(err, err_len, "outer PFS has no naps_pkg_layout.dat"); goto done; }
  OuterFile naps_file;
  if (outer_file_open(&outer, ino, &naps_file, err, err_len)) goto done;
  size_t naps_len = (size_t)naps_file.size;
  if (outer_read_all(&naps_file, &naps_blob, err, err_len)) {
    outer_file_close(&naps_file);
    goto done;
  }
  outer_file_close(&naps_file);
  if (inner_open(&inner, image, naps_blob, naps_len, err, err_len)) goto done;
  image_open = false;
  memset(&image, 0, sizeof(image));
  if (inner_list_files(&inner, &files, &file_count, err, err_len)) goto done;
  if (mkdir_p(out_dir, err, err_len)) goto done;
  if (extract_cnt_metadata(&src, &fih, out_dir, filter, user, err, err_len))
    goto done;
  for (size_t i = 0; i < file_count; ++i) {
    FileRecord *f = &files[i];
    if (!safe_rel_path(f->path)) {
      set_err(err, err_len, "unsafe inner path %s", f->path);
      goto done;
    }
    if (filter && !filter(f->path, user)) continue;
    char target[2048];
    int written = snprintf(target, sizeof(target), "%s/%s", out_dir, f->path);
    if (written <= 0 || (size_t)written >= sizeof(target)) {
      set_err(err, err_len, "output path too long");
      goto done;
    }
    char dir[2048];
    snprintf(dir, sizeof(dir), "%s", target);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = 0; if (mkdir_p(dir, err, err_len)) goto done; }
    int fd = open(target, O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (fd < 0) {
      set_err(err, err_len, "create %s: %s", target, strerror(errno));
      goto done;
    }
    int wrc = inner_copy_file(&inner, f, fd, err, err_len);
    close(fd);
    if (wrc) goto done;
  }
  rc = 0;
done:
  if (files) {
    for (size_t i = 0; i < file_count; ++i) free(files[i].path);
    free(files);
  }
  free(naps_blob);
  if (inner.image.blocks) inner_free(&inner);
  if (image_open) outer_file_close(&image);
  outer_close(&outer);
  src_close(&src);
  return rc;
}
