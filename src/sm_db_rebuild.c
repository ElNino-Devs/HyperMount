#include "sm_platform.h"

#include <dirent.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <pthread.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "sm_db_rebuild.h"
#include "sm_gameinfo.h"
#include "sm_limits.h"
#include "sm_log.h"
#include "sm_paths.h"
#include "sm_pkg.h"
#include "sm_runtime.h"

#define DB_REBUILD_APPINFO_PATH "/system_data/priv/mms/appinfo.db"
#define DB_REBUILD_SYS_APPMETA "/system_data/priv/appmeta"
#define DB_REBUILD_BACKUP_DIR "/data/hypermount/db-backups"
#define DB_REBUILD_MAX_USERS 16
#define DB_REBUILD_MAX_PARAM (2u * 1024u * 1024u)
#define DB_REBUILD_MAX_META_FILE (32u * 1024u * 1024u)
#define DB_REBUILD_APPINFO_DB "info"

static pthread_mutex_t g_db_rebuild_mutex = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
  char tid[MAX_TITLE_ID];
  int ps4;
  int internal;
  uint64_t pkg_size;
  char title[MAX_TITLE_NAME];
  char content_id[MAX_CONTENT_ID];
  char content_ver[64];
  char app_ver[32];
  char version[32];
  char category[16];
  char format[16];
  char svc[7][96];
  bool has_changeinfo;
  int64_t pt_param;
  int64_t rp_key;
  int64_t concept_id;
  int64_t attr;
  int64_t attr2;
  int64_t attr3;
  int64_t attr4;
  int64_t dds;
  int64_t parental;
  int64_t cat_type;
  int64_t badge;
  int64_t sysver;
  char pubtool[32];
  char sdk[48];
  char age_json[2048];
  char game_intent[1024];
  bool has_title[31];
  char titles[31][MAX_TITLE_NAME];
  char local_concept_id[48];
  char dl[64];
  char hub[80];
  char metadata_path[160];
  char org_root[96];
  char org_path[192];
  char icon0[288];
  char pic0[288];
  int64_t size_other;
  int64_t now;
  int64_t icon_ts;
  int64_t pic_ts;
  char nows[32];
  char mtime_s[32];
  int64_t new_access;
  int64_t new_sync;
  int64_t concept_sync;
  int n_users;
  unsigned uid[DB_REBUILD_MAX_USERS];
  int64_t icon_idx[DB_REBUILD_MAX_USERS];
  int64_t group_idx;
} rebuild_ctx_t;

typedef struct {
  char name[96];
  unsigned uid;
  char cicon_name[96];
  int64_t icon_idx;
} rebuild_user_t;

typedef struct {
  int n_users;
  rebuild_user_t users[DB_REBUILD_MAX_USERS];
  char group_tbl[96];
  int64_t group_idx;
} rebuild_schema_t;

typedef struct {
  char key[48];
  int is_str;
  int64_t i;
  char *s;
} rebuild_kv_t;

typedef struct {
  rebuild_kv_t v[180];
  int n;
} rebuild_kvs_t;

typedef struct {
  const char *col;
  int is_string;
  int required;
  int64_t i;
  const char *s;
} db_field_t;

typedef struct {
  int fd;
  uint64_t file_size;
  int ps4;
  uint64_t cnt_base;
  uint32_t entry_count;
  uint8_t *table;
  uint8_t *names;
  size_t names_len;
} pkg_catalog_t;

typedef struct {
  const uint8_t *data;
  size_t size;
  uint32_t key_off;
  uint32_t val_off;
  uint32_t count;
} sfo_view_t;

static const char *const k_rebuild_langs[31] = {
    "ja-JP", "en-US", "fr-FR", "es-ES", "de-DE", "it-IT", "nl-NL", "pt-PT",
    "ru-RU", "ko-KR", "zh-Hant", "zh-Hans", "fi-FI", "sv-SE", "da-DK",
    "no-NO", "pl-PL", "pt-BR", "en-GB", "tr-TR", "es-419", "ar-AE", "fr-CA",
    "cs-CZ", "hu-HU", "el-GR", "ro-RO", "th-TH", "vi-VN", "id-ID", "uk-UA"};

static const struct {
  const char *root;
  const char *org_root;
  int internal;
  int can_restore;
} k_pkg_roots[] = {
    {APP_BASE, APP_BASE, 1, 1},
    {"/mnt/ext1/user/app", "/mnt/ext1/user/app", 0, 1},
    {"/mnt/ext1/ps5/user/app", "/mnt/ext1/ps5/user/app", 0, 1},
    // Extended USB storage uses a different app.db layout; packages found
    // there are reported but not rewritten without a verified row pattern.
    {"/mnt/ext0/user/app", "/mnt/ext0/user/app", 0, 0},
    {"/mnt/ext0/ps5/user/app", "/mnt/ext0/ps5/user/app", 0, 0},
};

static uint32_t be32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint16_t le16(const uint8_t *p) {
  return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t le32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t le64(const uint8_t *p) {
  uint64_t value = 0;
  for (int i = 7; i >= 0; --i)
    value = (value << 8) | p[i];
  return value;
}

static int pread_exact(int fd, uint64_t offset, void *buffer, size_t size) {
  uint8_t *out = buffer;
  size_t done = 0;
  while (done < size) {
    ssize_t n = pread(fd, out + done, size - done, (off_t)(offset + done));
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      return n == 0 ? EIO : errno;
    done += (size_t)n;
  }
  return 0;
}

static int mkdir_p(const char *path) {
  if (!path || !path[0])
    return EINVAL;
  char tmp[MAX_PATH];
  size_t len = strlen(path);
  if (len >= sizeof(tmp))
    return ENAMETOOLONG;
  memcpy(tmp, path, len + 1u);
  while (len > 1 && tmp[len - 1] == '/')
    tmp[--len] = '\0';
  for (char *p = tmp + 1; *p; ++p) {
    if (*p != '/')
      continue;
    *p = '\0';
    if (mkdir(tmp, 0777) != 0 && errno != EEXIST)
      return errno;
    *p = '/';
  }
  if (mkdir(tmp, 0777) != 0 && errno != EEXIST)
    return errno;
  struct stat st;
  if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode))
    return ENOTDIR;
  return 0;
}

static int write_all(int fd, const uint8_t *data, size_t size) {
  size_t done = 0;
  while (done < size) {
    ssize_t n = write(fd, data + done, size - done);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      return n == 0 ? EIO : errno;
    done += (size_t)n;
  }
  return 0;
}

static int write_file_if_missing(const char *path, const uint8_t *data,
                                 size_t size) {
  struct stat st;
  if (stat(path, &st) == 0) {
    if (S_ISREG(st.st_mode) && st.st_size > 0)
      return 0;
    if (!S_ISREG(st.st_mode))
      return EEXIST;
  } else if (errno != ENOENT) {
    return errno;
  }
  char dir[MAX_PATH];
  size_t len = strlen(path);
  if (len >= sizeof(dir))
    return ENAMETOOLONG;
  memcpy(dir, path, len + 1u);
  char *slash = strrchr(dir, '/');
  if (slash) {
    *slash = '\0';
    int rc = mkdir_p(dir);
    if (rc)
      return rc;
  }
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0)
    return errno;
  int rc = write_all(fd, data, size);
  if (fsync(fd) != 0 && rc == 0)
    rc = errno;
  if (close(fd) != 0 && rc == 0)
    rc = errno;
  if (rc)
    unlink(path);
  return rc;
}

static int copy_regular_file(const char *src, const char *dst) {
  int in = open(src, O_RDONLY | O_NOFOLLOW);
  if (in < 0)
    return errno;
  struct stat st;
  if (fstat(in, &st) != 0 || !S_ISREG(st.st_mode)) {
    int rc = errno ? errno : EINVAL;
    close(in);
    return rc;
  }
  int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (out < 0) {
    int rc = errno;
    close(in);
    return rc;
  }
  int rc = 0;
  uint8_t *buffer = malloc(64u * 1024u);
  if (!buffer) {
    rc = ENOMEM;
  } else {
    for (;;) {
      ssize_t n = read(in, buffer, 64u * 1024u);
      if (n < 0 && errno == EINTR)
        continue;
      if (n < 0) {
        rc = errno;
        break;
      }
      if (n == 0)
        break;
      rc = write_all(out, buffer, (size_t)n);
      if (rc)
        break;
    }
  }
  free(buffer);
  if (fsync(out) != 0 && rc == 0)
    rc = errno;
  if (close(out) != 0 && rc == 0)
    rc = errno;
  if (close(in) != 0 && rc == 0)
    rc = errno;
  if (rc)
    unlink(dst);
  return rc;
}

static void format_utc_time(int64_t value, char out[32]) {
  time_t tt = (time_t)value;
  struct tm tm;
  gmtime_r(&tt, &tm);
  snprintf(out, 32, "%04d-%02d-%02d %02d:%02d:%02d.000",
           tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour,
           tm.tm_min, tm.tm_sec);
}

static bool add_result_item(sm_db_rebuild_result_t *result,
                            const char *title_id, const char *action,
                            const char *detail) {
  if (!result)
    return false;
  if (result->item_count == result->item_capacity) {
    size_t next = result->item_capacity ? result->item_capacity * 2u : 16u;
    sm_db_rebuild_item_t *items =
        realloc(result->items, next * sizeof(*items));
    if (!items)
      return false;
    result->items = items;
    result->item_capacity = next;
  }
  sm_db_rebuild_item_t *item = &result->items[result->item_count++];
  memset(item, 0, sizeof(*item));
  (void)strlcpy(item->title_id, title_id ? title_id : "", sizeof(item->title_id));
  (void)strlcpy(item->action, action ? action : "", sizeof(item->action));
  (void)strlcpy(item->detail, detail ? detail : "", sizeof(item->detail));
  return true;
}

void sm_db_rebuild_result_free(sm_db_rebuild_result_t *result) {
  if (!result)
    return;
  free(result->items);
  memset(result, 0, sizeof(*result));
}

static bool cat_entry_encrypted(const pkg_catalog_t *cat, const uint8_t *rec) {
  (void)cat;
  return (be32(rec + 8) & 0x80000000u) != 0;
}

static const char *cat_known_name(uint32_t id) {
  switch (id) {
  case 0x0001u: return "digests.bin";
  case 0x0010u: return "entry_keys.bin";
  case 0x0020u: return "image_key.bin";
  case 0x0080u: return "general_digests.bin";
  case 0x0100u: return "metas.bin";
  case 0x0200u: return "entry_names.bin";
  case 0x0400u: return "license.dat";
  case 0x0401u: return "license.info";
  case 0x0402u: return "nptitle.dat";
  case 0x040au: return "imagedigs.dat";
  case 0x1000u: return "param.sfo";
  case 0x1001u: return "playgo-chunk.dat";
  case 0x1004u: return "pronunciation.xml";
  case 0x1006u: return "pic1.png";
  case 0x100bu: return "shareparam.json";
  case 0x100du: return "save_data.png";
  case 0x1200u: return "icon0.png";
  case 0x1220u: return "pic0.png";
  case 0x1240u: return "snd0.at9";
  case 0x1260u: return "changeinfo/changeinfo.xml";
  case 0x1280u: return "icon0.dds";
  case 0x12a0u: return "pic0.dds";
  case 0x2000u: return "param.json";
  case 0x2010u: return "playgo-hash-table.dat";
  case 0x2011u: return "playgo-ficm.dat";
  default: return NULL;
  }
}

static void cat_entry_name(const pkg_catalog_t *cat, const uint8_t *rec,
                           char *out, size_t cap) {
  uint32_t id = be32(rec);
  uint32_t name_offset = be32(rec + 4);
  out[0] = '\0';
  if (cat->names && name_offset > 0 && name_offset < cat->names_len) {
    size_t len = 0;
    while (name_offset + len < cat->names_len &&
           cat->names[name_offset + len] != 0 && len + 1 < cap) {
      out[len] = (char)cat->names[name_offset + len];
      len++;
    }
    out[len] = '\0';
  }
  if (out[0] == '\0') {
    const char *known = cat_known_name(id);
    if (known)
      (void)strlcpy(out, known, cap);
  }
  const char *lead = out;
  while (*lead == '/' || *lead == '\\')
    lead++;
  if (lead != out)
    memmove(out, lead, strlen(lead) + 1u);
  if (strncmp(out, "sce_sys/", 8) == 0)
    memmove(out, out + 8, strlen(out + 8) + 1u);
}

static int cat_read_entry_data(const pkg_catalog_t *cat, const uint8_t *rec,
                               void *buffer, size_t capacity,
                               size_t *size_out) {
  uint32_t offset = be32(rec + 16);
  uint32_t size = be32(rec + 20);
  if (size_out)
    *size_out = size;
  if (cat_entry_encrypted(cat, rec) || size == 0)
    return 0;
  if (size > capacity)
    return ENOSPC;
  if (offset > cat->file_size - cat->cnt_base ||
      size > cat->file_size - cat->cnt_base - offset)
    return EINVAL;
  int rc = pread_exact(cat->fd, cat->cnt_base + offset, buffer, size);
  return rc;
}

static const uint8_t *cat_find_entry(const pkg_catalog_t *cat, uint32_t id,
                                     const char *name) {
  for (uint32_t i = 0; i < cat->entry_count; ++i) {
    const uint8_t *rec = cat->table + (size_t)i * 0x20u;
    if (id != 0 && be32(rec) != id)
      continue;
    if (!name)
      return rec;
    char actual[256];
    cat_entry_name(cat, rec, actual, sizeof(actual));
    if (strcmp(actual, name) == 0)
      return rec;
  }
  return NULL;
}

static int cat_open(pkg_catalog_t *cat, const char *path, char *err,
                    size_t err_len) {
  memset(cat, 0, sizeof(*cat));
  cat->fd = open(path, O_RDONLY | O_NOFOLLOW);
  if (cat->fd < 0) {
    if (err) snprintf(err, err_len, "open failed: %s", strerror(errno));
    return errno;
  }
  struct stat st;
  if (fstat(cat->fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
    if (err) snprintf(err, err_len, "not a regular package");
    close(cat->fd);
    cat->fd = -1;
    return EINVAL;
  }
  cat->file_size = (uint64_t)st.st_size;
  uint8_t header[0x100];
  if (cat->file_size < 0x100 ||
      pread_exact(cat->fd, 0, header, sizeof(header)) != 0) {
    if (err) snprintf(err, err_len, "short package header");
    close(cat->fd);
    cat->fd = -1;
    return EINVAL;
  }
  uint32_t magic = be32(header);
  if (magic == 0x7f434e54u) {
    cat->ps4 = 1;
    cat->cnt_base = 0;
  } else if (magic == 0x7f464948u) {
    cat->ps4 = 0;
    if (le16(header + 6) != 3u) {
      if (err) snprintf(err, err_len, "unsupported FIH version");
      close(cat->fd);
      cat->fd = -1;
      return EINVAL;
    }
    cat->cnt_base = le64(header + 0x58);
  } else {
    if (err) snprintf(err, err_len, "unsupported package magic");
    close(cat->fd);
    cat->fd = -1;
    return EINVAL;
  }
  if (cat->cnt_base > cat->file_size - 0x80u) {
    if (err) snprintf(err, err_len, "CNT header out of range");
    close(cat->fd);
    cat->fd = -1;
    return EINVAL;
  }
  uint8_t cnt[0x80];
  if (pread_exact(cat->fd, cat->cnt_base, cnt, sizeof(cnt)) != 0 ||
      be32(cnt) != 0x7f434e54u) {
    if (err) snprintf(err, err_len, "CNT header missing");
    close(cat->fd);
    cat->fd = -1;
    return EINVAL;
  }
  uint32_t count = be32(cnt + 16);
  uint32_t table_offset = be32(cnt + 24);
  if (count == 0 || count > 4096u) {
    if (err) snprintf(err, err_len, "bad CNT entry count");
    close(cat->fd);
    cat->fd = -1;
    return EINVAL;
  }
  uint64_t table_bytes = (uint64_t)count * 0x20u;
  if ((uint64_t)table_offset > cat->file_size - cat->cnt_base ||
      table_bytes > cat->file_size - cat->cnt_base - table_offset) {
    if (err) snprintf(err, err_len, "CNT table out of range");
    close(cat->fd);
    cat->fd = -1;
    return EINVAL;
  }
  cat->entry_count = count;
  cat->table = malloc((size_t)table_bytes);
  if (!cat->table) {
    close(cat->fd);
    cat->fd = -1;
    return ENOMEM;
  }
  if (pread_exact(cat->fd, cat->cnt_base + table_offset, cat->table,
                  (size_t)table_bytes) != 0) {
    if (err) snprintf(err, err_len, "CNT table read failed");
    free(cat->table);
    cat->table = NULL;
    close(cat->fd);
    cat->fd = -1;
    return EIO;
  }
  const uint8_t *names_rec = cat_find_entry(cat, 0x0200u, NULL);
  if (names_rec && !cat_entry_encrypted(cat, names_rec)) {
    uint32_t size = be32(names_rec + 20);
    uint32_t offset = be32(names_rec + 16);
    if (size > 0 && size <= 4u * 1024u * 1024u &&
        (uint64_t)offset <= cat->file_size - cat->cnt_base &&
        size <= cat->file_size - cat->cnt_base - offset) {
      cat->names = malloc(size);
      if (cat->names &&
          pread_exact(cat->fd, cat->cnt_base + offset, cat->names, size) == 0)
        cat->names_len = size;
      else {
        free(cat->names);
        cat->names = NULL;
        cat->names_len = 0;
      }
    }
  }
  return 0;
}

static void cat_close(pkg_catalog_t *cat) {
  if (cat->fd >= 0)
    close(cat->fd);
  free(cat->table);
  free(cat->names);
  memset(cat, 0, sizeof(*cat));
  cat->fd = -1;
}

static bool sfo_lookup(const sfo_view_t *sfo, const char *key, int *is_int,
                       char *out_str, size_t out_size, int64_t *out_int) {
  size_t key_len = strlen(key);
  for (uint32_t i = 0; i < sfo->count; ++i) {
    const uint8_t *entry = sfo->data + 20u + (size_t)i * 16u;
    uint16_t key_rel = le16(entry);
    uint16_t fmt = le16(entry + 2);
    uint32_t length = le32(entry + 4);
    uint32_t value_rel = le32(entry + 12);
    size_t key_pos = (size_t)sfo->key_off + key_rel;
    size_t value_pos = (size_t)sfo->val_off + value_rel;
    if (key_pos >= sfo->size || value_pos > sfo->size)
      continue;
    const uint8_t *name = sfo->data + key_pos;
    size_t name_space = sfo->size - key_pos;
    if (name_space <= key_len || memcmp(name, key, key_len) != 0 ||
        name[key_len] != '\0')
      continue;
    if (length > sfo->size - value_pos)
      return false;
    if (fmt == 0x0404u) {
      if (length < 4)
        return false;
      *is_int = 1;
      if (out_int)
        *out_int = (int64_t)le32(sfo->data + value_pos);
      return true;
    }
    if (fmt == 0x0204u || fmt == 0x0004u) {
      size_t n = 0;
      while (n < length && sfo->data[value_pos + n] != 0 &&
             n + 1 < out_size) {
        out_str[n] = (char)sfo->data[value_pos + n];
        n++;
      }
      out_str[n] = '\0';
      *is_int = 0;
      return true;
    }
    return false;
  }
  return false;
}

static bool sfo_parse_view(const uint8_t *data, size_t size, sfo_view_t *sfo) {
  if (size < 20u || memcmp(data, "\0PSF", 4u) != 0)
    return false;
  uint32_t keys = le32(data + 8);
  uint32_t values = le32(data + 12);
  uint32_t count = le32(data + 16);
  if (count > (size - 20u) / 16u || keys < 20u + (size_t)count * 16u ||
      keys >= values || values >= size)
    return false;
  sfo->data = data;
  sfo->size = size;
  sfo->key_off = keys;
  sfo->val_off = values;
  sfo->count = count;
  return true;
}

static bool sfo_get_string(const sfo_view_t *sfo, const char *key, char *out,
                           size_t out_size) {
  int is_int = 0;
  out[0] = '\0';
  if (!sfo_lookup(sfo, key, &is_int, out, out_size, NULL) || is_int)
    return false;
  return true;
}

static bool sfo_get_int(const sfo_view_t *sfo, const char *key, int64_t *out) {
  int is_int = 0;
  char tmp[64];
  if (!sfo_lookup(sfo, key, &is_int, tmp, sizeof(tmp), out))
    return false;
  return is_int != 0;
}

static bool json_get_string(struct json_object *object, const char *key,
                            char *out, size_t out_size) {
  struct json_object *value = NULL;
  if (!object || !json_object_is_type(object, json_type_object) ||
      !json_object_object_get_ex(object, key, &value) ||
      !json_object_is_type(value, json_type_string))
    return false;
  size_t length = (size_t)json_object_get_string_len(value);
  const char *text = json_object_get_string(value);
  if (length == 0 || length >= out_size || memchr(text, '\0', length))
    return false;
  memcpy(out, text, length);
  out[length] = '\0';
  return true;
}

static bool json_get_int(struct json_object *object, const char *key,
                         int64_t *out) {
  struct json_object *value = NULL;
  if (!object || !json_object_is_type(object, json_type_object) ||
      !json_object_object_get_ex(object, key, &value))
    return false;
  if (json_object_is_type(value, json_type_int)) {
    *out = json_object_get_int64(value);
    return true;
  }
  if (json_object_is_type(value, json_type_double)) {
    *out = (int64_t)json_object_get_double(value);
    return true;
  }
  if (json_object_is_type(value, json_type_string)) {
    const char *text = json_object_get_string(value);
    char *end = NULL;
    errno = 0;
    long long parsed = strtoll(text, &end, 0);
    if (errno || !end || *end)
      return false;
    *out = (int64_t)parsed;
    return true;
  }
  return false;
}

static void json_copy_compact(struct json_object *object, char *out,
                              size_t out_size, const char *fallback) {
  if (!out || out_size == 0)
    return;
  const char *text = object ? json_object_to_json_string_ext(
                                  object, JSON_C_TO_STRING_PLAIN)
                            : NULL;
  if (text && strlen(text) < out_size)
    (void)strlcpy(out, text, out_size);
  else
    (void)strlcpy(out, fallback ? fallback : "{}", out_size);
}

static bool json_find_title_name(struct json_object *root, const char *locale,
                                 char *out, size_t out_size) {
  struct json_object *localized = NULL;
  struct json_object *lang = NULL;
  struct json_object *value = NULL;
  if (!locale || !locale[0] || !out || out_size == 0)
    return false;
  if (!json_object_object_get_ex(root, "localizedParameters", &localized) ||
      !json_object_is_type(localized, json_type_object) ||
      !json_object_object_get_ex(localized, locale, &lang) ||
      !json_object_is_type(lang, json_type_object) ||
      !json_object_object_get_ex(lang, "titleName", &value) ||
      !json_object_is_type(value, json_type_string))
    return false;
  size_t length = (size_t)json_object_get_string_len(value);
  const char *text = json_object_get_string(value);
  if (length == 0 || length >= out_size || memchr(text, '\0', length))
    return false;
  memcpy(out, text, length);
  out[length] = '\0';
  return true;
}

static void ctx_set_common_paths(rebuild_ctx_t *ctx) {
  snprintf(ctx->local_concept_id, sizeof(ctx->local_concept_id),
           "cid:scp:%016llx", (unsigned long long)ctx->concept_id);
  snprintf(ctx->dl, sizeof(ctx->dl), "psgm:play?id=%s", ctx->tid);
  snprintf(ctx->hub, sizeof(ctx->hub), "pshome:gamehub?titleId=%s", ctx->tid);
  snprintf(ctx->metadata_path, sizeof(ctx->metadata_path), "%s/%s",
           APPMETA_BASE, ctx->tid);
  const char *org_root = ctx->org_root[0]
                             ? ctx->org_root
                             : (ctx->internal ? APP_BASE
                                              : "/mnt/ext1/user/app");
  snprintf(ctx->org_path, sizeof(ctx->org_path), "%s/%s", org_root,
           ctx->tid);
  ctx->now = (int64_t)time(NULL);
  format_utc_time(ctx->now, ctx->nows);
  format_utc_time(ctx->now + 2, ctx->mtime_s);
  ctx->icon_ts = ctx->now;
  ctx->pic_ts = ctx->now + 1;
  snprintf(ctx->icon0, sizeof(ctx->icon0), "%s/icon0.png?ts=%lld",
           ctx->metadata_path, (long long)ctx->icon_ts);
  snprintf(ctx->pic0, sizeof(ctx->pic0), "%s/pic0.dds?ts=%lld",
           ctx->metadata_path, (long long)ctx->pic_ts);
}

static bool is_valid_title_id(const char *title_id) {
  if (!title_id)
    return false;
  for (size_t i = 0; i < 4u; ++i)
    if (title_id[i] < 'A' || title_id[i] > 'Z')
      return false;
  for (size_t i = 4u; i < 9u; ++i)
    if (title_id[i] < '0' || title_id[i] > '9')
      return false;
  return title_id[9] == '\0' && strncmp(title_id, "NPXS", 4) != 0;
}

static int fill_ctx_ps5(const uint8_t *param, size_t param_len,
                        rebuild_ctx_t *ctx, char *err, size_t err_len) {
  struct json_tokener *tokener = json_tokener_new_ex(16);
  if (!tokener) {
    snprintf(err, err_len, "out of memory");
    return ENOMEM;
  }
  json_tokener_set_flags(tokener,
                         JSON_TOKENER_STRICT | JSON_TOKENER_VALIDATE_UTF8);
  struct json_object *root = json_tokener_parse_ex(tokener, (const char *)param,
                                                   (int)param_len);
  enum json_tokener_error jerr = json_tokener_get_error(tokener);
  size_t parsed = json_tokener_get_parse_end(tokener);
  json_tokener_free(tokener);
  if (!root || jerr != json_tokener_success ||
      !json_object_is_type(root, json_type_object)) {
    if (root)
      json_object_put(root);
    snprintf(err, err_len, "invalid param.json");
    return EINVAL;
  }
  while (parsed < param_len && isspace(param[parsed]))
    parsed++;
  if (parsed != param_len) {
    json_object_put(root);
    snprintf(err, err_len, "trailing param.json data");
    return EINVAL;
  }

  char tmp[MAX_CONTENT_ID];
  if (!json_get_string(root, "titleId", tmp, sizeof(tmp)) ||
      strcmp(tmp, ctx->tid) != 0) {
    json_object_put(root);
    snprintf(err, err_len, "titleId mismatch");
    return EINVAL;
  }
  if (!json_get_string(root, "contentId", ctx->content_id,
                       sizeof(ctx->content_id))) {
    json_object_put(root);
    snprintf(err, err_len, "missing contentId");
    return EINVAL;
  }
  if (!json_get_string(root, "contentVersion", ctx->content_ver,
                       sizeof(ctx->content_ver)) ||
      ctx->content_ver[0] == '\0') {
    (void)strlcpy(ctx->content_ver, ctx->app_ver, sizeof(ctx->content_ver));
  }
  if (ctx->content_ver[0] == '\0')
    (void)strlcpy(ctx->content_ver, "01.000.000", sizeof(ctx->content_ver));
  if (!json_get_int(root, "conceptId", &ctx->concept_id) ||
      ctx->concept_id <= 0) {
    json_object_put(root);
    snprintf(err, err_len, "missing conceptId");
    return EINVAL;
  }
  (void)json_get_int(root, "attribute", &ctx->attr);
  (void)json_get_int(root, "attribute2", &ctx->attr2);
  int64_t attr3 = 0, attr4 = 0;
  (void)json_get_int(root, "attribute3", &attr3);
  (void)json_get_int(root, "attribute4", &attr4);
  ctx->attr3 = attr3 << 16;
  ctx->attr4 = attr4 << 16;
  (void)json_get_int(root, "downloadDataSize", &ctx->dds);
  (void)json_get_int(root, "applicationCategoryType", &ctx->cat_type);
  ctx->badge = 1;
  (void)json_get_int(root, "contentBadgeType", &ctx->badge);

  struct json_object *age = NULL;
  if (json_object_object_get_ex(root, "ageLevel", &age) &&
      json_object_is_type(age, json_type_object)) {
    int64_t age_default = 0;
    (void)json_get_int(age, "default", &age_default);
    ctx->parental = age_default;
    json_copy_compact(age, ctx->age_json, sizeof(ctx->age_json),
                      "{\"default\":0}");
  } else {
    ctx->parental = 0;
    (void)strlcpy(ctx->age_json, "{\"default\":0}", sizeof(ctx->age_json));
  }
  struct json_object *intent = NULL;
  if (json_object_object_get_ex(root, "gameIntent", &intent) &&
      json_object_is_type(intent, json_type_object)) {
    json_copy_compact(intent, ctx->game_intent, sizeof(ctx->game_intent),
                      "{}");
  } else {
    (void)strlcpy(ctx->game_intent, "{}", sizeof(ctx->game_intent));
  }
  struct json_object *pubtools = NULL;
  char tool_version[32] = "0.00";
  if (json_object_object_get_ex(root, "pubtools", &pubtools) &&
      json_object_is_type(pubtools, json_type_object)) {
    (void)json_get_string(pubtools, "toolVersion", tool_version,
                          sizeof(tool_version));
  }
  (void)strlcpy(ctx->pubtool, tool_version[0] ? tool_version : "0.00",
                sizeof(ctx->pubtool));
  if (!json_get_string(root, "sdkVersion", ctx->sdk, sizeof(ctx->sdk)))
    (void)strlcpy(ctx->sdk, "0x0000000000000000", sizeof(ctx->sdk));
  char required_ver[64] = "0x0";
  (void)json_get_string(root, "requiredSystemSoftwareVersion", required_ver,
                        sizeof(required_ver));
  errno = 0;
  unsigned long long sysver = strtoull(required_ver, NULL, 16);
  ctx->sysver = errno ? 0 : (int64_t)sysver;

  char default_lang[32] = "en-US";
  struct json_object *localized = NULL;
  if (json_object_object_get_ex(root, "localizedParameters", &localized) &&
      json_object_is_type(localized, json_type_object))
    (void)json_get_string(localized, "defaultLanguage", default_lang,
                          sizeof(default_lang));
  if (!json_find_title_name(root, default_lang, ctx->title,
                            sizeof(ctx->title)) &&
      !json_find_title_name(root, "en-US", ctx->title, sizeof(ctx->title))) {
    if (localized && json_object_is_type(localized, json_type_object)) {
      json_object_object_foreach(localized, key, value) {
        (void)key;
        if (strcmp(key, "defaultLanguage") == 0 ||
            !json_object_is_type(value, json_type_object))
          continue;
        struct json_object *tn = NULL;
        if (json_object_object_get_ex(value, "titleName", &tn) &&
            json_object_is_type(tn, json_type_string) &&
            json_object_get_string_len(tn) > 0 &&
            (size_t)json_object_get_string_len(tn) < sizeof(ctx->title)) {
          (void)strlcpy(ctx->title, json_object_get_string(tn),
                        sizeof(ctx->title));
          break;
        }
      }
    }
  }
  if (ctx->title[0] == '\0')
    (void)strlcpy(ctx->title, ctx->tid, sizeof(ctx->title));
  for (int i = 0; i < 31; ++i) {
    if (i == 10 || i == 11)
      continue;
    if (json_find_title_name(root, k_rebuild_langs[i], ctx->titles[i],
                             sizeof(ctx->titles[i]))) {
      ctx->has_title[i] = true;
    } else if (i == 1) {
      (void)strlcpy(ctx->titles[i], ctx->title, sizeof(ctx->titles[i]));
      ctx->has_title[i] = true;
    }
  }
  json_object_put(root);
  ctx_set_common_paths(ctx);
  return 0;
}

static int fill_ctx_ps4(const sfo_view_t *sfo, rebuild_ctx_t *ctx, char *err,
                        size_t err_len) {
  char tmp[128];
  if (!sfo_get_string(sfo, "TITLE_ID", tmp, sizeof(tmp)) ||
      strcmp(tmp, ctx->tid) != 0) {
    snprintf(err, err_len, "TITLE_ID mismatch");
    return EINVAL;
  }
  if (!sfo_get_string(sfo, "CONTENT_ID", ctx->content_id,
                      sizeof(ctx->content_id)) ||
      ctx->content_id[0] == '\0') {
    snprintf(err, err_len, "missing CONTENT_ID");
    return EINVAL;
  }
  if (!sfo_get_string(sfo, "CATEGORY", ctx->category,
                      sizeof(ctx->category)) ||
      strcmp(ctx->category, "gd") != 0) {
    snprintf(err, err_len, "not a PS4 base game");
    return ENOENT;
  }
  if (!sfo_get_string(sfo, "TITLE", ctx->title, sizeof(ctx->title)) ||
      ctx->title[0] == '\0')
    (void)strlcpy(ctx->title, ctx->tid, sizeof(ctx->title));
  if (!sfo_get_string(sfo, "APP_VER", ctx->app_ver, sizeof(ctx->app_ver)) ||
      ctx->app_ver[0] == '\0')
    (void)strlcpy(ctx->app_ver, "01.00", sizeof(ctx->app_ver));
  if (!sfo_get_string(sfo, "VERSION", ctx->version, sizeof(ctx->version)) ||
      ctx->version[0] == '\0')
    (void)strlcpy(ctx->version, ctx->app_ver, sizeof(ctx->version));
  if (!sfo_get_string(sfo, "FORMAT", ctx->format, sizeof(ctx->format)) ||
      ctx->format[0] == '\0')
    (void)strlcpy(ctx->format, "obs", sizeof(ctx->format));
  (void)sfo_get_int(sfo, "ATTRIBUTE", &ctx->attr);
  (void)sfo_get_int(sfo, "ATTRIBUTE2", &ctx->attr2);
  (void)sfo_get_int(sfo, "PARENTAL_LEVEL", &ctx->parental);
  (void)sfo_get_int(sfo, "PT_PARAM", &ctx->pt_param);
  (void)sfo_get_int(sfo, "DOWNLOAD_DATA_SIZE", &ctx->dds);
  (void)sfo_get_int(sfo, "SYSTEM_VER", &ctx->sysver);
  (void)sfo_get_int(sfo, "REMOTE_PLAY_KEY_ASSIGN", &ctx->rp_key);
  for (int i = 0; i < 7; ++i) {
    char key[40];
    snprintf(key, sizeof(key), "SERVICE_ID_ADDCONT_ADD_%d", i + 1);
    if (!sfo_get_string(sfo, key, ctx->svc[i], sizeof(ctx->svc[i])))
      ctx->svc[i][0] = '\0';
  }
  for (int i = 0; i < 31; ++i) {
    char key[16];
    snprintf(key, sizeof(key), "TITLE_%02d", i);
    if (sfo_get_string(sfo, key, ctx->titles[i], sizeof(ctx->titles[i])) &&
        ctx->titles[i][0])
      ctx->has_title[i] = true;
  }
  (void)strlcpy(ctx->content_ver, ctx->app_ver, sizeof(ctx->content_ver));
  (void)strlcpy(ctx->pubtool, "0.00", sizeof(ctx->pubtool));
  (void)strlcpy(ctx->sdk, "0x0000000000000000", sizeof(ctx->sdk));
  ctx->cat_type = 61440;
  ctx->badge = 0;
  ctx_set_common_paths(ctx);
  return 0;
}

static bool metadata_name_allowed(const char *rel, bool *sysmeta) {
  if (!rel || !rel[0] || rel[0] == '/' || strchr(rel, '\\') ||
      strchr(rel, ':'))
    return false;
  const char *p = rel;
  for (;;) {
    const char *slash = strchr(p, '/');
    size_t len = slash ? (size_t)(slash - p) : strlen(p);
    if (len == 0 || (len == 1 && p[0] == '.') ||
        (len == 2 && p[0] == '.' && p[1] == '.'))
      return false;
    if (!slash)
      break;
    p = slash + 1;
  }
  *sysmeta = false;
  static const char *const top_names[] = {
      "param.json", "param.sfo", "icon0.png", "icon0.dds", "pic0.png",
      "pic0.dds", "pic1.png", "snd0.at9", "pronunciation.xml",
      "shareparam.json", "save_data.png", "playgo-scenario.json"};
  for (size_t i = 0; i < sizeof(top_names) / sizeof(top_names[0]); ++i) {
    if (strcmp(rel, top_names[i]) == 0) {
      if (strcmp(rel, "param.json") == 0 || strcmp(rel, "param.sfo") == 0)
        *sysmeta = true;
      return true;
    }
  }
  if (strcmp(rel, "changeinfo/changeinfo.xml") == 0)
    return true;
  if (strncmp(rel, "trophy2/", 8) == 0 || strncmp(rel, "uds/", 4) == 0) {
    *sysmeta = true;
    return true;
  }
  return false;
}

static int stage_metadata(const pkg_catalog_t *cat, rebuild_ctx_t *ctx) {
  int64_t blocks = 0;
  bool subdirs[16];
  memset(subdirs, 0, sizeof(subdirs));
  for (uint32_t i = 0; i < cat->entry_count; ++i) {
    const uint8_t *rec = cat->table + (size_t)i * 0x20u;
    if (cat_entry_encrypted(cat, rec))
      continue;
    uint32_t size = be32(rec + 20);
    if (size == 0 || size > DB_REBUILD_MAX_META_FILE)
      continue;
    char name[256];
    cat_entry_name(cat, rec, name, sizeof(name));
    bool sysmeta = false;
    if (!metadata_name_allowed(name, &sysmeta))
      continue;
    blocks += (int64_t)(((uint64_t)size + 65535u) / 65536u);
    const char *slash = strchr(name, '/');
    if (slash) {
      size_t n = (size_t)(slash - name);
      if (n < sizeof(subdirs) / sizeof(subdirs[0]))
        subdirs[n] = true;
    }
    uint8_t *data = malloc(size);
    if (!data)
      return ENOMEM;
    size_t read = 0;
    int rc = cat_read_entry_data(cat, rec, data, size, &read);
    if (rc == 0 && read == size) {
      char path[MAX_PATH];
      int n = snprintf(path, sizeof(path), "%s/%s/%s", APPMETA_BASE,
                       ctx->tid, name);
      if (n > 0 && (size_t)n < sizeof(path)) {
        rc = write_file_if_missing(path, data, size);
        if (rc)
          log_debug("  [DBREBUILD] metadata write failed: %s (%s)", path,
                    strerror(rc));
      }
      if (sysmeta) {
        n = snprintf(path, sizeof(path), "%s/%s/%s", DB_REBUILD_SYS_APPMETA,
                     ctx->tid, name);
        if (n > 0 && (size_t)n < sizeof(path)) {
          rc = write_file_if_missing(path, data, size);
          if (rc)
            log_debug("  [DBREBUILD] metadata write failed: %s (%s)", path,
                      strerror(rc));
        }
      }
    } else if (rc) {
      log_debug("  [DBREBUILD] metadata read failed: %s (%s)", name,
                strerror(rc));
    }
    free(data);
  }
  int64_t sub_count = 0;
  for (size_t i = 0; i < sizeof(subdirs) / sizeof(subdirs[0]); ++i)
    if (subdirs[i])
      sub_count++;
  ctx->size_other = (blocks + 1 + sub_count) * 65536LL;
  return 0;
}

/* -------------------------- DB helpers -------------------------- */

static int db_exec(sqlite3 *db, const char *sql) {
  char *err = NULL;
  int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
  if (rc != SQLITE_OK) {
    log_debug("  [DBREBUILD] SQL failed: %s (%.120s)",
              err ? err : sqlite3_errmsg(db), sql);
    sqlite3_free(err);
    return rc;
  }
  return SQLITE_OK;
}

static bool db_scalar_i64(sqlite3 *db, const char *sql, int64_t *out) {
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
    log_debug("  [DBREBUILD] query prepare failed: %s (%.120s)",
              sqlite3_errmsg(db), sql);
    return false;
  }
  int rc = sqlite3_step(stmt);
  bool ok = false;
  if (rc == SQLITE_ROW) {
    *out = sqlite3_column_int64(stmt, 0);
    ok = true;
  } else {
    log_debug("  [DBREBUILD] query step failed: %s (%.120s)",
              sqlite3_errmsg(db), sql);
  }
  sqlite3_finalize(stmt);
  return ok;
}

static bool safe_identifier(const char *name) {
  if (!name || !name[0])
    return false;
  for (const char *p = name; *p; ++p) {
    unsigned char c = (unsigned char)*p;
    if (!isalnum(c) && c != '_')
      return false;
  }
  return true;
}

static bool table_has_column(sqlite3 *db, const char *schema, const char *table,
                             const char *column) {
  if (!safe_identifier(table) || !safe_identifier(column))
    return false;
  char sql[256];
  if (schema)
    snprintf(sql, sizeof(sql), "PRAGMA %s.table_info(\"%s\")", schema, table);
  else
    snprintf(sql, sizeof(sql), "PRAGMA main.table_info(\"%s\")", table);
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
    return false;
  bool found = false;
  while (sqlite3_step(stmt) == SQLITE_ROW) {
    const unsigned char *name = sqlite3_column_text(stmt, 1);
    if (name && strcmp((const char *)name, column) == 0) {
      found = true;
      break;
    }
  }
  sqlite3_finalize(stmt);
  return found;
}

static bool db_table_exists(sqlite3 *db, const char *schema, const char *table) {
  char sql[256];
  if (schema)
    snprintf(sql, sizeof(sql),
             "SELECT 1 FROM %s.sqlite_master WHERE type='table' AND name=?1",
             schema);
  else
    snprintf(sql, sizeof(sql),
             "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1");
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
    return false;
  sqlite3_bind_text(stmt, 1, table, -1, SQLITE_TRANSIENT);
  bool exists = sqlite3_step(stmt) == SQLITE_ROW;
  sqlite3_finalize(stmt);
  return exists;
}

static bool db_title_exists(sqlite3 *db, const char *title_id) {
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2(db,
                         "SELECT 1 FROM tbl_contentinfo WHERE titleId=?1 LIMIT 1",
                         -1, &stmt, NULL) != SQLITE_OK)
    return false;
  sqlite3_bind_text(stmt, 1, title_id, -1, SQLITE_TRANSIENT);
  bool exists = sqlite3_step(stmt) == SQLITE_ROW;
  sqlite3_finalize(stmt);
  return exists;
}

static int insert_fields(sqlite3 *db, const char *schema, const char *table,
                         const db_field_t *fields, int count) {
  if (!safe_identifier(table) || count <= 0 || count > 64)
    return SQLITE_MISUSE;
  bool present[64];
  int cols = 0;
  for (int i = 0; i < count; ++i) {
    present[i] = table_has_column(db, schema, table, fields[i].col);
    if (!present[i]) {
      if (fields[i].required) {
        log_debug("  [DBREBUILD] missing required column %s.%s",
                  table, fields[i].col);
        return SQLITE_ERROR;
      }
      continue;
    }
    cols++;
  }
  if (!cols)
    return SQLITE_ERROR;
  char sql[2048];
  size_t used = 0;
  int n;
  if (schema)
    n = snprintf(sql, sizeof(sql), "INSERT INTO %s.\"%s\" (", schema, table);
  else
    n = snprintf(sql, sizeof(sql), "INSERT INTO main.\"%s\" (", table);
  if (n < 0 || (size_t)n >= sizeof(sql))
    return SQLITE_TOOBIG;
  used = (size_t)n;
  bool first = true;
  for (int i = 0; i < count; ++i) {
    if (!present[i])
      continue;
    n = snprintf(sql + used, sizeof(sql) - used, "%s\"%s\"",
                 first ? "" : ",", fields[i].col);
    if (n < 0 || used + (size_t)n >= sizeof(sql))
      return SQLITE_TOOBIG;
    used += (size_t)n;
    first = false;
  }
  n = snprintf(sql + used, sizeof(sql) - used, ") VALUES (");
  if (n < 0 || used + (size_t)n >= sizeof(sql))
    return SQLITE_TOOBIG;
  used += (size_t)n;
  first = true;
  for (int i = 0; i < count; ++i) {
    if (!present[i])
      continue;
    n = snprintf(sql + used, sizeof(sql) - used, "%s?",
                 first ? "" : ",");
    if (n < 0 || used + (size_t)n >= sizeof(sql))
      return SQLITE_TOOBIG;
    used += (size_t)n;
    first = false;
  }
  n = snprintf(sql + used, sizeof(sql) - used, ")");
  if (n < 0 || used + (size_t)n >= sizeof(sql))
    return SQLITE_TOOBIG;

  sqlite3_stmt *stmt = NULL;
  int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
  if (rc != SQLITE_OK) {
    log_debug("  [DBREBUILD] insert prepare failed: %s (%.160s)",
              sqlite3_errmsg(db), sql);
    return rc;
  }
  int index = 1;
  for (int i = 0; i < count; ++i) {
    if (!present[i])
      continue;
    if (fields[i].is_string) {
      if (fields[i].s)
        sqlite3_bind_text(stmt, index, fields[i].s, -1, SQLITE_TRANSIENT);
      else
        sqlite3_bind_null(stmt, index);
    } else {
      sqlite3_bind_int64(stmt, index, fields[i].i);
    }
    index++;
  }
  rc = sqlite3_step(stmt);
  if (rc != SQLITE_DONE) {
    log_debug("  [DBREBUILD] insert step failed: %s (%.160s)",
              sqlite3_errmsg(db), sql);
    sqlite3_finalize(stmt);
    return rc;
  }
  rc = sqlite3_finalize(stmt);
  return rc;
}

static int collect_tables_like(sqlite3 *db, const char *like,
                               char names[][96], int max_count, int *count_out) {
  sqlite3_stmt *stmt = NULL;
  int rc = sqlite3_prepare_v2(
      db,
      "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE ?1 "
      "ORDER BY name",
      -1, &stmt, NULL);
  if (rc != SQLITE_OK)
    return rc;
  sqlite3_bind_text(stmt, 1, like, -1, SQLITE_TRANSIENT);
  int count = 0;
  while (sqlite3_step(stmt) == SQLITE_ROW) {
    const unsigned char *name = sqlite3_column_text(stmt, 0);
    if (!name)
      continue;
    if (count >= max_count) {
      count = max_count + 1;
      break;
    }
    (void)strlcpy(names[count], (const char *)name, 96);
    count++;
  }
  sqlite3_finalize(stmt);
  *count_out = count;
  return SQLITE_OK;
}

static int discover_schema(sqlite3 *db, rebuild_schema_t *schema) {
  memset(schema, 0, sizeof(*schema));
  char names[DB_REBUILD_MAX_USERS + 1][96];
  int count = 0;
  int rc = collect_tables_like(db, "tbl_iconinfo_%", names,
                               DB_REBUILD_MAX_USERS + 1, &count);
  if (rc != SQLITE_OK || count < 1 || count > DB_REBUILD_MAX_USERS) {
    log_debug("  [DBREBUILD] bad tbl_iconinfo table count: %d", count);
    return EINVAL;
  }
  for (int i = 0; i < count; ++i) {
    const char *suffix = names[i] + strlen("tbl_iconinfo_");
    char *end = NULL;
    errno = 0;
    unsigned long long uid = strtoull(suffix, &end, 10);
    if (!suffix[0] || *end || errno || uid > 0xffffffffULL ||
        !safe_identifier(names[i])) {
      log_debug("  [DBREBUILD] invalid user table %s", names[i]);
      return EINVAL;
    }
    rebuild_user_t *user = &schema->users[schema->n_users];
    user->uid = (unsigned)uid;
    (void)strlcpy(user->name, names[i], sizeof(user->name));
    snprintf(user->cicon_name, sizeof(user->cicon_name),
             "tbl_concepticoninfo_%s", suffix);
    if (!safe_identifier(user->cicon_name) ||
        !db_table_exists(db, NULL, user->cicon_name)) {
      log_debug("  [DBREBUILD] missing table %s", user->cicon_name);
      return EINVAL;
    }
    schema->n_users++;
  }
  int64_t concept_tables = 0;
  if (!db_scalar_i64(db,
                     "SELECT count(*) FROM sqlite_master WHERE type='table' "
                     "AND name LIKE 'tbl_concepticoninfo_%'",
                     &concept_tables) ||
      concept_tables != schema->n_users) {
    log_debug("  [DBREBUILD] user tables mismatch");
    return EINVAL;
  }
  char groups[DB_REBUILD_MAX_USERS + 1][96];
  int group_count = 0;
  rc = collect_tables_like(db, "tbl_group_%", groups,
                           DB_REBUILD_MAX_USERS + 1, &group_count);
  if (rc != SQLITE_OK || group_count < 1 || group_count > DB_REBUILD_MAX_USERS) {
    log_debug("  [DBREBUILD] bad tbl_group table count: %d", group_count);
    return EINVAL;
  }
  for (int i = 0; i < group_count; ++i) {
    if (!safe_identifier(groups[i]))
      continue;
    char sql[256];
    snprintf(sql, sizeof(sql),
             "SELECT EXISTS(SELECT 1 FROM main.\"%s\" WHERE groupName='MyHome')",
             groups[i]);
    int64_t has_home = 0;
    if (db_scalar_i64(db, sql, &has_home) && has_home) {
      (void)strlcpy(schema->group_tbl, groups[i],
                    sizeof(schema->group_tbl));
      break;
    }
  }
  if (!schema->group_tbl[0])
    (void)strlcpy(schema->group_tbl, groups[0], sizeof(schema->group_tbl));
  if (!table_has_column(db, NULL, "tbl_contentinfo", "titleId") ||
      !table_has_column(db, NULL, "tbl_contentinfo", "contentId") ||
      !table_has_column(db, NULL, "tbl_contentinfo", "titleName") ||
      !table_has_column(db, NULL, "tbl_contentinfo", "metaDataPath") ||
      !table_has_column(db, NULL, "tbl_contentinfo", "contentLocation") ||
      !table_has_column(db, NULL, "tbl_contentinfo", "lastAccessIndex") ||
      !table_has_column(db, NULL, "tbl_contentinfo", "uninstallable") ||
      !table_has_column(db, NULL, "tbl_contentinfo", "icon0Info") ||
      !table_has_column(db, NULL, "tbl_contentinfo", "AppInfoJson")) {
    log_debug("  [DBREBUILD] tbl_contentinfo schema missing required columns");
    return EINVAL;
  }
  if (!db_table_exists(db, DB_REBUILD_APPINFO_DB, "tbl_appinfo") ||
      !db_table_exists(db, DB_REBUILD_APPINFO_DB, "tbl_conceptinfo")) {
    log_debug("  [DBREBUILD] appinfo.db tables missing");
    return EINVAL;
  }
  return 0;
}

static bool db_integrity_ok(sqlite3 *db, const char *schema) {
  char sql[128];
  if (schema)
    snprintf(sql, sizeof(sql), "PRAGMA %s.integrity_check", schema);
  else
    (void)strlcpy(sql, "PRAGMA main.integrity_check", sizeof(sql));
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
    return false;
  bool ok = false;
  int rc = sqlite3_step(stmt);
  if (rc == SQLITE_ROW) {
    const unsigned char *text = sqlite3_column_text(stmt, 0);
    ok = text && strcmp((const char *)text, "ok") == 0;
    if (ok && sqlite3_step(stmt) == SQLITE_ROW)
      ok = false;
  }
  sqlite3_finalize(stmt);
  return ok;
}

/* -------------------------- JSON/KV rows -------------------------- */

static void kvs_free(rebuild_kvs_t *kvs) {
  for (int i = 0; i < kvs->n; ++i)
    free(kvs->v[i].s);
  kvs->n = 0;
}

static void kv_i(rebuild_kvs_t *kvs, const char *key, int64_t value) {
  if (kvs->n >= (int)(sizeof(kvs->v) / sizeof(kvs->v[0])))
    return;
  rebuild_kv_t *entry = &kvs->v[kvs->n++];
  memset(entry, 0, sizeof(*entry));
  (void)strlcpy(entry->key, key, sizeof(entry->key));
  entry->is_str = 0;
  entry->i = value;
}

static void kv_s(rebuild_kvs_t *kvs, const char *key, const char *value) {
  if (kvs->n >= (int)(sizeof(kvs->v) / sizeof(kvs->v[0])))
    return;
  rebuild_kv_t *entry = &kvs->v[kvs->n++];
  memset(entry, 0, sizeof(*entry));
  (void)strlcpy(entry->key, key, sizeof(entry->key));
  entry->is_str = 1;
  entry->s = strdup(value ? value : "");
}

static const char *ctx_display_title(const rebuild_ctx_t *ctx) {
  if (ctx->has_title[1] && ctx->titles[1][0])
    return ctx->titles[1];
  return ctx->title;
}

static void build_appinfo_kvs(const rebuild_ctx_t *ctx, rebuild_kvs_t *kvs,
                              const char *md) {
  char key[48];
  kv_i(kvs, "#_access_index", ctx->new_access);
  for (int i = 0; i < ctx->n_users; ++i) {
    snprintf(key, sizeof(key), "#_access_index_%08x", ctx->uid[i]);
    kv_i(kvs, key, ctx->new_access - (ctx->n_users - 1) + i);
  }
  kv_i(kvs, "#_contents_status", 0);
  kv_s(kvs, "#_ctime", ctx->nows);
  kv_s(kvs, "#_install_time", ctx->nows);
  kv_s(kvs, "#_last_access_time", ctx->nows);
  for (int i = 0; i < ctx->n_users; ++i) {
    snprintf(key, sizeof(key), "#_last_access_time_%08x", ctx->uid[i]);
    kv_s(kvs, key, ctx->nows);
  }
  kv_s(kvs, "#_mtime", ctx->mtime_s);
  kv_s(kvs, "#_promote_time", ctx->nows);
  kv_i(kvs, "#_size", (int64_t)ctx->pkg_size);
  kv_i(kvs, "#_size_app_only", (int64_t)ctx->pkg_size);
  kv_i(kvs, "#exit_type", 0);
  if (!ctx->ps4) {
    kv_s(kvs, "AGE_LEVEL", ctx->age_json);
    kv_i(kvs, "APP_TYPE", 1);
    kv_i(kvs, "ATTRIBUTE", ctx->attr);
    kv_i(kvs, "ATTRIBUTE2", ctx->attr2);
    kv_i(kvs, "ATTRIBUTE3", ctx->attr3);
    kv_i(kvs, "ATTRIBUTE4", ctx->attr4);
    kv_i(kvs, "ATTRIBUTE_EXE", 0);
    kv_i(kvs, "ATTRIBUTE_INTERNAL", 0);
    kv_i(kvs, "CATEGORY_TYPE", ctx->cat_type);
    kv_i(kvs, "CONCEPT_ID", ctx->concept_id);
    kv_i(kvs, "CONTENT_BADGE_TYPE", ctx->badge);
    kv_s(kvs, "CONTENT_ID", ctx->content_id);
    kv_s(kvs, "CONTENT_VERSION", ctx->content_ver);
    kv_s(kvs, "DEEPLINK_URI", ctx->dl);
    kv_s(kvs, "HUBAPP_URI", ctx->hub);
    kv_i(kvs, "DISPLAYLOCATION", 138);
    kv_i(kvs, "DISP_LOCATION_1", 0);
    kv_i(kvs, "DISP_LOCATION_2", 0);
    kv_i(kvs, "DOWNLOAD_DATA_SIZE", ctx->dds);
    kv_i(kvs, "DOWNLOAD_DATA_SIZE_2", 0);
    kv_s(kvs, "GAME_INTENT", ctx->game_intent);
    kv_i(kvs, "MASS_SIZE", 0);
    kv_s(kvs, "METADATA_ID", md);
    kv_i(kvs, "NOTICE_SCREEN_VERSION", 0);
    kv_i(kvs, "PARENTAL_LEVEL", ctx->parental);
    kv_s(kvs, "PUBTOOL_VERSION", ctx->pubtool);
    kv_s(kvs, "SDK_VERSION", ctx->sdk);
    kv_i(kvs, "SERVICE_LAUNCH_BUTTON_KEY_CODE", 0);
    kv_i(kvs, "SYSTEM_VER_PPR", ctx->sysver);
    kv_s(kvs, "TITLE", ctx->title);
    for (int i = 0; i < 31; ++i) {
      if (i == 10 || i == 11 || !ctx->has_title[i] || !ctx->titles[i][0])
        continue;
      snprintf(key, sizeof(key), "TITLE_%02d", i);
      kv_s(kvs, key, ctx->titles[i]);
    }
    kv_s(kvs, "TITLE_ID", ctx->tid);
    kv_i(kvs, "USER_DEFINED_PARAM_1", 0);
    kv_i(kvs, "USER_DEFINED_PARAM_2", 0);
    kv_i(kvs, "USER_DEFINED_PARAM_3", 0);
    kv_i(kvs, "USER_DEFINED_PARAM_4", 0);
    kv_i(kvs, "_app_format_type", 1);
    kv_i(kvs, "_contents_ext_type", 0);
    kv_i(kvs, "_contents_location", 0);
    kv_i(kvs, "_current_slot", 0);
    kv_i(kvs, "_disable_live_detail", 0);
    kv_i(kvs, "_external_hdd_app_status", 0);
    kv_i(kvs, "_hdd_location", 0);
    kv_i(kvs, "_install_status", 0);
    kv_i(kvs, "_install_sub_status", 1);
    kv_i(kvs, "_install_version",
         (int64_t)(((uint64_t)kernel_get_fw_version() << 32) | 1u));
    kv_i(kvs, "_is_need_calculation_size", 0);
    kv_i(kvs, "_large_pkg_type", 0);
    kv_s(kvs, "_local_concept_id", ctx->local_concept_id);
    kv_i(kvs, "_m2_device_id", ctx->internal ? 0 : 1);
    kv_s(kvs, "_metadata_path", ctx->metadata_path);
    kv_i(kvs, "_not_install_sub_status", 0);
    kv_s(kvs, "_org_path", ctx->org_path);
    kv_i(kvs, "_path_changeinfo_info", 0);
    kv_i(kvs, "_path_icon0_info", -8070450532247928832LL);
    kv_i(kvs, "_path_icon0_info_time_stamp", ctx->icon_ts);
    kv_i(kvs, "_path_info", 0);
    kv_i(kvs, "_path_info_2", 0);
    kv_i(kvs, "_path_pic0_info", -6917529027641081856LL);
    kv_i(kvs, "_path_pic0_info_time_stamp", ctx->pic_ts);
    kv_i(kvs, "_path_promotion0_info", 0);
    kv_i(kvs, "_primary_title_sort", 197637);
    kv_i(kvs, "_ps_platform", 0);
    kv_i(kvs, "_size_other_hdd", ctx->internal ? 0 : ctx->size_other);
    kv_i(kvs, "_sort_priority", 100);
    kv_s(kvs, "_uninstall_recommend_atime", ctx->mtime_s);
    kv_i(kvs, "_uninstallable", 1);
    kv_i(kvs, "_view_category", 0);
    kv_i(kvs, "sync_index", ctx->new_sync);
  } else {
    kv_i(kvs, "APP_TYPE", 1);
    kv_s(kvs, "APP_VER", ctx->app_ver);
    kv_i(kvs, "ATTRIBUTE", ctx->attr);
    kv_i(kvs, "ATTRIBUTE2", ctx->attr2);
    kv_i(kvs, "ATTRIBUTE_INTERNAL", 0);
    kv_s(kvs, "CATEGORY", ctx->category);
    kv_i(kvs, "CATEGORY_TYPE", 61440);
    kv_i(kvs, "CONCEPT_ID", ctx->concept_id);
    kv_s(kvs, "CONTENT_ID", ctx->content_id);
    kv_s(kvs, "DEEPLINK_URI", ctx->dl);
    kv_i(kvs, "DISPLAYLOCATION", 138);
    kv_i(kvs, "DISP_LOCATION_1", 0);
    kv_i(kvs, "DISP_LOCATION_2", 0);
    kv_i(kvs, "DOWNLOAD_DATA_SIZE", ctx->dds);
    kv_s(kvs, "FORMAT", ctx->format);
    kv_s(kvs, "HUBAPP_URI", ctx->hub);
    kv_s(kvs, "METADATA_ID", md);
    kv_i(kvs, "PARENTAL_LEVEL", ctx->parental);
    kv_i(kvs, "PT_PARAM", ctx->pt_param);
    kv_i(kvs, "PUBTOOL_VERSION", 0);
    kv_i(kvs, "REMOTE_PLAY_KEY_ASSIGN", ctx->rp_key);
    for (int i = 0; i < 7; ++i) {
      snprintf(key, sizeof(key), "SERVICE_ID_ADDCONT_ADD_%d", i + 1);
      if (ctx->svc[i][0])
        kv_s(kvs, key, ctx->svc[i]);
      else
        kv_i(kvs, key, 0);
    }
    kv_i(kvs, "SYSTEM_VER", ctx->sysver);
    kv_s(kvs, "TITLE", ctx->title);
    for (int i = 0; i < 31; ++i) {
      if (!ctx->has_title[i] || !ctx->titles[i][0])
        continue;
      snprintf(key, sizeof(key), "TITLE_%02d", i);
      kv_s(kvs, key, ctx->titles[i]);
    }
    kv_s(kvs, "TITLE_ID", ctx->tid);
    kv_i(kvs, "USER_DEFINED_PARAM_1", 0);
    kv_i(kvs, "USER_DEFINED_PARAM_2", 0);
    kv_i(kvs, "USER_DEFINED_PARAM_3", 0);
    kv_i(kvs, "USER_DEFINED_PARAM_4", 0);
    kv_s(kvs, "VERSION", ctx->version);
    kv_i(kvs, "_app_format_type", 0);
    kv_i(kvs, "_contents_ext_type", 0);
    kv_i(kvs, "_contents_location", 0);
    kv_i(kvs, "_current_slot", 0);
    kv_i(kvs, "_disable_live_detail", 0);
    kv_i(kvs, "_external_hdd_app_status", 0);
    kv_i(kvs, "_hdd_location", 0);
    kv_i(kvs, "_install_status", 0);
    kv_i(kvs, "_install_sub_status", 1);
    kv_i(kvs, "_install_version",
         (int64_t)(((uint64_t)kernel_get_fw_version() << 32) | 1u));
    kv_i(kvs, "_is_need_calculation_size", 0);
    kv_i(kvs, "_large_pkg_type", 0);
    kv_s(kvs, "_local_concept_id", ctx->local_concept_id);
    kv_i(kvs, "_m2_device_id", ctx->internal ? 0 : 1);
    kv_s(kvs, "_metadata_path", ctx->metadata_path);
    kv_i(kvs, "_not_install_sub_status", 0);
    kv_s(kvs, "_org_path", ctx->org_path);
    kv_i(kvs, "_path_changeinfo_info",
         ctx->has_changeinfo ? INT64_MIN : 0);
    kv_i(kvs, "_path_icon0_info", -8070450532247928832LL);
    kv_i(kvs, "_path_icon0_info_time_stamp", ctx->icon_ts);
    kv_i(kvs, "_path_info", 0);
    kv_i(kvs, "_path_info_2", 0);
    kv_i(kvs, "_path_pic0_info", -6917529027641081856LL);
    kv_i(kvs, "_path_pic0_info_time_stamp", ctx->pic_ts);
    kv_i(kvs, "_path_promotion0_info", 0);
    kv_i(kvs, "_primary_title_sort", 132101);
    kv_i(kvs, "_ps_platform", 1);
    kv_i(kvs, "_size_other_hdd", ctx->internal ? 0 : ctx->size_other);
    kv_i(kvs, "_sort_priority", 100);
    kv_s(kvs, "_uninstall_recommend_atime", ctx->mtime_s);
    kv_i(kvs, "_uninstallable", 1);
    kv_i(kvs, "_view_category", 0);
    kv_i(kvs, "sync_index", ctx->new_sync);
  }
}

static void build_concept_kvs(const rebuild_ctx_t *ctx, rebuild_kvs_t *kvs) {
  char key[48];
  const char *base_title = ctx_display_title(ctx);
  kv_i(kvs, "concept_id", ctx->concept_id);
  kv_s(kvs, "concept_name", ctx->ps4 ? ctx->title : base_title);
  for (int i = 0; i < 31; ++i) {
    if (!ctx->has_title[i] || !ctx->titles[i][0])
      continue;
    if (!ctx->ps4 && (i == 10 || i == 11))
      continue;
    snprintf(key, sizeof(key), "concept_name_%02d", i);
    kv_s(kvs, key, ctx->titles[i]);
  }
  kv_i(kvs, "content_type", 2);
  kv_i(kvs, "contents_location", 1);
  kv_i(kvs, "contents_status", 1);
  kv_s(kvs, "deeplink_uri", ctx->dl);
  kv_i(kvs, "display_location", 138);
  kv_i(kvs, "external_hdd_app_status", 1);
  kv_i(kvs, "hdd_location", 1);
  kv_s(kvs, "hubapp_uri", ctx->hub);
  kv_i(kvs, "install_status", 66049);
  kv_s(kvs, "install_time", ctx->nows);
  kv_s(kvs, "last_access_date", ctx->nows);
  kv_i(kvs, "last_access_index", ctx->new_access);
  kv_s(kvs, "metadata_path", ctx->metadata_path);
  kv_i(kvs, "operation_capability", 2);
  kv_i(kvs, "path_icon0_info", -8070450532247928832LL);
  kv_i(kvs, "path_icon0_info_time_stamp", ctx->icon_ts);
  kv_i(kvs, "path_info", 0);
  kv_i(kvs, "path_info_2", 0);
  kv_i(kvs, "path_pic0_info", -6917529027641081856LL);
  kv_i(kvs, "path_pic0_info_time_stamp", ctx->pic_ts);
  kv_s(kvs, "primary_title_id", ctx->tid);
  kv_s(kvs, "promote_time", ctx->nows);
  kv_i(kvs, "sort_priority", 100);
  kv_i(kvs, "sync_index", ctx->concept_sync);
  kv_i(kvs, "total_size", (int64_t)ctx->pkg_size);
}

static char *kvs_to_appinfo_json(const rebuild_kvs_t *kvs) {
  struct json_object *root = json_object_new_object();
  if (!root)
    return NULL;
  for (int i = 0; i < kvs->n; ++i) {
    const rebuild_kv_t *entry = &kvs->v[i];
    struct json_object *value =
        entry->is_str ? json_object_new_string(entry->s ? entry->s : "")
                      : json_object_new_int64(entry->i);
    if (!value ||
        json_object_object_add_ex(root, entry->key, value,
                                  JSON_C_OBJECT_ADD_CONSTANT_KEY) != 0) {
      if (value)
        json_object_put(value);
      json_object_put(root);
      return NULL;
    }
  }
  const char *text = json_object_to_json_string_ext(root,
                                                     JSON_C_TO_STRING_PLAIN);
  char *copy = text ? strdup(text) : NULL;
  json_object_put(root);
  return copy;
}

static char *kvs_to_concept_json(const rebuild_kvs_t *kvs) {
  struct json_object *root = json_object_new_object();
  struct json_object *fields = json_object_new_array();
  if (!root || !fields) {
    if (root) json_object_put(root);
    if (fields) json_object_put(fields);
    return NULL;
  }
  for (int i = 0; i < kvs->n; ++i) {
    const rebuild_kv_t *entry = &kvs->v[i];
    struct json_object *field = json_object_new_object();
    if (!field)
      goto fail;
    int ok = json_object_object_add_ex(
                 field, "data",
                 entry->is_str
                     ? json_object_new_string(entry->s ? entry->s : "")
                     : json_object_new_int64(entry->i),
                 JSON_C_OBJECT_ADD_CONSTANT_KEY) == 0 &&
             json_object_object_add_ex(field, "key",
                                       json_object_new_string(entry->key),
                                       JSON_C_OBJECT_ADD_CONSTANT_KEY) == 0 &&
             json_object_object_add_ex(
                 field, "size",
                 json_object_new_int(entry->is_str
                                         ? (int)strlen(entry->s ? entry->s : "")
                                         : 8),
                 JSON_C_OBJECT_ADD_CONSTANT_KEY) == 0 &&
             json_object_object_add_ex(field, "type",
                                       json_object_new_int(entry->is_str ? 2 : 0),
                                       JSON_C_OBJECT_ADD_CONSTANT_KEY) == 0;
    if (!ok) {
      json_object_put(field);
      goto fail;
    }
    if (json_object_array_add(fields, field) != 0) {
      json_object_put(field);
      goto fail;
    }
  }
  if (json_object_object_add_ex(root, "field_list", fields,
                                JSON_C_OBJECT_ADD_CONSTANT_KEY) != 0)
    goto fail;
  fields = NULL;
  struct json_object *zero = json_object_new_int(0);
  if (!zero ||
      json_object_object_add_ex(root, "mimeType", zero,
                                JSON_C_OBJECT_ADD_CONSTANT_KEY) != 0)
    goto fail;
  zero = json_object_new_int(0);
  if (!zero ||
      json_object_object_add_ex(root, "mimeTypeFormatVersion", zero,
                                JSON_C_OBJECT_ADD_CONSTANT_KEY) != 0)
    goto fail;
  zero = json_object_new_int(0);
  if (!zero ||
      json_object_object_add_ex(root, "parserId", zero,
                                JSON_C_OBJECT_ADD_CONSTANT_KEY) != 0)
    goto fail;
  zero = json_object_new_int(0);
  if (!zero ||
      json_object_object_add_ex(root, "promoterFormatVersion", zero,
                                JSON_C_OBJECT_ADD_CONSTANT_KEY) != 0)
    goto fail;
  const char *text = json_object_to_json_string_ext(root,
                                                     JSON_C_TO_STRING_PLAIN);
  char *copy = text ? strdup(text) : NULL;
  json_object_put(root);
  return copy;
fail:
  if (fields)
    json_object_put(fields);
  json_object_put(root);
  return NULL;
}

static uint32_t fnv1a32(const char *text) {
  uint32_t hash = 2166136261u;
  for (; text && *text; ++text) {
    hash ^= (unsigned char)*text;
    hash *= 16777619u;
  }
  return hash;
}

static int64_t gen_ps4_concept_id(sqlite3 *db, const char *title_id) {
  uint64_t candidate =
      0x40000000ULL | (uint64_t)(fnv1a32(title_id) & 0x3FFFFFFFu);
  for (int tries = 0; tries < 4096; ++tries, candidate++) {
    char sql[256];
    snprintf(sql, sizeof(sql),
             "SELECT (SELECT count(*) FROM tbl_contentinfo WHERE conceptId=%lld)"
             "+(SELECT count(*) FROM tbl_conceptmetadata WHERE conceptId=%lld)",
             (long long)candidate, (long long)candidate);
    int64_t count = -1;
    if (db_scalar_i64(db, sql, &count) && count == 0)
      return (int64_t)candidate;
  }
  return -1;
}

static int insert_contentinfo(sqlite3 *db, const rebuild_ctx_t *ctx,
                              const char *appinfo_json) {
  if (ctx->ps4) {
    db_field_t fields[] = {
        {"titleId", 1, 1, 0, ctx->tid},
        {"contentId", 1, 1, 0, ctx->content_id},
        {"titleName", 1, 1, 0, ctx->title},
        {"metaDataPath", 1, 1, 0, ctx->metadata_path},
        {"lastAccessTime", 1, 1, 0, ctx->nows},
        {"contentStatus", 0, 0, 0, NULL},
        {"contentLocation", 0, 1, 0, NULL},
        {"ps4parentalLevel", 0, 0, ctx->parental, NULL},
        {"sortPriority", 0, 0, 100, NULL},
        {"pathInfo", 0, 0, 0, NULL},
        {"lastAccessIndex", 0, 1, ctx->new_access, NULL},
        {"dispLocation", 0, 1, 138, NULL},
        {"uninstallable", 0, 1, 1, NULL},
        {"ps4contentType", 0, 0, 0, NULL},
        {"pathInfo2", 0, 0, 0, NULL},
        {"size", 0, 0, (int64_t)ctx->pkg_size, NULL},
        {"promoteTime", 1, 0, 0, ctx->nows},
        {"installTime", 1, 0, 0, ctx->nows},
        {"viewCategory", 1, 1, 0, "game"},
        {"ps4disableLiveDetail", 0, 0, 0, NULL},
        {"ps4serviceIdAddCont1", 1, 0, 0, ctx->svc[0][0] ? ctx->svc[0] : NULL},
        {"ps4serviceIdAddCont2", 1, 0, 0, ctx->svc[1][0] ? ctx->svc[1] : NULL},
        {"ps4serviceIdAddCont3", 1, 0, 0, ctx->svc[2][0] ? ctx->svc[2] : NULL},
        {"ps4serviceIdAddCont4", 1, 0, 0, ctx->svc[3][0] ? ctx->svc[3] : NULL},
        {"ps4serviceIdAddCont5", 1, 0, 0, ctx->svc[4][0] ? ctx->svc[4] : NULL},
        {"ps4serviceIdAddCont6", 1, 0, 0, ctx->svc[5][0] ? ctx->svc[5] : NULL},
        {"ps4serviceIdAddCont7", 1, 0, 0, ctx->svc[6][0] ? ctx->svc[6] : NULL},
        {"hddLocation", 0, 0, 0, NULL},
        {"externalHddAppStatus", 0, 0, 0, NULL},
        {"mTime", 1, 0, 0, ctx->mtime_s},
        {"sizeOtherHdd", 0, 0, ctx->internal ? 0 : ctx->size_other, NULL},
        {"appFormatType", 0, 0, 0, NULL},
        {"categoryType", 0, 0, 61440, NULL},
        {"ps4Attribute", 0, 0, ctx->attr, NULL},
        {"attributeInternal", 0, 0, 0, NULL},
        {"conceptId", 0, 1, ctx->concept_id, NULL},
        {"localConceptId", 1, 1, 0, ctx->local_concept_id},
        {"pprDeeplinkUri", 1, 0, 0, ctx->dl},
        {"pprHubAppUri", 1, 0, 0, ctx->hub},
        {"platform", 0, 1, 1, NULL},
        {"installStatus", 0, 0, 0, NULL},
        {"icon0Info", 1, 1, 0, ctx->icon0},
        {"pic0Info", 1, 0, 0, ctx->pic0},
        {"discStatus", 0, 0, 0, NULL},
        {"isTitleDiscInserted", 0, 0, 0, NULL},
        {"appType", 0, 0, 1, NULL},
        {"primaryTitleSort", 0, 0, 132101, NULL},
        {"appinfoContentType", 0, 0, 1, NULL},
        {"contentBadgeType", 0, 0, 0, NULL},
        {"is3rdPartyVideoApp", 0, 0, 0, NULL},
        {"packageLocation", 0, 0, 1, NULL},
        {"AppInfoJson", 1, 1, 0, appinfo_json},
    };
    return insert_fields(db, NULL, "tbl_contentinfo", fields,
                         (int)(sizeof(fields) / sizeof(fields[0])));
  }
  db_field_t fields[] = {
      {"titleId", 1, 1, 0, ctx->tid},
      {"contentId", 1, 1, 0, ctx->content_id},
      {"titleName", 1, 1, 0, ctx->title},
      {"metaDataPath", 1, 1, 0, ctx->metadata_path},
      {"lastAccessTime", 1, 1, 0, ctx->nows},
      {"contentStatus", 0, 0, 0, NULL},
      {"contentLocation", 0, 1, 0, NULL},
      {"sortPriority", 0, 0, 100, NULL},
      {"pathInfo", 0, 0, 0, NULL},
      {"lastAccessIndex", 0, 1, ctx->new_access, NULL},
      {"dispLocation", 0, 1, 138, NULL},
      {"uninstallable", 0, 1, 1, NULL},
      {"pathInfo2", 0, 0, 0, NULL},
      {"size", 0, 0, (int64_t)ctx->pkg_size, NULL},
      {"promoteTime", 1, 0, 0, ctx->nows},
      {"installTime", 1, 0, 0, ctx->nows},
      {"viewCategory", 1, 1, 0, "game"},
      {"hddLocation", 0, 0, 0, NULL},
      {"externalHddAppStatus", 0, 0, 0, NULL},
      {"mTime", 1, 0, 0, ctx->mtime_s},
      {"sizeOtherHdd", 0, 0, ctx->internal ? 0 : ctx->size_other, NULL},
      {"appFormatType", 0, 0, 1, NULL},
      {"categoryType", 0, 0, ctx->cat_type, NULL},
      {"pprAttribute3", 0, 0, ctx->attr3, NULL},
      {"pprAttribute4", 0, 0, ctx->attr4, NULL},
      {"attributeInternal", 0, 0, 0, NULL},
      {"conceptId", 0, 1, ctx->concept_id, NULL},
      {"localConceptId", 1, 1, 0, ctx->local_concept_id},
      {"pprDeeplinkUri", 1, 0, 0, ctx->dl},
      {"pprHubAppUri", 1, 0, 0, ctx->hub},
      {"platform", 0, 1, 0, NULL},
      {"installStatus", 0, 0, 0, NULL},
      {"icon0Info", 1, 1, 0, ctx->icon0},
      {"pic0Info", 1, 0, 0, ctx->pic0},
      {"discStatus", 0, 0, 0, NULL},
      {"isTitleDiscInserted", 0, 0, 0, NULL},
      {"pprAgeLevel", 1, 0, 0, ctx->age_json},
      {"appType", 0, 0, 1, NULL},
      {"primaryTitleSort", 0, 0, 197637, NULL},
      {"appinfoContentType", 0, 0, 1, NULL},
      {"contentBadgeType", 0, 0, ctx->badge, NULL},
      {"is3rdPartyVideoApp", 0, 0, 0, NULL},
      {"packageLocation", 0, 0, 1, NULL},
      {"AppInfoJson", 1, 1, 0, appinfo_json},
  };
  return insert_fields(db, NULL, "tbl_contentinfo", fields,
                       (int)(sizeof(fields) / sizeof(fields[0])));
}

static int insert_conceptmeta(sqlite3 *db, const rebuild_ctx_t *ctx,
                              const char *concept_json) {
  db_field_t fields[] = {
      {"localConceptId", 1, 1, 0, ctx->local_concept_id},
      {"conceptId", 0, 1, ctx->concept_id, NULL},
      {"conceptName", 1, 1, 0, ctx->title},
      {"metaDataPath", 1, 1, 0, ctx->metadata_path},
      {"lastAccessTime", 1, 0, 0, ctx->nows},
      {"lastAccessIndex", 0, 1, ctx->new_access, NULL},
      {"sortPriority", 0, 0, 100, NULL},
      {"pathInfo", 0, 0, 0, NULL},
      {"pathInfo2", 0, 0, 0, NULL},
      {"dispLocation", 0, 0, 138, NULL},
      {"totalSize", 0, 0, (int64_t)ctx->pkg_size, NULL},
      {"hddLocation", 0, 0, 1, NULL},
      {"externalHddAppStatus", 0, 0, 1, NULL},
      {"contentLocation", 0, 0, 1, NULL},
      {"installStatus", 0, 0, 66049, NULL},
      {"pprDeeplinkUri", 1, 0, 0, ctx->dl},
      {"pprHubAppUri", 1, 0, 0, ctx->hub},
      {"icon0Info", 1, 0, 0, ctx->icon0},
      {"pic0Info", 1, 0, 0, ctx->pic0},
      {"minimumAge", 0, 0, 0, NULL},
      {"spaceType", 0, 0, 0, NULL},
      {"classicGamePlatform", 0, 0, 0, NULL},
      {"scpDataStored", 0, 0, 0, NULL},
      {"mergedOperationCapability", 0, 0, 2, NULL},
      {"mergedContentsStatus", 0, 0, 1, NULL},
      {"mergedPromoteTime", 1, 0, 0, ctx->nows},
      {"mergedInstallTime", 1, 0, 0, ctx->nows},
      {"mergedAppInfoContentType", 0, 0, 2, NULL},
      {"ConceptInfoJson", 1, 1, 0, concept_json},
  };
  return insert_fields(db, NULL, "tbl_conceptmetadata", fields,
                       (int)(sizeof(fields) / sizeof(fields[0])));
}

static int insert_iconinfo(sqlite3 *db, const rebuild_user_t *user,
                           const rebuild_ctx_t *ctx, int extflag) {
  db_field_t fields[] = {
      {"titleId", 1, 1, 0, ctx->tid},
      {"titleName", 1, 1, 0, ctx->title},
      {"localConceptId", 1, 1, 0, ctx->local_concept_id},
      {"conceptId", 0, 1, ctx->concept_id, NULL},
      {"lastAccessTime", 1, 0, 0, ctx->nows},
      {"lastAccessIndex", 0, 1, user->icon_idx, NULL},
      {"recentActivityDatePlayedOrInstalled", 1, 0, 0, ctx->nows},
      {"installedDate", 1, 0, 0, ctx->nows},
      {"installStatus", 0, 0, 2, NULL},
      {"dispLocation", 0, 1, 138, NULL},
      {"visible", 0, 1, 1, NULL},
      {"externalLaunchFlag", 0, 0, extflag, NULL},
      {"psNowFlag", 0, 0, 0, NULL},
      {"deeplinkUri", 1, 0, 0, ctx->dl},
      {"hubAppUri", 1, 0, 0, ctx->hub},
      {"platform", 0, 0, ctx->ps4 ? 1 : 0, NULL},
      {"appDrmType", 0, 0, 5, NULL},
      {"betaFlag", 0, 0, 0, NULL},
      {"contentBadgeType", 0, 0, ctx->ps4 ? 0 : ctx->badge, NULL},
      {"isVr", 0, 0, 0, NULL},
      {"primaryTitleSort", 0, 0, ctx->ps4 ? 4295099397LL : 4295164933LL,
       NULL},
      {"discStatus", 0, 0, 0, NULL},
      {"lastLaunchMethod", 0, 0, 0, NULL},
      {"contentId", 1, 0, 0, ctx->content_id},
      {"entEntitlement", 0, 0, 0, NULL},
      {"entFreePsPlusContent", 0, 0, 0, NULL},
      {"entActiveFlag", 0, 0, 0, NULL},
      {"entHidden", 0, 0, 0, NULL},
  };
  return insert_fields(db, NULL, user->name, fields,
                       (int)(sizeof(fields) / sizeof(fields[0])));
}

static int insert_concepticoninfo(sqlite3 *db, const rebuild_user_t *user,
                                  const rebuild_ctx_t *ctx) {
  db_field_t fields[] = {
      {"localConceptId", 1, 1, 0, ctx->local_concept_id},
      {"validFlag", 0, 0, 1, NULL},
      {"conceptId", 0, 1, ctx->concept_id, NULL},
      {"conceptName", 1, 0, 0, ctx->title},
      {"lastAccessIndex", 0, 1, user->icon_idx, NULL},
      {"totalPlayedTime", 0, 0, 0, NULL},
      {"primaryTitleId", 1, 1, 0, ctx->tid},
      {"primaryTitleName", 1, 0, 0, ctx->title},
      {"primaryTitlePlatform", 0, 0, ctx->ps4 ? 1 : 0, NULL},
      {"lastInteractedTime", 1, 0, 0, ctx->nows},
      {"dispLocation", 0, 0, 1162, NULL},
      {"filterTypeEntitlement", 0, 0, 0, NULL},
      {"totalEstimatedSize", 0, 0, 0, NULL},
      {"promoteTime", 1, 0, 0, ctx->nows},
      {"psNowFlag", 0, 0, 0, NULL},
      {"deeplinkUri", 1, 0, 0, ctx->dl},
      {"hubAppUri", 1, 0, 0, ctx->hub},
      {"metaDataPath", 1, 0, 0, ctx->metadata_path},
      {"icon0Info", 1, 0, 0, ctx->icon0},
      {"pic0Info", 1, 0, 0, ctx->pic0},
      {"classicGamePlatform", 0, 0, 0, NULL},
      {"minimumAge", 0, 0, 0, NULL},
      {"genreFlags", 0, 0, 0, NULL},
      {"spaceType", 0, 0, 0, NULL},
  };
  return insert_fields(db, NULL, user->cicon_name, fields,
                       (int)(sizeof(fields) / sizeof(fields[0])));
}

static int insert_group_row(sqlite3 *db, const rebuild_schema_t *schema,
                            const rebuild_ctx_t *ctx) {
  db_field_t fields[] = {
      {"itemId", 1, 1, 0, ctx->tid},
      {"groupName", 1, 1, 0, "MyHome"},
      {"type", 1, 1, 0, "title"},
      {"idx", 0, 1, ctx->group_idx, NULL},
      {"lastModifiedDate", 1, 0, 0, NULL},
  };
  return insert_fields(db, NULL, schema->group_tbl, fields,
                       (int)(sizeof(fields) / sizeof(fields[0])));
}

static int delete_title_rows(sqlite3 *db, const rebuild_schema_t *schema,
                             const char *title_id, const char *local_cid) {
  sqlite3_stmt *stmt = NULL;
  char sql[256];
  int rc = SQLITE_OK;
  static const char *const deletes[] = {
      "DELETE FROM tbl_contentinfo WHERE titleId=?1",
      "DELETE FROM tbl_conceptmetadata WHERE localConceptId=?1",
  };
  for (int i = 0; i < 2; ++i) {
    if (sqlite3_prepare_v2(db, deletes[i], -1, &stmt, NULL) != SQLITE_OK)
      return SQLITE_ERROR;
    sqlite3_bind_text(stmt, 1, i == 0 ? title_id : local_cid, -1,
                      SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE)
      return rc;
  }
  snprintf(sql, sizeof(sql), "DELETE FROM \"%s\" WHERE itemId=?1",
           schema->group_tbl);
  if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
    return SQLITE_ERROR;
  sqlite3_bind_text(stmt, 1, title_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE)
    return rc;
  for (int i = 0; i < schema->n_users; ++i) {
    snprintf(sql, sizeof(sql), "DELETE FROM \"%s\" WHERE titleId=?1",
             schema->users[i].name);
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
      return SQLITE_ERROR;
    sqlite3_bind_text(stmt, 1, title_id, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE)
      return rc;
    snprintf(sql, sizeof(sql),
             "DELETE FROM \"%s\" WHERE localConceptId=?1",
             schema->users[i].cicon_name);
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
      return SQLITE_ERROR;
    sqlite3_bind_text(stmt, 1, local_cid, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE)
      return rc;
  }
  if (sqlite3_prepare_v2(db,
                         "DELETE FROM info.tbl_appinfo WHERE titleId=?1", -1,
                         &stmt, NULL) != SQLITE_OK)
    return SQLITE_ERROR;
  sqlite3_bind_text(stmt, 1, title_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE)
    return rc;
  if (sqlite3_prepare_v2(
          db, "DELETE FROM info.tbl_conceptinfo WHERE local_concept_id=?1", -1,
          &stmt, NULL) != SQLITE_OK)
    return SQLITE_ERROR;
  sqlite3_bind_text(stmt, 1, local_cid, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  return rc == SQLITE_DONE ? SQLITE_OK : rc;
}

static int insert_appinfo_rows(sqlite3 *db, const rebuild_ctx_t *ctx,
                               const rebuild_kvs_t *appinfo,
                               const rebuild_kvs_t *concept) {
  const char *md = ctx->internal ? "prior:internal:0" : "prior:internal:1";
  sqlite3_stmt *stmt = NULL;
  int rc = sqlite3_prepare_v2(
      db,
      "INSERT INTO info.tbl_appinfo(titleId,metaDataId,key,val) "
      "VALUES(?1,?2,?3,?4)",
      -1, &stmt, NULL);
  if (rc != SQLITE_OK)
    return rc;
  for (int pass = 0; pass < 2; ++pass) {
    if (pass == 0) {
      struct {
        const char *key;
        const rebuild_kv_t *entry;
      } priors[3];
      const rebuild_kv_t *access = NULL;
      const rebuild_kv_t *last_access = NULL;
      const rebuild_kv_t *sort_priority = NULL;
      for (int i = 0; i < appinfo->n; ++i) {
        if (strcmp(appinfo->v[i].key, "#_access_index") == 0)
          access = &appinfo->v[i];
        else if (strcmp(appinfo->v[i].key, "#_last_access_time") == 0)
          last_access = &appinfo->v[i];
        else if (strcmp(appinfo->v[i].key, "_sort_priority") == 0)
          sort_priority = &appinfo->v[i];
      }
      priors[0].key = "#_access_index";
      priors[0].entry = access;
      priors[1].key = "#_last_access_time";
      priors[1].entry = last_access;
      priors[2].key = "_sort_priority";
      priors[2].entry = sort_priority;
      for (int i = 0; i < 3; ++i) {
        if (!priors[i].entry)
          continue;
        sqlite3_reset(stmt);
        sqlite3_clear_bindings(stmt);
        sqlite3_bind_text(stmt, 1, ctx->tid, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, "prior", -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, priors[i].key, -1, SQLITE_TRANSIENT);
        if (priors[i].entry->is_str)
          sqlite3_bind_text(stmt, 4, priors[i].entry->s, -1, SQLITE_TRANSIENT);
        else
          sqlite3_bind_int64(stmt, 4, priors[i].entry->i);
        rc = sqlite3_step(stmt);
        if (rc != SQLITE_DONE) {
          sqlite3_finalize(stmt);
          return rc;
        }
      }
      continue;
    }
    for (int i = 0; i < appinfo->n; ++i) {
      const rebuild_kv_t *entry = &appinfo->v[i];
      if (strcmp(entry->key, "#_access_index") == 0 ||
          strcmp(entry->key, "#_last_access_time") == 0 ||
          strcmp(entry->key, "_sort_priority") == 0)
        continue;
      sqlite3_reset(stmt);
      sqlite3_clear_bindings(stmt);
      sqlite3_bind_text(stmt, 1, ctx->tid, -1, SQLITE_TRANSIENT);
      sqlite3_bind_text(stmt, 2, md, -1, SQLITE_TRANSIENT);
      sqlite3_bind_text(stmt, 3, entry->key, -1, SQLITE_TRANSIENT);
      if (entry->is_str)
        sqlite3_bind_text(stmt, 4, entry->s, -1, SQLITE_TRANSIENT);
      else
        sqlite3_bind_int64(stmt, 4, entry->i);
      rc = sqlite3_step(stmt);
      if (rc != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return rc;
      }
    }
  }
  sqlite3_finalize(stmt);
  rc = sqlite3_prepare_v2(
      db,
      "INSERT INTO info.tbl_conceptinfo(local_concept_id,metadata_id,key,val) "
      "VALUES(?1,NULL,?2,?3)",
      -1, &stmt, NULL);
  if (rc != SQLITE_OK)
    return rc;
  for (int i = 0; i < concept->n; ++i) {
    const rebuild_kv_t *entry = &concept->v[i];
    sqlite3_reset(stmt);
    sqlite3_clear_bindings(stmt);
    sqlite3_bind_text(stmt, 1, ctx->local_concept_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, entry->key, -1, SQLITE_TRANSIENT);
    if (entry->is_str)
      sqlite3_bind_text(stmt, 3, entry->s, -1, SQLITE_TRANSIENT);
    else
      sqlite3_bind_int64(stmt, 3, entry->i);
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
      sqlite3_finalize(stmt);
      return rc;
    }
  }
  sqlite3_finalize(stmt);
  return SQLITE_OK;
}

static int commit_title(sqlite3 *db, rebuild_schema_t *schema,
                        rebuild_ctx_t *ctx) {
  rebuild_kvs_t *appinfo = calloc(1, sizeof(*appinfo));
  rebuild_kvs_t *concept = calloc(1, sizeof(*concept));
  char *appinfo_json = NULL;
  char *concept_json = NULL;
  int rc = -1;
  if (!appinfo || !concept) {
    rc = -2;
    goto out;
  }
  ctx->n_users = schema->n_users;
  for (int i = 0; i < schema->n_users; ++i)
    ctx->uid[i] = schema->users[i].uid;
  if (db_exec(db, "BEGIN IMMEDIATE") != SQLITE_OK)
    goto out;
  if (db_title_exists(db, ctx->tid)) {
    (void)db_exec(db, "ROLLBACK");
    rc = 1;
    goto out;
  }
  int64_t max_sync = 0;
  if (!db_scalar_i64(
          db,
          "SELECT COALESCE(MAX(CAST(val AS INTEGER)),0) FROM info.tbl_appinfo "
          "WHERE key='sync_index'",
          &max_sync))
    goto rollback;
  if (ctx->ps4) {
    int64_t max_csync = 0;
    if (!db_scalar_i64(
            db,
            "SELECT COALESCE(MAX(CAST(val AS INTEGER)),0) FROM "
            "info.tbl_conceptinfo WHERE key='sync_index'",
            &max_csync))
      goto rollback;
    if (max_csync + 16 > max_sync)
      max_sync = max_csync + 16;
    ctx->new_sync = max_sync + 3;
    ctx->concept_sync = ctx->new_sync - 16;
  } else {
    ctx->new_sync = max_sync + 3;
    ctx->concept_sync = ctx->new_sync - 1;
  }
  int64_t max_content = 0;
  if (!db_scalar_i64(
          db, "SELECT COALESCE(MAX(lastAccessIndex),0) FROM tbl_contentinfo",
          &max_content))
    goto rollback;
  ctx->new_access = max_content + (schema->n_users > 3 ? schema->n_users : 3);
  for (int i = 0; i < schema->n_users; ++i) {
    char sql[256];
    int64_t max_index = 0;
    snprintf(sql, sizeof(sql),
             "SELECT COALESCE(MAX(lastAccessIndex),0) FROM main.\"%s\"",
             schema->users[i].name);
    if (!db_scalar_i64(db, sql, &max_index))
      goto rollback;
    schema->users[i].icon_idx = max_index + 3;
    ctx->icon_idx[i] = schema->users[i].icon_idx;
  }
  char sql[256];
  snprintf(sql, sizeof(sql),
           "SELECT COALESCE(MAX(idx),0) FROM main.\"%s\"", schema->group_tbl);
  int64_t max_group = 0;
  if (!db_scalar_i64(db, sql, &max_group))
    goto rollback;
  ctx->group_idx = max_group + 1;
  if (ctx->ps4) {
    ctx->concept_id = gen_ps4_concept_id(db, ctx->tid);
    if (ctx->concept_id <= 0)
      goto rollback;
    snprintf(ctx->local_concept_id, sizeof(ctx->local_concept_id),
             "cid:scp:%016llx", (unsigned long long)ctx->concept_id);
  }
  const char *md = ctx->internal ? "prior:internal:0" : "prior:internal:1";
  build_appinfo_kvs(ctx, appinfo, md);
  build_concept_kvs(ctx, concept);
  appinfo_json = kvs_to_appinfo_json(appinfo);
  concept_json = kvs_to_concept_json(concept);
  if (!appinfo_json || !concept_json)
    goto rollback;
  if (delete_title_rows(db, schema, ctx->tid, ctx->local_concept_id) !=
      SQLITE_OK)
    goto rollback;
  if (insert_contentinfo(db, ctx, appinfo_json) != SQLITE_OK)
    goto rollback;
  if (insert_conceptmeta(db, ctx, concept_json) != SQLITE_OK)
    goto rollback;
  for (int i = 0; i < schema->n_users; ++i) {
    int extflag = (!ctx->ps4 && !ctx->internal && i == 0) ? 1 : 0;
    if (insert_iconinfo(db, &schema->users[i], ctx, extflag) != SQLITE_OK)
      goto rollback;
    if (insert_concepticoninfo(db, &schema->users[i], ctx) != SQLITE_OK)
      goto rollback;
  }
  if (!ctx->ps4 &&
      insert_group_row(db, schema, ctx) != SQLITE_OK)
    goto rollback;
  if (insert_appinfo_rows(db, ctx, appinfo, concept) != SQLITE_OK)
    goto rollback;
  if (!db_integrity_ok(db, NULL) ||
      !db_integrity_ok(db, DB_REBUILD_APPINFO_DB)) {
    log_debug("  [DBREBUILD] integrity check failed for %s", ctx->tid);
    goto rollback;
  }
  if (db_exec(db, "COMMIT") != SQLITE_OK)
    goto rollback;
  rc = 0;
  goto out;

rollback:
  (void)db_exec(db, "ROLLBACK");
out:
  if (appinfo)
    kvs_free(appinfo);
  if (concept)
    kvs_free(concept);
  free(appinfo);
  free(concept);
  free(appinfo_json);
  free(concept_json);
  return rc;
}

static int create_backup(sm_db_rebuild_result_t *result, char *err,
                         size_t err_len) {
  time_t now = time(NULL);
  struct tm tm;
  localtime_r(&now, &tm);
  char path[MAX_PATH];
  snprintf(path, sizeof(path),
           DB_REBUILD_BACKUP_DIR "/rebuild-%04d%02d%02d-%02d%02d%02d-%ld",
           tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour,
           tm.tm_min, tm.tm_sec, (long)getpid());
  int rc = mkdir_p(path);
  if (rc) {
    snprintf(err, err_len, "cannot create backup directory: %s",
             strerror(rc));
    return rc;
  }
  char dst[MAX_PATH];
  snprintf(dst, sizeof(dst), "%s/app.db", path);
  rc = copy_regular_file(APP_DB_PATH, dst);
  if (rc) {
    snprintf(err, err_len, "backup app.db failed: %s", strerror(rc));
    return rc;
  }
  snprintf(dst, sizeof(dst), "%s/appinfo.db", path);
  rc = copy_regular_file(DB_REBUILD_APPINFO_PATH, dst);
  if (rc) {
    snprintf(err, err_len, "backup appinfo.db failed: %s", strerror(rc));
    return rc;
  }
  (void)strlcpy(result->backup_path, path, sizeof(result->backup_path));
  result->backup_created = true;
  log_debug("  [DBREBUILD] backup created: %s", path);
  return 0;
}

static int parse_package_metadata(const pkg_catalog_t *cat,
                                  rebuild_ctx_t *ctx, char *err,
                                  size_t err_len) {
  uint32_t param_id = cat->ps4 ? 0x1000u : 0x2000u;
  const char *param_name = cat->ps4 ? "param.sfo" : "param.json";
  const uint8_t *rec = cat_find_entry(cat, param_id, NULL);
  if (!rec)
    rec = cat_find_entry(cat, 0, param_name);
  if (!rec || cat_entry_encrypted(cat, rec)) {
    snprintf(err, err_len, "missing %s in package", param_name);
    return ENOENT;
  }
  uint32_t size = be32(rec + 20);
  if (size == 0 || size > DB_REBUILD_MAX_PARAM) {
    snprintf(err, err_len, "invalid %s size", param_name);
    return EINVAL;
  }
  uint8_t *data = malloc(size);
  if (!data) {
    snprintf(err, err_len, "out of memory");
    return ENOMEM;
  }
  size_t read_size = 0;
  int rc = cat_read_entry_data(cat, rec, data, size, &read_size);
  if (rc || read_size != size) {
    free(data);
    snprintf(err, err_len, "cannot read %s", param_name);
    return rc ? rc : EIO;
  }
  if (cat->ps4) {
    sfo_view_t sfo;
    if (!sfo_parse_view(data, size, &sfo)) {
      free(data);
      snprintf(err, err_len, "invalid param.sfo");
      return EINVAL;
    }
    rc = fill_ctx_ps4(&sfo, ctx, err, err_len);
  } else {
    rc = fill_ctx_ps5(data, size, ctx, err, err_len);
  }
  free(data);
  return rc;
}

static bool appmeta_file_present(const char *title_id) {
  char path[MAX_PATH];
  int n = snprintf(path, sizeof(path), "%s/%s/param.json", APPMETA_BASE,
                   title_id);
  if (n > 0 && (size_t)n < sizeof(path) && access(path, R_OK) == 0)
    return true;
  n = snprintf(path, sizeof(path), "%s/%s/param.sfo", APPMETA_BASE, title_id);
  return n > 0 && (size_t)n < sizeof(path) && access(path, R_OK) == 0;
}

static bool link_target_exists(const char *link_path) {
  FILE *f = fopen(link_path, "r");
  if (!f)
    return false;
  char line[MAX_PATH];
  bool ok = fgets(line, sizeof(line), f) != NULL;
  fclose(f);
  if (!ok)
    return false;
  line[strcspn(line, "\r\n")] = '\0';
  if (line[0] == '\0')
    return false;
  struct stat st;
  return stat(line, &st) == 0;
}

static bool cleanup_stale_mount_links(const char *title_id) {
  char link_path[MAX_PATH];
  char image_link[MAX_PATH];
  int n1 = snprintf(link_path, sizeof(link_path), "%s/%s/mount.lnk", APP_BASE,
                    title_id);
  int n2 = snprintf(image_link, sizeof(image_link),
                    "%s/%s/mount_img.lnk", APP_BASE, title_id);
  if (n1 <= 0 || (size_t)n1 >= sizeof(link_path) || n2 <= 0 ||
      (size_t)n2 >= sizeof(image_link))
    return false;
  bool changed = false;
  if (access(link_path, F_OK) == 0 && !link_target_exists(link_path)) {
    if (unlink(link_path) == 0) {
      log_debug("  [DBREBUILD] removed stale mount link: %s", link_path);
      changed = true;
    }
  }
  if (access(image_link, F_OK) == 0 && !link_target_exists(image_link)) {
    if (unlink(image_link) == 0) {
      log_debug("  [DBREBUILD] removed stale image link: %s", image_link);
      changed = true;
    }
  }
  return changed;
}

static bool refresh_missing_metadata(const char *pkg_path,
                                     const char *title_id, const char *org_root,
                                     int internal) {
  if (appmeta_file_present(title_id))
    return false;
  pkg_catalog_t cat;
  char err[160];
  if (cat_open(&cat, pkg_path, err, sizeof(err)) != 0)
    return false;
  rebuild_ctx_t ctx;
  memset(&ctx, 0, sizeof(ctx));
  (void)strlcpy(ctx.tid, title_id, sizeof(ctx.tid));
  (void)strlcpy(ctx.org_root, org_root, sizeof(ctx.org_root));
  ctx.ps4 = cat.ps4;
  ctx.internal = internal;
  bool repaired = false;
  if (parse_package_metadata(&cat, &ctx, err, sizeof(err)) == 0 &&
      stage_metadata(&cat, &ctx) == 0)
    repaired = true;
  cat_close(&cat);
  return repaired;
}

static int process_package(sqlite3 *db, rebuild_schema_t *schema,
                           sm_db_rebuild_result_t *result,
                           const char *pkg_path, const char *title_id,
                           const char *org_root, int internal, int can_restore,
                           bool *backup_created) {
  struct stat st;
  if (stat(pkg_path, &st) != 0 || !S_ISREG(st.st_mode)) {
    add_result_item(result, title_id, "failed", "app.pkg not accessible");
    result->failed++;
    return 0;
  }
  sm_pkg_info_t pkg;
  if (!sm_pkg_parse_file(pkg_path, &st, &pkg)) {
    add_result_item(result, title_id, "skipped", "invalid or unsupported package");
    result->skipped++;
    return 0;
  }
  if (strcmp(pkg.title_id, title_id) != 0 || pkg.pkg_kind != PKG_KIND_BASE) {
    add_result_item(result, title_id, "skipped",
                    "not a matching base game package");
    result->skipped++;
    return 0;
  }
  if (db_title_exists(db, title_id)) {
    bool metadata_refreshed =
        refresh_missing_metadata(pkg_path, title_id, org_root, internal);
    bool links_cleaned = cleanup_stale_mount_links(title_id);
    const char *detail = "already in app.db";
    if (links_cleaned)
      detail = metadata_refreshed
                   ? "already in app.db; metadata refreshed; stale mount link removed"
                   : "already in app.db; stale mount link removed";
    else if (metadata_refreshed)
      detail = "already in app.db; metadata refreshed";
    add_result_item(result, title_id, "skipped", detail);
    result->skipped++;
    return 0;
  }
  if (!can_restore) {
    add_result_item(result, title_id, "skipped",
                    "installed on external USB storage (not supported yet)");
    result->skipped++;
    return 0;
  }
  pkg_catalog_t cat;
  char err[160];
  int rc = cat_open(&cat, pkg_path, err, sizeof(err));
  if (rc) {
    add_result_item(result, title_id, "failed", err);
    result->failed++;
    return 0;
  }
  rebuild_ctx_t ctx;
  memset(&ctx, 0, sizeof(ctx));
  (void)strlcpy(ctx.tid, title_id, sizeof(ctx.tid));
  (void)strlcpy(ctx.org_root, org_root, sizeof(ctx.org_root));
  ctx.ps4 = cat.ps4;
  ctx.internal = internal;
  ctx.pkg_size = (uint64_t)st.st_size;
  (void)strlcpy(ctx.app_ver, pkg.app_ver, sizeof(ctx.app_ver));
  rc = parse_package_metadata(&cat, &ctx, err, sizeof(err));
  if (rc) {
    cat_close(&cat);
    if (rc == ENOENT) {
      add_result_item(result, title_id, "skipped", err);
      result->skipped++;
    } else {
      add_result_item(result, title_id, "failed", err);
      result->failed++;
    }
    return 0;
  }
  if (strcmp(ctx.content_id, pkg.content_id) != 0 ||
      !ctx.content_id[0]) {
    cat_close(&cat);
    add_result_item(result, title_id, "skipped",
                    "contentId mismatch or missing");
    result->skipped++;
    return 0;
  }
  if (ctx.ps4) {
    const uint8_t *changeinfo =
        cat_find_entry(&cat, 0x1260u, "changeinfo/changeinfo.xml");
    ctx.has_changeinfo = changeinfo && !cat_entry_encrypted(&cat, changeinfo);
  }
  rc = stage_metadata(&cat, &ctx);
  cat_close(&cat);
  if (rc) {
    add_result_item(result, title_id, "failed", "metadata staging failed");
    result->failed++;
    return 0;
  }
  if (!*backup_created) {
    rc = create_backup(result, err, sizeof(err));
    if (rc) {
      add_result_item(result, title_id, "failed", err);
      result->failed++;
      return rc;
    }
    *backup_created = true;
  }
  rc = commit_title(db, schema, &ctx);
  if (rc == 1) {
    add_result_item(result, title_id, "skipped", "already in app.db");
    result->skipped++;
  } else if (rc == 0) {
    log_debug("  [DBREBUILD] restored %s (%s, %s)", title_id,
              ctx.ps4 ? "ps4-package" : "ps5-package",
              internal ? "internal" : "m2");
    add_result_item(result, title_id, "restored",
                    ctx.ps4 ? "ps4-package" : "ps5-package");
    result->restored++;
  } else {
    add_result_item(result, title_id, "failed", "database write failed");
    result->failed++;
  }
  return 0;
}

static int scan_package_root(sqlite3 *db, rebuild_schema_t *schema,
                             sm_db_rebuild_result_t *result,
                             const char *root, const char *org_root,
                             int internal, int can_restore,
                             bool *backup_created) {
  DIR *dir = opendir(root);
  if (!dir) {
    if (errno == ENOENT || errno == ENOTDIR) {
      log_debug("  [DBREBUILD] root %s: missing", root);
      return 0;
    }
    log_debug("  [DBREBUILD] cannot open %s: %s", root, strerror(errno));
    return 0;
  }
  struct dirent *entry;
  int rc = 0;
  int title_dirs = 0;
  int packages = 0;
  while ((entry = readdir(dir)) != NULL) {
    if (entry->d_name[0] == '.')
      continue;
    if (!is_valid_title_id(entry->d_name))
      continue;
    title_dirs++;
    char pkg_path[MAX_PATH];
    int written = snprintf(pkg_path, sizeof(pkg_path), "%s/%s/app.pkg", root,
                           entry->d_name);
    if (written <= 0 || (size_t)written >= sizeof(pkg_path))
      continue;
    struct stat st;
    if (stat(pkg_path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0)
      continue;
    packages++;
    if (should_stop_requested() || runtime_sleep_mode_active()) {
      rc = ECANCELED;
      break;
    }
    result->found++;
    rc = process_package(db, schema, result, pkg_path, entry->d_name, org_root,
                         internal, can_restore, backup_created);
    if (rc)
      break;
  }
  closedir(dir);
  log_debug("  [DBREBUILD] root %s: title_dirs=%d packages=%d", root,
            title_dirs, packages);
  return rc;
}

static void log_app_db_install_records(sqlite3 *db) {
  static const char sql[] =
      "SELECT titleId, metaDataPath, AppInfoJson FROM tbl_contentinfo "
      "WHERE titleId != '' ORDER BY titleId;";
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
    return;
  while (sqlite3_step(stmt) == SQLITE_ROW) {
    const char *tid = (const char *)sqlite3_column_text(stmt, 0);
    if (!tid || !is_valid_title_id(tid))
      continue;
    const char *meta = (const char *)sqlite3_column_text(stmt, 1);
    const char *appinfo = (const char *)sqlite3_column_text(stmt, 2);
    char org_path[192] = "";
    if (appinfo && appinfo[0]) {
      struct json_object *root = json_tokener_parse(appinfo);
      if (json_object_is_type(root, json_type_object)) {
        struct json_object *value = NULL;
        if (json_object_object_get_ex(root, "_org_path", &value) &&
            json_object_is_type(value, json_type_string)) {
          (void)strlcpy(org_path, json_object_get_string(value),
                        sizeof(org_path));
        }
      }
      if (root)
        json_object_put(root);
    }
    log_debug("  [DBREBUILD] app.db %s: meta=%s org=%s", tid,
              meta ? meta : "", org_path);
  }
  sqlite3_finalize(stmt);
}

int sm_db_rebuild_run(sm_db_rebuild_result_t *result) {
  if (!result)
    return EINVAL;
  memset(result, 0, sizeof(*result));
  if (pthread_mutex_trylock(&g_db_rebuild_mutex) != 0)
    return EBUSY;
  int rc = 0;
  sqlite3 *db = NULL;
  bool backup_created = false;
  int open_rc = sqlite3_open_v2(
      APP_DB_PATH, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, NULL);
  if (open_rc != SQLITE_OK) {
    log_debug("  [DBREBUILD] open %s failed: %s", APP_DB_PATH,
              db ? sqlite3_errmsg(db) : sqlite3_errstr(open_rc));
    rc = EIO;
    goto out;
  }
  (void)sqlite3_busy_timeout(db, 8000);
  if (sqlite3_exec(db,
                   "ATTACH DATABASE '" DB_REBUILD_APPINFO_PATH
                   "' AS " DB_REBUILD_APPINFO_DB,
                   NULL, NULL, NULL) != SQLITE_OK) {
    log_debug("  [DBREBUILD] attach appinfo.db failed: %s",
              sqlite3_errmsg(db));
    rc = EIO;
    goto out;
  }
  rebuild_schema_t schema;
  int schema_rc = discover_schema(db, &schema);
  if (schema_rc) {
    rc = schema_rc;
    goto out;
  }
  log_debug("  [DBREBUILD] start: users=%d group=%s", schema.n_users,
            schema.group_tbl);
  log_app_db_install_records(db);
  for (size_t i = 0; i < sizeof(k_pkg_roots) / sizeof(k_pkg_roots[0]); ++i) {
    rc = scan_package_root(db, &schema, result, k_pkg_roots[i].root,
                           k_pkg_roots[i].org_root, k_pkg_roots[i].internal,
                           k_pkg_roots[i].can_restore, &backup_created);
    if (rc)
      break;
  }
  log_debug("  [DBREBUILD] done: found=%zu restored=%zu skipped=%zu failed=%zu",
            result->found, result->restored, result->skipped, result->failed);
out:
  if (db) {
    (void)sqlite3_close_v2(db);
  }
  pthread_mutex_unlock(&g_db_rebuild_mutex);
  return rc;
}
