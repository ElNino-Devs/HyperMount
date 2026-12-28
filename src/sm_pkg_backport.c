#include "sm_platform.h"

#include <pthread.h>

#include "sm_gameinfo.h"
#include "sm_filesystem.h"
#include "sm_game_lifecycle.h"
#include "sm_limits.h"
#include "sm_log.h"
#include "sm_path_utils.h"
#include "sm_pkg_backport.h"
#include "sm_runtime.h"
#include "sm_scan.h"
#include "sm_time.h"

#define NSFS_CONTROL_DEVICE "/dev/nsfsctl"
#define NSFS_IOCTL_CREATE_REDIRECT 0xC0406E00UL
#define NSFS_IOCTL_DELETE_REDIRECT 0xC0406E01UL
#define NSFS_REDIRECT_OVERLAY 1u
#define NSFS_REDIRECT_PLAIN 2u
#define NSFS_SCOPE_UNCONDITIONAL 0u
#define NSFS_BUDGET_BIGAPP 0
#define PKG_BACKPORT_MAX_SESSIONS 2u
#define PKG_BACKPORT_MAX_REDIRECTS 256u
#define PKG_BACKPORT_MAX_DIRECTORY_DEPTH 64u

typedef struct {
  const char *source;
  const char *destination;
  uint64_t aux0;
  uint32_t type;
  uint32_t scope;
  int32_t budget_id;
  uint32_t reserved0;
  uint8_t opaque[0x18];
} nsfs_redirect_desc_t;

typedef struct {
  uint64_t reserved0;
  const char *destination;
  uint8_t zero[0x30];
} nsfs_delete_redirect_t;

typedef struct {
  uint32_t destination_offset;
} pkg_backport_redirect_t;

typedef struct {
  dev_t device;
  fsid_t fsid;
} pkg_backport_namespace_id_t;

typedef struct {
  bool installed;
  bool ready;
  pid_t pid;
  uint64_t cleanup_next_us;
  uint64_t cleanup_deadline_us;
  char title_id[MAX_TITLE_ID];
  char root_source[MAX_PATH];
  char root_destination[MAX_PATH];
  pkg_backport_namespace_id_t namespace_id;
  size_t redirect_count;
  size_t destination_storage_size;
  size_t destination_storage_capacity;
  char *destination_storage;
  pkg_backport_redirect_t redirects[PKG_BACKPORT_MAX_REDIRECTS];
} pkg_backport_session_t;

_Static_assert(sizeof(nsfs_redirect_desc_t) == 0x40,
               "unexpected NSFS redirect descriptor size");
_Static_assert(sizeof(nsfs_delete_redirect_t) == 0x40,
               "unexpected NSFS delete descriptor size");
_Static_assert(PKG_BACKPORT_MAX_REDIRECTS * MAX_PATH <= UINT32_MAX,
               "redirect path storage offsets must fit in uint32_t");

static pthread_mutex_t g_pkg_backport_mutex = PTHREAD_MUTEX_INITIALIZER;
static pkg_backport_session_t
    g_pkg_backport_sessions[PKG_BACKPORT_MAX_SESSIONS];

#define PKG_MODULE_CASE_CACHE_MAX 64u
typedef struct {
  char title_id[MAX_TITLE_ID];
  uint64_t fingerprint;
  bool valid;
} pkg_module_case_cache_entry_t;

static pkg_module_case_cache_entry_t
    g_pkg_module_case_cache[PKG_MODULE_CASE_CACHE_MAX];
static size_t g_pkg_module_case_cache_next;
static pthread_mutex_t g_pkg_module_case_cache_mutex = PTHREAD_MUTEX_INITIALIZER;

static uint64_t pkg_module_case_hash(uint64_t hash, const void *data,
                                     size_t length) {
  const unsigned char *bytes = data;
  for (size_t i = 0; i < length; ++i)
    hash = (hash ^ bytes[i]) * 1099511628211ull;
  return hash;
}

static uint64_t pkg_module_case_hash_field(uint64_t hash, int64_t value) {
  uint64_t field = (uint64_t)value;
  return pkg_module_case_hash(hash, &field, sizeof(field));
}

static uint64_t pkg_module_case_fingerprint(const char *title_id,
                                            const char *app0_path) {
  uint64_t hash = 14695981039346656037ull;
  hash = pkg_module_case_hash(hash, title_id, strlen(title_id));
  static const char *const files[] = {
      "eboot.bin", "eboot2.bin", "sce_sys/param.sfo"};
  for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i) {
    char path[MAX_PATH];
    int written = snprintf(path, sizeof(path), "%s/%s", app0_path, files[i]);
    struct stat st;
    bool found = written > 0 && (size_t)written < sizeof(path) &&
                 lstat(path, &st) == 0;
    hash = pkg_module_case_hash_field(hash, found ? 1 : 0);
    if (!found)
      continue;
    hash = pkg_module_case_hash_field(hash, (int64_t)st.st_ino);
    hash = pkg_module_case_hash_field(hash, (int64_t)st.st_size);
    hash = pkg_module_case_hash_field(hash, (int64_t)st.st_mtim.tv_sec);
    hash = pkg_module_case_hash_field(hash, (int64_t)st.st_mtim.tv_nsec);
    hash = pkg_module_case_hash_field(hash, (int64_t)st.st_ctim.tv_sec);
    hash = pkg_module_case_hash_field(hash, (int64_t)st.st_ctim.tv_nsec);
  }
  return hash;
}

static bool pkg_module_case_cached(const char *title_id, uint64_t fingerprint) {
  bool matched = false;
  pthread_mutex_lock(&g_pkg_module_case_cache_mutex);
  for (size_t i = 0; i < PKG_MODULE_CASE_CACHE_MAX; ++i) {
    if (g_pkg_module_case_cache[i].valid &&
        g_pkg_module_case_cache[i].fingerprint == fingerprint &&
        strcmp(g_pkg_module_case_cache[i].title_id, title_id) == 0) {
      matched = true;
      break;
    }
  }
  pthread_mutex_unlock(&g_pkg_module_case_cache_mutex);
  return matched;
}

static void pkg_module_case_store(const char *title_id, uint64_t fingerprint) {
  pthread_mutex_lock(&g_pkg_module_case_cache_mutex);
  pkg_module_case_cache_entry_t *entry = NULL;
  for (size_t i = 0; i < PKG_MODULE_CASE_CACHE_MAX; ++i) {
    if (g_pkg_module_case_cache[i].valid &&
        strcmp(g_pkg_module_case_cache[i].title_id, title_id) == 0) {
      entry = &g_pkg_module_case_cache[i];
      break;
    }
  }
  if (!entry) {
    entry = &g_pkg_module_case_cache[g_pkg_module_case_cache_next];
    g_pkg_module_case_cache_next =
        (g_pkg_module_case_cache_next + 1u) % PKG_MODULE_CASE_CACHE_MAX;
  }
  memset(entry, 0, sizeof(*entry));
  (void)strlcpy(entry->title_id, title_id, sizeof(entry->title_id));
  entry->fingerprint = fingerprint;
  entry->valid = true;
  pthread_mutex_unlock(&g_pkg_module_case_cache_mutex);
}

#define PKG_MODULE_CASE_SCAN_QUEUE_MAX 8u
#define PKG_MODULE_CASE_SCAN_START_DELAY_US 3000000ull

typedef struct {
  char title_id[MAX_TITLE_ID];
  char app0_path[MAX_PATH];
} pkg_module_case_task_t;

static pthread_mutex_t g_pkg_scan_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_pkg_scan_cond = PTHREAD_COND_INITIALIZER;
static pkg_module_case_task_t
    g_pkg_scan_queue[PKG_MODULE_CASE_SCAN_QUEUE_MAX];
static size_t g_pkg_scan_head;
static size_t g_pkg_scan_count;
static bool g_pkg_scan_worker_active;
static bool g_pkg_scan_stopping;

static bool pkg_module_case_source_present(const char *app0_path) {
  char path[MAX_PATH];
  int written = snprintf(path, sizeof(path), "%s/eboot.bin", app0_path);
  struct stat st;
  return written > 0 && (size_t)written < sizeof(path) &&
         lstat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static void *pkg_module_case_worker(void *arg) {
  (void)arg;
  for (;;) {
    pkg_module_case_task_t task;
    pthread_mutex_lock(&g_pkg_scan_mutex);
    while (g_pkg_scan_count == 0 && !g_pkg_scan_stopping)
      pthread_cond_wait(&g_pkg_scan_cond, &g_pkg_scan_mutex);
    if (g_pkg_scan_stopping) {
      g_pkg_scan_worker_active = false;
      pthread_mutex_unlock(&g_pkg_scan_mutex);
      break;
    }
    task = g_pkg_scan_queue[g_pkg_scan_head];
    g_pkg_scan_head = (g_pkg_scan_head + 1u) % PKG_MODULE_CASE_SCAN_QUEUE_MAX;
    g_pkg_scan_count--;
    pthread_mutex_unlock(&g_pkg_scan_mutex);

    // Let the launch finish its critical setup before touching a large app0.
    for (unsigned i = 0;
         i < PKG_MODULE_CASE_SCAN_START_DELAY_US / 100000u; ++i) {
      if (g_pkg_scan_stopping || should_stop_requested() ||
          runtime_sleep_mode_active())
        break;
      usleep(100000u);
    }
    if (g_pkg_scan_stopping || should_stop_requested() ||
        runtime_sleep_mode_active())
      continue;

    if (!pkg_module_case_source_present(task.app0_path))
      continue;
    uint64_t before = pkg_module_case_fingerprint(task.title_id,
                                                  task.app0_path);
    if (pkg_module_case_cached(task.title_id, before))
      continue;
    uint64_t started = monotonic_time_us();
    log_debug("  [SELF] pkg module case scan start: %s (%s)",
              task.title_id, task.app0_path);
    bool ok = sm_backport_module_case_for_source(task.app0_path,
                                                 task.title_id);
    uint64_t after = pkg_module_case_fingerprint(task.title_id,
                                                 task.app0_path);
    if (!ok || should_stop_requested() || runtime_sleep_mode_active() ||
        before != after || !pkg_module_case_source_present(task.app0_path))
      continue;
    pkg_module_case_store(task.title_id, after);
    uint64_t elapsed_ms =
        (monotonic_time_us() - started) / 1000ull;
    log_debug("  [SELF] pkg module case scan done: %s in %llu ms",
              task.title_id, (unsigned long long)elapsed_ms);
  }
  return NULL;
}

static void queue_pkg_module_case_backport(const char *title_id,
                                           const char *app0_path) {
  pthread_mutex_lock(&g_pkg_scan_mutex);
  if (g_pkg_scan_stopping) {
    pthread_mutex_unlock(&g_pkg_scan_mutex);
    return;
  }
  for (size_t i = 0; i < g_pkg_scan_count; ++i) {
    size_t slot = (g_pkg_scan_head + i) % PKG_MODULE_CASE_SCAN_QUEUE_MAX;
    if (strcmp(g_pkg_scan_queue[slot].title_id, title_id) == 0) {
      (void)strlcpy(g_pkg_scan_queue[slot].app0_path, app0_path,
                    sizeof(g_pkg_scan_queue[slot].app0_path));
      pthread_mutex_unlock(&g_pkg_scan_mutex);
      return;
    }
  }
  if (g_pkg_scan_count >= PKG_MODULE_CASE_SCAN_QUEUE_MAX) {
    pthread_mutex_unlock(&g_pkg_scan_mutex);
    return;
  }
  size_t slot =
      (g_pkg_scan_head + g_pkg_scan_count) % PKG_MODULE_CASE_SCAN_QUEUE_MAX;
  memset(&g_pkg_scan_queue[slot], 0, sizeof(g_pkg_scan_queue[slot]));
  (void)strlcpy(g_pkg_scan_queue[slot].title_id, title_id,
                sizeof(g_pkg_scan_queue[slot].title_id));
  (void)strlcpy(g_pkg_scan_queue[slot].app0_path, app0_path,
                sizeof(g_pkg_scan_queue[slot].app0_path));
  g_pkg_scan_count++;
  if (!g_pkg_scan_worker_active) {
    pthread_attr_t attr;
    pthread_t thread;
    if (pthread_attr_init(&attr) == 0) {
      (void)pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
      if (pthread_create(&thread, &attr, pkg_module_case_worker, NULL) == 0)
        g_pkg_scan_worker_active = true;
      pthread_attr_destroy(&attr);
    }
  }
  pthread_cond_signal(&g_pkg_scan_cond);
  pthread_mutex_unlock(&g_pkg_scan_mutex);
}

static void stop_pkg_module_case_worker(void) {
  pthread_mutex_lock(&g_pkg_scan_mutex);
  g_pkg_scan_stopping = true;
  g_pkg_scan_count = 0;
  g_pkg_scan_head = 0;
  pthread_cond_broadcast(&g_pkg_scan_cond);
  pthread_mutex_unlock(&g_pkg_scan_mutex);
}

bool sm_pkg_backport_source_is_in_use(const char *path) {
  if (!path || !path[0])
    return false;
  char sources[PKG_BACKPORT_MAX_SESSIONS][MAX_PATH];
  size_t count = 0;
  pthread_mutex_lock(&g_pkg_backport_mutex);
  for (size_t i = 0; i < PKG_BACKPORT_MAX_SESSIONS; ++i) {
    const pkg_backport_session_t *session = &g_pkg_backport_sessions[i];
    if (!session->installed || !session->root_source[0])
      continue;
    strlcpy(sources[count++], session->root_source, MAX_PATH);
  }
  pthread_mutex_unlock(&g_pkg_backport_mutex);
  for (size_t i = 0; i < count; ++i)
    if (paths_overlap(path, sources[i]))
      return true;
  return false;
}

static int session_namespace_status(const pkg_backport_session_t *session);
static bool cleanup_session_locked(pkg_backport_session_t *session,
                                   const char *reason);

static void reset_session_locked(pkg_backport_session_t *session) {
  free(session->destination_storage);
  memset(session, 0, sizeof(*session));
}

static const char *redirect_destination(
    const pkg_backport_session_t *session,
    const pkg_backport_redirect_t *redirect) {
  if (!session->destination_storage ||
      redirect->destination_offset == UINT32_MAX ||
      redirect->destination_offset >= session->destination_storage_size) {
    return NULL;
  }
  return session->destination_storage + redirect->destination_offset;
}

static bool reserve_destination_storage(pkg_backport_session_t *session,
                                        size_t needed) {
  if (needed <= session->destination_storage_capacity)
    return true;

  size_t capacity = session->destination_storage_capacity;
  if (capacity == 0)
    capacity = 4096u;
  while (capacity < needed) {
    if (capacity > SIZE_MAX / 2u) {
      errno = ENOMEM;
      return false;
    }
    capacity *= 2u;
  }

  char *storage = realloc(session->destination_storage, capacity);
  if (!storage) {
    errno = ENOMEM;
    return false;
  }
  session->destination_storage = storage;
  session->destination_storage_capacity = capacity;
  return true;
}

static bool resolve_pkg_app0_path(
    const char *title_id, char app0_path[MAX_PATH],
    pkg_backport_namespace_id_t *namespace_id) {
  app0_path[0] = '\0';
  memset(namespace_id, 0, sizeof(*namespace_id));
  DIR *dir = opendir("/mnt/sandbox");
  if (!dir)
    return false;

  size_t title_length = strlen(title_id);
  bool found = false;
  int scan_errno = 0;
  for (;;) {
    errno = 0;
    struct dirent *entry = readdir(dir);
    if (!entry) {
      scan_errno = errno;
      break;
    }
    size_t entry_length = strlen(entry->d_name);
    if (entry_length <= title_length + 1u ||
        strncmp(entry->d_name, title_id, title_length) != 0 ||
        entry->d_name[title_length] != '_') {
      continue;
    }
    const char *suffix = entry->d_name + title_length + 1u;
    if (!isdigit((unsigned char)suffix[0])) {
      continue;
    }
    errno = 0;
    char *end = NULL;
    (void)strtol(suffix, &end, 10);
    if (errno == ERANGE || !end || *end != '\0')
      continue;

    char candidate[MAX_PATH];
    int written = snprintf(candidate, sizeof(candidate),
                           "/mnt/sandbox/%s/app0", entry->d_name);
    if (written <= 0 || (size_t)written >= sizeof(candidate))
      continue;
    struct stat st;
    struct statfs fs;
    if (stat(candidate, &st) != 0) {
      if (errno == ENOENT || errno == ENOTDIR)
        continue;
      scan_errno = errno != 0 ? errno : EIO;
      break;
    }
    if (!S_ISDIR(st.st_mode))
      continue;
    if (statfs(candidate, &fs) != 0) {
      if (errno == ENOENT || errno == ENOTDIR)
        continue;
      scan_errno = errno != 0 ? errno : EIO;
      break;
    }
    if (strcmp(fs.f_fstypename, "nsfs") != 0 ||
        strcmp(fs.f_mntonname, candidate) != 0) {
      continue;
    }
    if (found) {
      scan_errno = EBUSY;
      break;
    }
    found = true;
    (void)strlcpy(app0_path, candidate, MAX_PATH);
    namespace_id->device = st.st_dev;
    memcpy(&namespace_id->fsid, &fs.f_fsid, sizeof(namespace_id->fsid));
  }
  if (closedir(dir) != 0 && scan_errno == 0)
    scan_errno = errno;
  if (scan_errno != 0) {
    app0_path[0] = '\0';
    memset(namespace_id, 0, sizeof(*namespace_id));
    errno = scan_errno;
    return false;
  }
  if (!found) {
    app0_path[0] = '\0';
    errno = ENOENT; // No suitable NSFS app0 is a harmless precondition skip.
    return false;
  }
  return true;
}

static pkg_backport_session_t *find_free_session_locked(void) {
  for (size_t i = 0; i < PKG_BACKPORT_MAX_SESSIONS; ++i) {
    if (!g_pkg_backport_sessions[i].installed)
      return &g_pkg_backport_sessions[i];
  }
  return NULL;
}

static bool namespace_id_equal(const pkg_backport_namespace_id_t *left,
                               const pkg_backport_namespace_id_t *right) {
  return left->device == right->device &&
         memcmp(&left->fsid, &right->fsid, sizeof(left->fsid)) == 0;
}

static pkg_backport_session_t *prepare_session_locked(
    const char *title_id, const char *source, const char *destination,
    const pkg_backport_namespace_id_t *namespace_id, bool *already_ready) {
  *already_ready = false;

  pkg_backport_session_t *session = NULL;
  for (size_t i = 0; i < PKG_BACKPORT_MAX_SESSIONS; ++i) {
    pkg_backport_session_t *candidate = &g_pkg_backport_sessions[i];
    if (!candidate->installed)
      continue;
    if (strcmp(candidate->title_id, title_id) == 0 &&
        strcmp(candidate->root_destination, destination) == 0 &&
        namespace_id_equal(&candidate->namespace_id, namespace_id)) {
      session = candidate;
      break;
    }
    // A new namespace does not prove the previous one was destroyed. Reclaim
    // only namespaces verified gone; retain live/covered ones in existing slots.
    if (session_namespace_status(candidate) > 0)
      reset_session_locked(candidate);
  }

  if (session) {
    if (session->ready && strcmp(session->root_source, source) == 0 &&
        strcmp(session->root_destination, destination) == 0) {
      *already_ready = true;
      return session;
    }
    errno = EBUSY;
    return NULL;
  }

  session = find_free_session_locked();
  if (!session) {
    errno = EBUSY;
    return NULL;
  }

  reset_session_locked(session);
  (void)strlcpy(session->title_id, title_id, sizeof(session->title_id));
  (void)strlcpy(session->root_source, source, sizeof(session->root_source));
  (void)strlcpy(session->root_destination, destination,
                sizeof(session->root_destination));
  session->namespace_id = *namespace_id;
  return session;
}

static bool delete_redirect(int fd, const char *destination,
                            int *delete_errno) {
  nsfs_delete_redirect_t request = {0};
  request.destination = destination;
  if (ioctl(fd, NSFS_IOCTL_DELETE_REDIRECT, &request) == 0) {
    *delete_errno = 0;
    return true;
  }
  *delete_errno = errno;
  if (*delete_errno == 0)
    *delete_errno = EIO;
  return *delete_errno == ENOENT || *delete_errno == EINVAL;
}

static bool create_redirect_locked(int fd, pkg_backport_session_t *session,
                                   const char *source,
                                   const char *destination, uint32_t type) {
  if (session->redirect_count >= PKG_BACKPORT_MAX_REDIRECTS) {
    errno = E2BIG;
    return false;
  }

  size_t destination_length = strlen(destination) + 1u;
  if (destination_length > SIZE_MAX - session->destination_storage_size) {
    errno = EOVERFLOW;
    return false;
  }
  size_t destination_offset = session->destination_storage_size;
  size_t needed = destination_offset + destination_length;
  if (destination_offset > UINT32_MAX ||
      !reserve_destination_storage(session, needed)) {
    if (destination_offset > UINT32_MAX)
      errno = EOVERFLOW;
    return false;
  }

  nsfs_redirect_desc_t request = {0};
  request.source = source;
  request.destination = destination;
  request.type = type;
  request.scope = NSFS_SCOPE_UNCONDITIONAL;
  request.budget_id = NSFS_BUDGET_BIGAPP;
  if (ioctl(fd, NSFS_IOCTL_CREATE_REDIRECT, &request) != 0) {
    if (errno == 0)
      errno = EIO;
    return false;
  }

  pkg_backport_redirect_t *redirect =
      &session->redirects[session->redirect_count++];
  memcpy(session->destination_storage + destination_offset, destination,
         destination_length);
  session->destination_storage_size = needed;
  redirect->destination_offset = (uint32_t)destination_offset;
  return true;
}

static bool create_child_redirects_locked(int fd,
                                          pkg_backport_session_t *session,
                                          const char *source_directory,
                                          const char *destination_directory,
                                          bool source_root, unsigned depth) {
  if (depth >= PKG_BACKPORT_MAX_DIRECTORY_DEPTH) {
    errno = ELOOP;
    return false;
  }
  DIR *dir = opendir(source_directory);
  if (!dir) {
    if (errno == 0)
      errno = EIO;
    return false;
  }

  int failure_errno = 0;
  for (;;) {
    errno = 0;
    struct dirent *entry = readdir(dir);
    if (!entry) {
      failure_errno = errno;
      break;
    }
    if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
      continue;
    if (source_root && strcmp(entry->d_name, "fakelib2") == 0)
      continue;

    char child_source[MAX_PATH];
    char child_destination[MAX_PATH];
    int source_written =
        snprintf(child_source, sizeof(child_source), "%s/%s",
                 source_directory, entry->d_name);
    int destination_written =
        snprintf(child_destination, sizeof(child_destination), "%s/%s",
                 destination_directory, entry->d_name);
    if (source_written <= 0 ||
        (size_t)source_written >= sizeof(child_source) ||
        destination_written <= 0 ||
        (size_t)destination_written >= sizeof(child_destination)) {
      failure_errno = ENAMETOOLONG;
      break;
    }

    struct stat source_st;
    if (lstat(child_source, &source_st) != 0) {
      failure_errno = errno != 0 ? errno : EIO;
      break;
    }
    if (S_ISREG(source_st.st_mode)) {
      if (!create_redirect_locked(fd, session, child_source,
                                  child_destination, NSFS_REDIRECT_PLAIN)) {
        failure_errno = errno != 0 ? errno : EIO;
        break;
      }
      continue;
    }
    if (!S_ISDIR(source_st.st_mode))
      continue;

    struct stat destination_st;
    if (stat(child_destination, &destination_st) == 0) {
      if (!S_ISDIR(destination_st.st_mode)) {
        failure_errno = ENOTDIR;
        break;
      }
      if (!create_child_redirects_locked(fd, session, child_source,
                                         child_destination, false,
                                         depth + 1u)) {
        failure_errno = errno != 0 ? errno : EIO;
        break;
      }
      continue;
    }
    if (errno != ENOENT ||
        !create_redirect_locked(fd, session, child_source,
                                child_destination, NSFS_REDIRECT_OVERLAY)) {
      failure_errno = errno != 0 ? errno : EIO;
      break;
    }
  }

  if (closedir(dir) != 0 && failure_errno == 0)
    failure_errno = errno != 0 ? errno : EIO;
  if (failure_errno == 0)
    return true;
  errno = failure_errno;
  return false;
}

// 0: the recorded namespace is accessible; 1: it is gone; -1: unavailable or
// covered. Never issue path-based delete ioctls against an unverified namespace.
static int session_namespace_status(const pkg_backport_session_t *session) {
  struct stat st;
  struct statfs fs;
  if (stat(session->root_destination, &st) == 0) {
    if (S_ISDIR(st.st_mode)) {
      if (statfs(session->root_destination, &fs) == 0) {
        pkg_backport_namespace_id_t current = {.device = st.st_dev};
        memcpy(&current.fsid, &fs.f_fsid, sizeof(current.fsid));
        if (strcmp(fs.f_fstypename, "nsfs") == 0 &&
            strcmp(fs.f_mntonname, session->root_destination) == 0 &&
            namespace_id_equal(&session->namespace_id, &current))
          return 0;
      } else if (errno != ENOENT && errno != ENOTDIR) {
        return -1;
      }
    }
  } else if (errno != ENOENT && errno != ENOTDIR) {
    return -1;
  }

  struct statfs *mounts = NULL;
  int count = sm_mount_table_snapshot(&mounts);
  if (count < 0)
    return -1;
  bool present = false;
  for (int i = 0; i < count; ++i) {
    if (strcmp(mounts[i].f_fstypename, "nsfs") == 0 &&
        memcmp(&mounts[i].f_fsid, &session->namespace_id.fsid,
               sizeof(session->namespace_id.fsid)) == 0) {
      present = true;
      break;
    }
  }
  free(mounts);
  if (present) {
    errno = EBUSY;
    return -1;
  }
  return 1;
}

static bool cleanup_session_locked(pkg_backport_session_t *session,
                                   const char *reason) {
  if (!session->installed)
    return true;

  session->ready = false;
  size_t redirect_count = session->redirect_count;
  int status = session_namespace_status(session);
  if (status < 0)
    return false;
  if (status > 0) {
    log_debug("  [BKP][NSFS] redirects released with namespace: title=%s "
              "count=%zu reason=%s",
              session->title_id, redirect_count, reason);
    reset_session_locked(session);
    return true;
  }

  int fd = open(NSFS_CONTROL_DEVICE, O_RDWR);
  if (fd < 0) {
    int open_errno = errno;
    if (session->cleanup_deadline_us == 0)
      log_debug("  [BKP][NSFS] redirect cleanup unavailable: title=%s "
              "reason=%s error=%d (%s)",
              session->title_id, reason, open_errno, strerror(open_errno));
    errno = open_errno;
    return false;
  }

  bool cleaned = true;
  int first_errno = 0;
  for (size_t i = session->redirect_count; i > 0; --i) {
    pkg_backport_redirect_t *redirect = &session->redirects[i - 1u];
    const char *destination = redirect_destination(session, redirect);
    if (!destination) {
      if (redirect->destination_offset != UINT32_MAX) {
        first_errno = EIO;
        cleaned = false;
      }
      continue;
    }
    int delete_errno = 0;
    if (!delete_redirect(fd, destination, &delete_errno)) {
      if (first_errno == 0 || first_errno == EBUSY)
        first_errno = delete_errno;
      cleaned = false;
      if (session->cleanup_deadline_us == 0)
        log_debug("  [BKP][NSFS] redirect cleanup failed: title=%s dst=%s "
                "reason=%s error=%d (%s)",
                session->title_id, destination, reason, delete_errno,
                strerror(delete_errno));
      continue;
    }
    redirect->destination_offset = UINT32_MAX;
  }
  (void)close(fd);
  if (!cleaned) {
    errno = first_errno;
    return false;
  }

  log_debug("  [BKP][NSFS] redirects removed: title=%s count=%zu reason=%s",
            session->title_id, redirect_count, reason);
  reset_session_locked(session);
  return true;
}

static void schedule_pkg_cleanup(pkg_backport_session_t *session) {
  int cleanup_errno = errno != 0 ? errno : EIO;
  if (runtime_sleep_mode_active() || should_stop_requested()) {
    session->cleanup_next_us = 0;
    return;
  }
  if (cleanup_errno != EBUSY) {
    session->cleanup_next_us = 0;
    log_debug("  [BKP][NSFS] cleanup retained: title=%s error=%d (%s)",
              session->title_id, cleanup_errno, strerror(cleanup_errno));
    return;
  }
  uint64_t now_us = monotonic_time_us();
  if (session->cleanup_deadline_us == 0 && now_us != 0) {
    session->cleanup_deadline_us = now_us + GAME_SANDBOX_CLEANUP_TIMEOUT_US;
    log_debug("  [BKP][NSFS] busy redirect cleanup scheduled: %s",
              session->title_id);
  }
  if (now_us == 0 || now_us >= session->cleanup_deadline_us) {
    session->cleanup_next_us = 0;
    log_debug("  [BKP][NSFS] cleanup wait ended; retaining redirects: %s",
              session->title_id);
    return;
  }
  bool needs_wake = session->cleanup_next_us == 0;
  uint64_t next_us = now_us + GAME_LIFECYCLE_POLL_INTERVAL_US;
  session->cleanup_next_us = next_us < session->cleanup_deadline_us
                                 ? next_us : session->cleanup_deadline_us;
  if (needs_wake)
    wake_game_lifecycle_watcher();
}

uint64_t sm_pkg_backport_next_cleanup_us(void) {
  uint64_t next_us = 0;
  pthread_mutex_lock(&g_pkg_backport_mutex);
  for (size_t i = 0; i < PKG_BACKPORT_MAX_SESSIONS; ++i) {
    uint64_t due_us = g_pkg_backport_sessions[i].cleanup_next_us;
    if (due_us != 0 && (next_us == 0 || due_us < next_us))
      next_us = due_us;
  }
  pthread_mutex_unlock(&g_pkg_backport_mutex);
  return next_us;
}

void sm_pkg_backport_poll_cleanup(void) {
  pthread_mutex_lock(&g_pkg_backport_mutex);
  uint64_t now_us = monotonic_time_us();
  for (size_t i = 0; i < PKG_BACKPORT_MAX_SESSIONS; ++i) {
    pkg_backport_session_t *session = &g_pkg_backport_sessions[i];
    if (runtime_sleep_mode_active() || should_stop_requested()) {
      session->cleanup_next_us = 0;
      continue;
    }
    if (session->cleanup_next_us != 0 &&
        (now_us == 0 || now_us >= session->cleanup_next_us)) {
      if (!cleanup_session_locked(session, "exit retry"))
        schedule_pkg_cleanup(session);
    }
  }
  pthread_mutex_unlock(&g_pkg_backport_mutex);
}

bool sm_pkg_backport_on_sandbox_ready(const char *title_id) {
  if (!title_id || !is_supported_game_title_id(title_id))
    return true;

  char app0_path[MAX_PATH];
  pkg_backport_namespace_id_t namespace_id;
  bool app0_resolved =
      resolve_pkg_app0_path(title_id, app0_path, &namespace_id) == 0;
  int app0_errno = app0_resolved ? 0 : errno;
  if (app0_resolved)
    queue_pkg_module_case_backport(title_id, app0_path);

  char source[MAX_PATH];
  if (!resolve_backport_path_for_title(title_id, NULL, source))
    return true;

  if (!app0_resolved) {
    bool skipped = app0_errno == ENOENT || app0_errno == ENOTDIR;
    if (!skipped)
      log_debug("  [BKP][NSFS] package app0 lookup failed: title=%s error=%d (%s)",
                title_id, app0_errno, strerror(app0_errno));
    errno = app0_errno;
    return skipped;
  }

  pthread_mutex_lock(&g_pkg_backport_mutex);
  // The request can have waited behind suspend or shutdown cleanup.
  if (runtime_sleep_mode_active() || should_stop_requested()) {
    pthread_mutex_unlock(&g_pkg_backport_mutex);
    errno = EBUSY;
    return false;
  }
  bool already_ready = false;
  pkg_backport_session_t *session = prepare_session_locked(
      title_id, source, app0_path, &namespace_id, &already_ready);
  if (!session) {
    pthread_mutex_unlock(&g_pkg_backport_mutex);
    return false;
  }
  if (already_ready) {
    pthread_mutex_unlock(&g_pkg_backport_mutex);
    return true;
  }

  int fd = open(NSFS_CONTROL_DEVICE, O_RDWR);
  if (fd >= 0) {
    // Resolution happened before taking the session lock and opening nsfsctl.
    // Do not create redirects if that namespace was replaced in the meantime.
    int status = session_namespace_status(session);
    if (status != 0) {
      int namespace_errno = status > 0 ? ENOENT : (errno != 0 ? errno : EIO);
      (void)close(fd);
      reset_session_locked(session);
      pthread_mutex_unlock(&g_pkg_backport_mutex);
      errno = namespace_errno;
      return status > 0;
    }
  }
  bool redirects_created =
      fd >= 0 && create_child_redirects_locked(fd, session, source, app0_path,
                                               true, 0u);
  int redirect_errno = redirects_created ? 0 : (errno != 0 ? errno : EIO);

  if (redirect_errno != 0) {
    if (fd >= 0)
      (void)close(fd);
    session->installed = session->redirect_count != 0;
    if (!cleanup_session_locked(session, "rollback"))
      schedule_pkg_cleanup(session);
    else
      reset_session_locked(session);
    pthread_mutex_unlock(&g_pkg_backport_mutex);
    log_debug("  [BKP][NSFS] file redirect failed: title=%s src=%s dst=%s "
              "error=%d (%s)",
              title_id, source, app0_path, redirect_errno,
              strerror(redirect_errno));
    notify_system_l10n(SM_L10N_BACKPORT_OVERLAY_FAILED, title_id,
                       source, (uint32_t)redirect_errno);
    errno = redirect_errno;
    return false;
  }
  (void)close(fd);

  if (session->redirect_count == 0) {
    reset_session_locked(session);
    pthread_mutex_unlock(&g_pkg_backport_mutex);
    return true;
  }

  size_t redirect_count = session->redirect_count;
  session->installed = true;
  session->ready = true;
  pthread_mutex_unlock(&g_pkg_backport_mutex);

  log_debug("  [BKP][NSFS] package file fallback active: title=%s src=%s "
            "dst=%s redirects=%zu",
            title_id, source, app0_path, redirect_count);
  return true;
}

void sm_pkg_backport_on_launch_failed(const char *title_id) {
  if (!title_id)
    return;
  pthread_mutex_lock(&g_pkg_backport_mutex);
  for (size_t i = 0; i < PKG_BACKPORT_MAX_SESSIONS; ++i) {
    pkg_backport_session_t *session = &g_pkg_backport_sessions[i];
    if (session->installed && session->pid <= 0 &&
        strcmp(session->title_id, title_id) == 0 &&
        !cleanup_session_locked(session, "launch failed"))
      schedule_pkg_cleanup(session);
  }
  pthread_mutex_unlock(&g_pkg_backport_mutex);
}

void sm_pkg_backport_on_exec(pid_t pid, const char *title_id) {
  if (pid <= 0 || !title_id || !is_supported_game_title_id(title_id))
    return;

  pthread_mutex_lock(&g_pkg_backport_mutex);
  for (size_t i = 0; i < PKG_BACKPORT_MAX_SESSIONS; ++i) {
    pkg_backport_session_t *session = &g_pkg_backport_sessions[i];
    if (session->installed && strcmp(session->title_id, title_id) == 0) {
      session->pid = pid;
      session->cleanup_next_us = 0;
      session->cleanup_deadline_us = 0;
    }
  }
  pthread_mutex_unlock(&g_pkg_backport_mutex);
}

void sm_pkg_backport_on_exit(pid_t pid) {
  if (pid <= 0)
    return;
  pthread_mutex_lock(&g_pkg_backport_mutex);
  for (size_t i = 0; i < PKG_BACKPORT_MAX_SESSIONS; ++i) {
    pkg_backport_session_t *session = &g_pkg_backport_sessions[i];
    if (session->installed && session->pid == pid &&
        !cleanup_session_locked(session, "game exit"))
      schedule_pkg_cleanup(session);
  }
  pthread_mutex_unlock(&g_pkg_backport_mutex);
}

void sm_pkg_backport_shutdown(void) {
  stop_pkg_module_case_worker();
  pthread_mutex_lock(&g_pkg_backport_mutex);
  for (size_t i = 0; i < PKG_BACKPORT_MAX_SESSIONS; ++i) {
    pkg_backport_session_t *session = &g_pkg_backport_sessions[i];
    if (!cleanup_session_locked(session, "shutdown"))
      log_debug("  [BKP][NSFS] shutdown retained redirects: title=%s error=%d",
                session->title_id, errno);
    session->cleanup_next_us = 0;
    session->cleanup_deadline_us = 0;
  }
  pthread_mutex_unlock(&g_pkg_backport_mutex);
}
