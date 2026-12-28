#include "sm_platform.h"

#include "sm_appdb.h"
#include "sm_filesystem.h"
#include "sm_install.h"
#include "sm_log.h"
#include "sm_paths.h"
#include "sm_shell_icon.h"

#define SM_SHELL_ICON_TITLE_ID "FAKE10101"
#define SM_SHELL_ICON_DIR APP_BASE "/" SM_SHELL_ICON_TITLE_ID
#define SM_SHELL_ICON_SCE_SYS_DIR SM_SHELL_ICON_DIR "/sce_sys"
#define SM_SHELL_ICON_APPMETA_DIR APPMETA_BASE "/" SM_SHELL_ICON_TITLE_ID

extern unsigned char smp_icon_png[];
extern unsigned int smp_icon_png_len;
extern unsigned char assets_shell_icon_param_json[];
extern unsigned int assets_shell_icon_param_json_len;

static bool ensure_directory(const char *path) {
  struct stat st;
  if (stat(path, &st) == 0) {
    if (S_ISDIR(st.st_mode))
      return true;
    errno = ENOTDIR;
    return false;
  }
  if (errno != ENOENT)
    return false;
  return mkdir(path, 0755) == 0;
}

static bool install_asset(const char *path, const unsigned char *data,
                          size_t size) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0)
    return false;

  size_t offset = 0;
  while (offset < size) {
    ssize_t written = write(fd, data + offset, size - offset);
    if (written < 0) {
      if (errno == EINTR)
        continue;
      break;
    }
    if (written == 0) {
      errno = EIO;
      break;
    }
    offset += (size_t)written;
  }

  int saved_errno = offset == size ? 0 : errno;
  if (close(fd) != 0 && saved_errno == 0)
    saved_errno = errno;
  if (saved_errno == 0)
    return true;

  (void)unlink(path);
  errno = saved_errno;
  return false;
}

static bool stage_icon_files(void) {
  if (!ensure_directory(APP_BASE) || !ensure_directory(SM_SHELL_ICON_DIR) ||
      !ensure_directory(SM_SHELL_ICON_SCE_SYS_DIR)) {
    log_debug("  [SHELLICON] failed to create app directory: %s",
              strerror(errno));
    return false;
  }

  if (!install_asset(SM_SHELL_ICON_SCE_SYS_DIR "/icon0.png", smp_icon_png,
                     (size_t)smp_icon_png_len)) {
    log_debug("  [SHELLICON] failed to stage icon0.png: %s",
              strerror(errno));
    return false;
  }
  if (!install_asset(SM_SHELL_ICON_SCE_SYS_DIR "/param.json",
                     assets_shell_icon_param_json,
                     (size_t)assets_shell_icon_param_json_len)) {
    log_debug("  [SHELLICON] failed to stage param.json: %s",
              strerror(errno));
    return false;
  }

  // The launcher metadata is copied to appmeta by the system installer on
  // first registration; refresh it in place so existing installations pick
  // up the current name and icon too.
  if (!ensure_directory(APPMETA_BASE) ||
      !ensure_directory(SM_SHELL_ICON_APPMETA_DIR)) {
    log_debug("  [SHELLICON] failed to create appmeta directory: %s",
              strerror(errno));
    return false;
  }
  if (!install_asset(SM_SHELL_ICON_APPMETA_DIR "/icon0.png", smp_icon_png,
                     (size_t)smp_icon_png_len)) {
    log_debug("  [SHELLICON] failed to stage appmeta icon0.png: %s",
              strerror(errno));
    return false;
  }
  if (!install_asset(SM_SHELL_ICON_APPMETA_DIR "/param.json",
                     assets_shell_icon_param_json,
                     (size_t)assets_shell_icon_param_json_len)) {
    log_debug("  [SHELLICON] failed to stage appmeta param.json: %s",
              strerror(errno));
    return false;
  }
  return true;
}

void sm_shell_icon_install_if_missing(void) {
  bool already_installed = is_installed(SM_SHELL_ICON_TITLE_ID);
  if (!stage_icon_files())
    return;

  int result = 0;
  if (!sm_install_register_title_dir(SM_SHELL_ICON_TITLE_ID, APP_BASE "/",
                                     &result)) {
    log_debug("  [SHELLICON] AppInstallTitleDir unavailable");
    return;
  }

  if (result != 0 && (uint32_t)result != 0x80990002u) {
    log_debug("  [SHELLICON] registration failed: code=0x%08X",
              (uint32_t)result);
    return;
  }

  invalidate_app_db_title_cache();
  log_debug("  [SHELLICON] %s: %s", already_installed ? "updated" : "installed",
            SM_SHELL_ICON_TITLE_ID);
}
