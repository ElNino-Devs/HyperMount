#ifndef SM_DLC_BACKPORT_H
#define SM_DLC_BACKPORT_H

#include <stdbool.h>
#include <stddef.h>
#include "sm_limits.h"

typedef struct {
  bool prepared;
  size_t dlc_count;
  char backport_path[MAX_PATH];
  char state[32];
} sm_dlc_backport_status_t;

// Builds/refreshes the dlc_emu backport overlay for an installed PS5 title
// from its installed add-on packages. Returns true when the title has no DLC
// or its cached backport is ready. Safe to call repeatedly.
bool sm_dlc_backport_prepare_title(const char *title_id);
bool sm_dlc_backport_prepare_all_installed(void);
bool sm_dlc_backport_get_status(const char *title_id, sm_dlc_backport_status_t *out);
// Removes generated DLC backport files and the extraction cache for a title.
bool sm_dlc_backport_clear_title(const char *title_id);
void sm_dlc_backport_start(void);
void sm_dlc_backport_stop(void);
void sm_dlc_backport_shutdown(void);

#endif
