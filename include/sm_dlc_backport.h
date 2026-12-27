#ifndef SM_DLC_BACKPORT_H
#define SM_DLC_BACKPORT_H

#include <stdbool.h>

// Builds/refreshes the dlc_emu backport overlay for an installed PS5 title
// from its installed add-on packages. Returns true when the title has no DLC
// or its cached backport is ready. Safe to call repeatedly.
bool sm_dlc_backport_prepare_title(const char *title_id);

// Removes generated DLC backport files and the extraction cache for a title.
bool sm_dlc_backport_clear_title(const char *title_id);

void sm_dlc_backport_shutdown(void);

#endif
