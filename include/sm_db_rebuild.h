#ifndef SM_DB_REBUILD_H
#define SM_DB_REBUILD_H

#include <stdbool.h>
#include <stddef.h>

#include "sm_limits.h"

typedef struct {
  char title_id[MAX_TITLE_ID];
  char action[16];
  char detail[160];
} sm_db_rebuild_item_t;

typedef struct {
  size_t found;
  size_t restored;
  size_t skipped;
  size_t failed;
  char backup_path[MAX_PATH];
  bool backup_created;
  sm_db_rebuild_item_t *items;
  size_t item_count;
  size_t item_capacity;
} sm_db_rebuild_result_t;

// Rebuild missing app.db/appinfo.db rows for installed packages under
// /user/app and /mnt/ext1/user/app. Never runs automatically.
// Returns 0 when the pass completed (individual title failures are counted in
// the result), or a positive errno for a fatal setup/backup error.
int sm_db_rebuild_run(sm_db_rebuild_result_t *result);
void sm_db_rebuild_result_free(sm_db_rebuild_result_t *result);

#endif
