#ifndef SM_DLC_EXTRACT_H
#define SM_DLC_EXTRACT_H

#include <stddef.h>

// Extracts the inner PFS files and the plaintext CNT metadata files
// (sce_sys/param.json, icons, PlayGo tables) of a PS5 debug package
// (FIH/outer PFS, plaintext or all-zero-passcode encrypted/NAPS/inner PFS
// with Kraken blocks) into out_dir.
// filter(path, user) returning 0 skips the file; NULL extracts every file.
// Returns 0 on success or -1 with a message in err.
int sm_dlc_extract_pkg(const char *pkg_path, const char *out_dir,
                       int (*filter)(const char *path, void *user),
                       void *user, char *err, size_t err_len);

#endif
