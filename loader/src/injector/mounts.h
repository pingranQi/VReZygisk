#ifndef REZYGISK_MOUNTS_H
#define REZYGISK_MOUNTS_H

#include <stdbool.h>

/* Detach root/module mounts from a private copy of the current process namespace. */
bool revert_root_mounts_here(void);

/* Disable in-place revert and force the daemon's cached clean namespace. */
bool mount_revert_mode_enabled(void);
bool mount_force_clean_namespace(void);

/* Refresh bionic's cached mount-table line after changing mount visibility. */
bool refresh_mount_line(void);

#endif /* REZYGISK_MOUNTS_H */
