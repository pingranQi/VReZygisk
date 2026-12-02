#ifndef REZYGISK_MOUNT_RESTORE_H
#define REZYGISK_MOUNT_RESTORE_H
#include <stdbool.h>
#include <stdint.h>
bool revert_root_mounts(uint32_t info_flags);
#endif
