#ifndef HIDING_H
#define HIDING_H

#include <stdbool.h>
#include <sys/types.h>

/* Hide the injector and private file-backed mappings owned by /data/adb. */
bool hide_module_maps(dev_t self_dev, ino_t self_ino);

/* Whether the current process already completed its maps pass. */
bool module_maps_hidden(void);

#endif /* HIDING_H */
