ROOT_DIR := ..
include ../common.mk
BUILD_DIR ?= $(ROOT_DIR)/build/$(ROOT_IMPL)
ROOT_IMPL ?= ksu
OBJ_ROOT = $(BUILD_DIR)/obj/$(BUILD_TYPE)/zygiskd
OBJ_DIR = $(OBJ_ROOT)/$(ARCH)
ZKSU_VERSION ?= $(VER_NAME)

ifeq ($(ROOT_IMPL),ksu)
	ROOT_IMPL_SRCS = src/root_impl/kernelsu.c
	ROOT_IMPL_CFLAGS = -DROOT_IMPL_KSU
else ifeq ($(ROOT_IMPL),apatch)
	ROOT_IMPL_SRCS = src/root_impl/apatch.c src/root_impl/magisk.c
	ROOT_IMPL_CFLAGS = -DROOT_IMPL_APATCH
else
	$(error Unsupported ROOT_IMPL '$(ROOT_IMPL)'; choose ksu or apatch)
endif

ifeq ($(BUILD_TYPE),release)
	TYPE_CFLAGS = -O3 -ffast-math -flto -DNDEBUG -fvisibility=hidden -fdata-sections -ffunction-sections -fno-unwind-tables -fno-asynchronous-unwind-tables
	TYPE_LDFLAGS = -Wl,--strip-all -Wl,--gc-sections -flto
else
	TYPE_CFLAGS = -g -O0 -DDEBUG
	TYPE_LDFLAGS =
endif

ZYGISKD_CFLAGS = -D_GNU_SOURCE -std=c99 -Wpedantic -Wall -Wextra -Werror \
			 -Wformat -Wuninitialized -Wshadow -Wno-zero-length-array \
			 -Wno-fixed-enum-extension -Wno-unknown-warning-option \
			 -Wno-c23-extensions -Wconversion \
			 -DMIN_APATCH_VERSION=$(MIN_APATCH_VERSION) \
			 -DMIN_KSU_VERSION=$(MIN_KSU_VERSION) \
			 -DMIN_MAGISK_VERSION=$(MIN_MAGISK_VERSION) \
			 $(ROOT_IMPL_CFLAGS) '-DZKSU_VERSION="$(ZKSU_VERSION)"'

SRCS = $(ROOT_IMPL_SRCS) src/root_impl/common.c src/companion.c src/main.c src/utils.c src/zygiskd.c
SHARED_MOUNT_OBJ = $(OBJ_DIR)/mount_restore.o
OBJS = $(patsubst src/%.c,$(OBJ_DIR)/%.o,$(SRCS)) $(SHARED_MOUNT_OBJ)
BIN = $(OBJ_DIR)/zygiskd
INCLUDES = -Isrc -Isrc/root_impl -I../loader/src/include

.PHONY: all arch clean
all:
	@for arch in $(ARCHS); do \
		$(MAKE) BUILD_TYPE=$(BUILD_TYPE) BUILD_DIR=$(BUILD_DIR) ROOT_IMPL=$(ROOT_IMPL) ARCH=$$arch ZKSU_VERSION=$(ZKSU_VERSION) arch; \
	done
	@mkdir -p $(OBJ_ROOT)
	@touch $(OBJ_ROOT)/.done
arch: $(BIN)
clean:
	rm -rf $(BUILD_DIR)/obj/$(BUILD_TYPE)/zygiskd
$(OBJ_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC_ARCH) $(ZYGISKD_CFLAGS) $(TYPE_CFLAGS) $(INCLUDES) -c $< -o $@

$(SHARED_MOUNT_OBJ): ../loader/src/common/mount_restore.c
	@mkdir -p $(dir $@)
	$(CC_ARCH) $(ZYGISKD_CFLAGS) $(TYPE_CFLAGS) $(INCLUDES) -c $< -o $@
$(BIN): $(OBJS)
	@mkdir -p $(dir $@)
	$(CC_ARCH) $(TYPE_LDFLAGS) $(OBJS) -llog -o $@
