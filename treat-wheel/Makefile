ROOT_DIR := ..
include ../common.mk

BUILD_DIR ?= $(ROOT_DIR)/build
OUT_DIR = $(BUILD_DIR)/obj/$(BUILD_TYPE)/treat-wheel/$(ARCH)
OUT = $(OUT_DIR)/libtreatwheel.so

SRCS = src/lib/main.c src/lib/hiding.c src/lib/elf_util.c src/lib/rz_daemon.c src/lib/utils.c

BASE_CFLAGS = $(NDK_CFLAGS) -std=c99 -D_GNU_SOURCE -DIS_ZYGISK_LIB -fPIC \
              -fvisibility=hidden -fvisibility-inlines-hidden -Wall -Wextra \
              -Wformat -Wshadow -Wno-unused-parameter -Wno-unused-function \
              -Wno-gnu-zero-variadic-macro-arguments \
              -Wno-gnu-statement-expression-from-macro-expansion

ifeq ($(BUILD_TYPE),release)
  TYPE_CFLAGS = -O3 -flto -DNDEBUG
  TYPE_LDFLAGS = -flto -Wl,--strip-all
else
  TYPE_CFLAGS = -O0 -g -DDEBUG
  TYPE_LDFLAGS =
endif

.PHONY: all clean
all: $(OUT)

$(OUT): $(SRCS) src/lib/zygisk.h src/lib/utils.h src/lib/hiding.h src/lib/elf_util.h src/lib/rz_daemon.h
	@mkdir -p $(OUT_DIR)
	$(CC_ARCH) $(BASE_CFLAGS) $(TYPE_CFLAGS) -Isrc/lib $(SRCS) \
		-shared -nostartfiles -Wl,-soname,libtreatwheel.so \
		-Wl,--no-undefined -Wl,--gc-sections -Wl,--exclude-libs,ALL \
		$(TYPE_LDFLAGS) -llog -ldl -pthread -lm -o $@
ifeq ($(BUILD_TYPE),release)
	$(STRIP) --strip-all $@
endif

clean:
	rm -rf $(BUILD_DIR)/obj/$(BUILD_TYPE)/treat-wheel
