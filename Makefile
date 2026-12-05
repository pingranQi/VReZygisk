ROOT_IMPL ?= ksu
BUILD_DIR ?= $(CURDIR)/build/$(ROOT_IMPL)
include common.mk

ifeq ($(ROOT_IMPL),ksu)
FLAVOR_NAME := KernelSU
MODULE_LABEL := $(MODULE_NAME)
ZIP_PREFIX := ReZygisk
else ifeq ($(ROOT_IMPL),apatch)
FLAVOR_NAME := APatch
MODULE_LABEL := $(MODULE_NAME) (APatch)
ZIP_PREFIX := ReZygisk-APatch
else
$(error Unsupported ROOT_IMPL '$(ROOT_IMPL)'; choose ksu or apatch (APatch + Magisk))
endif

.DEFAULT_GOAL := all
OBJ_DIR = $(BUILD_DIR)/obj/$(BUILD_TYPE)
MODULE_OUT = $(BUILD_DIR)/module/$(BUILD_TYPE)
ZIP_DIR = $(BUILD_DIR)/out
ZKSU_VERSION = $(VER_NAME)-$(VER_CODE)-$(COMMIT_HASH)-$(BUILD_TYPE)
ZIP_NAME = $(ZIP_PREFIX)-$(VER_NAME)-$(VER_CODE)-$(COMMIT_HASH)-$(BUILD_TYPE).zip
ZIP_FILE = $(ZIP_DIR)/$(ZIP_NAME)

ifeq ($(TERMUX_VERSION),)
	ADB_CMD := adb push $(ZIP_FILE) /data/local/tmp && adb shell
	INSTALL_PATH := /data/local/tmp/$(ZIP_NAME)
	REBOOT_CMD := adb reboot
else
	INSTALL_PATH := $(ZIP_FILE)
	REBOOT_CMD := su -c reboot
endif

LOADER_DONE = $(OBJ_DIR)/loader/.done
ZYGISKD_DONE = $(OBJ_DIR)/zygiskd/.done
TREAT_WHEEL_DONE = $(OBJ_DIR)/treat-wheel/.done
TREAT_WHEEL_INPUTS = treat-wheel/Makefile $(shell find treat-wheel/src -type f | sort)
MODULE_DONE = $(BUILD_DIR)/module-$(BUILD_TYPE).done
LOADER_INPUTS = common.mk loader/Makefile common/mountinfo.c common/mountinfo.h $(shell find loader/src -type f | sort)
ZYGISKD_INPUTS = common.mk zygiskd/Makefile common/mountinfo.c common/mountinfo.h $(shell find zygiskd/src -type f | sort) $(shell find loader/src/include -type f 2>/dev/null | sort)
MODULE_INPUTS = scripts/sign.py $(shell find module/src -type f | sort) $(wildcard module/private_key module/public_key)

.PHONY: all all-flavors kernelsu apatch magisk debug release build clean installKsu installMagisk installAPatch install-flavor installKsuAndReboot installMagiskAndReboot installAPatchAndReboot analyzer

all: debug release
all-flavors: kernelsu apatch

kernelsu:
	$(MAKE) ROOT_IMPL=ksu BUILD_DIR=$(CURDIR)/build/ksu debug
	$(MAKE) ROOT_IMPL=ksu BUILD_DIR=$(CURDIR)/build/ksu release

apatch:
	$(MAKE) ROOT_IMPL=apatch BUILD_DIR=$(CURDIR)/build/apatch debug
	$(MAKE) ROOT_IMPL=apatch BUILD_DIR=$(CURDIR)/build/apatch release

# Compatibility alias: Magisk is included in the APatch-flavour archive.
magisk: apatch

debug:
	$(MAKE) BUILD_TYPE=debug BUILD_DIR=$(BUILD_DIR) build
release:
	$(MAKE) BUILD_TYPE=release BUILD_DIR=$(BUILD_DIR) build
build: $(ZIP_FILE)

$(LOADER_DONE): $(LOADER_INPUTS)
	$(MAKE) -C loader BUILD_TYPE=$(BUILD_TYPE) BUILD_DIR=$(BUILD_DIR) ZKSU_VERSION=$(ZKSU_VERSION)
	@mkdir -p $(dir $@)
	@touch $@

$(ZYGISKD_DONE): $(ZYGISKD_INPUTS)
	$(MAKE) -C zygiskd BUILD_TYPE=$(BUILD_TYPE) BUILD_DIR=$(BUILD_DIR) ROOT_IMPL=$(ROOT_IMPL) ZKSU_VERSION=$(ZKSU_VERSION)
	@mkdir -p $(dir $@)
	@touch $@

$(TREAT_WHEEL_DONE): $(TREAT_WHEEL_INPUTS)
	$(MAKE) -C treat-wheel BUILD_TYPE=$(BUILD_TYPE) BUILD_DIR=$(BUILD_DIR) ARCH=arm64-v8a NDK_PATH=$(NDK_PATH)
	@mkdir -p $(dir $@)
	@touch $@

$(MODULE_DONE): $(LOADER_DONE) $(ZYGISKD_DONE) $(TREAT_WHEEL_DONE) $(MODULE_INPUTS)
	@rm -rf $(MODULE_OUT)
	@mkdir -p $(MODULE_OUT)/META-INF/com/google/android
	@cp module/src/META-INF/com/google/android/update-binary module/src/META-INF/com/google/android/updater-script $(MODULE_OUT)/META-INF/com/google/android/
	@cp module/src/verify.sh module/src/rezygisk.sh $(MODULE_OUT)/
	@if [ "$(ROOT_IMPL)" = "ksu" ]; then sed -e '/^allow zygote su /d' module/src/sepolicy.rule > $(MODULE_OUT)/sepolicy.rule; else sed -e '/^allow zygote ksu /d' module/src/sepolicy.rule > $(MODULE_OUT)/sepolicy.rule; fi
	@if [ "$(ROOT_IMPL)" = "ksu" ]; then cp module/src/late-load.sh $(MODULE_OUT)/; fi
	@sed -e 's/$${moduleId}/$(MODULE_ID)/g' \
	    -e 's/$${moduleName}/$(MODULE_LABEL)/g' \
	    -e 's/$${versionName}/$(VER_NAME) ($(VER_CODE)-$(COMMIT_HASH)-$(BUILD_TYPE))/g' \
	    -e 's/$${versionCode}/$(VER_CODE)/g' \
	    module/src/module.prop > $(MODULE_OUT)/module.prop
	@if [ "$(ROOT_IMPL)" = "apatch" ]; then \
		sed -i 's@/main/update.json@/main/update-apatch.json@' $(MODULE_OUT)/module.prop; \
		sed -i '/^managedFeatures=/d' $(MODULE_OUT)/module.prop; \
	fi
	@for script in customize.sh post-fs-data.sh service.sh uninstall.sh; do \
		sed -e 's/@DEBUG@/$(if $(filter debug,$(BUILD_TYPE)),true,false)/g' \
		    -e 's/@ROOT_IMPL@/$(ROOT_IMPL)/g' \
		    -e 's/@MIN_APATCH_VERSION@/$(MIN_APATCH_VERSION)/g' \
		    -e 's/@MIN_KSU_VERSION@/$(MIN_KSU_VERSION)/g' \
		    -e 's/@MIN_KSUD_VERSION@/$(MIN_KSUD_VERSION)/g' \
		    -e 's/@MIN_MAGISK_VERSION@/$(MIN_MAGISK_VERSION)/g' \
		    module/src/$$script > $(MODULE_OUT)/$$script; \
	done
	@mkdir -p $(MODULE_OUT)/bin/arm64-v8a $(MODULE_OUT)/lib/arm64-v8a
	@cp $(OBJ_DIR)/zygiskd/arm64-v8a/zygiskd $(MODULE_OUT)/bin/arm64-v8a/zygiskd
	@cp $(OBJ_DIR)/loader/arm64-v8a/stripped/libzygisk.so $(MODULE_OUT)/lib/arm64-v8a/libzygisk.so
	@cp $(OBJ_DIR)/loader/arm64-v8a/stripped/libzygisk_ptrace.so $(MODULE_OUT)/lib/arm64-v8a/libzygisk_ptrace.so
	@mkdir -p $(MODULE_OUT)/zygisk $(MODULE_OUT)/treat_wheel
	@cp $(OBJ_DIR)/treat-wheel/arm64-v8a/libtreatwheel.so $(MODULE_OUT)/zygisk/arm64-v8a.so
	@cp module/src/treat_wheel/state $(MODULE_OUT)/treat_wheel/state
	@if [ -f module/private_key ] && [ -f module/public_key ]; then \
		python3 scripts/sign.py $(MODULE_OUT) module/private_key module/public_key; \
	else \
		python3 scripts/sign.py --no-sign $(MODULE_OUT); \
	fi
	@mkdir -p $(dir $@)
	@touch $@

$(ZIP_FILE): $(MODULE_DONE)
	@mkdir -p $(ZIP_DIR)
	@rm -f $@
	@cd $(MODULE_OUT) && zip -q -r -9 -X $@ . -x '*.DS_Store' -x '*/.git/*' -x '*.swp' -x '*~'
	@unzip -tq $@ >/dev/null

installKsu:
	$(MAKE) ROOT_IMPL=ksu BUILD_DIR=$(CURDIR)/build/ksu release
	$(MAKE) ROOT_IMPL=ksu BUILD_DIR=$(CURDIR)/build/ksu INSTALL_COMMAND="/data/adb/ksu/bin/ksud module install" install-flavor
installAPatch:
	$(MAKE) ROOT_IMPL=apatch BUILD_DIR=$(CURDIR)/build/apatch release
	$(MAKE) ROOT_IMPL=apatch BUILD_DIR=$(CURDIR)/build/apatch INSTALL_COMMAND="/data/adb/apd module install" install-flavor
installMagisk:
	$(MAKE) ROOT_IMPL=apatch BUILD_DIR=$(CURDIR)/build/apatch release
	$(MAKE) ROOT_IMPL=apatch BUILD_DIR=$(CURDIR)/build/apatch INSTALL_COMMAND="magisk --install-module" install-flavor
install-flavor:
	$(ADB_CMD) su -c '$(INSTALL_COMMAND) $(INSTALL_PATH)'

installKsuAndReboot: installKsu
	$(REBOOT_CMD)
installMagiskAndReboot: installMagisk
	$(REBOOT_CMD)
installAPatchAndReboot: installAPatch
	$(REBOOT_CMD)

analyzer:
	$(MAKE) -C loader clean BUILD_TYPE=debug BUILD_DIR=$(BUILD_DIR)
	$(MAKE) -C zygiskd clean BUILD_TYPE=debug BUILD_DIR=$(BUILD_DIR)
	@rm -f $(BUILD_DIR)/module-debug.done $(BUILD_DIR)/obj/debug/loader/.done $(BUILD_DIR)/obj/debug/zygiskd/.done
	@$(MAKE) -k BUILD_TYPE=debug ARCH=arm64-v8a ARCHS="arm64-v8a" build CC='$(TOOLCHAIN)/bin/clang --analyze -Wno-unused-command-line-argument -Xanalyzer -analyzer-output=text'

clean:
	rm -rf build
