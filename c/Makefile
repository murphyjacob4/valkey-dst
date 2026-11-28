# Copyright (c) Valkey Contributors
# All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause

CC ?= gcc
CLANG_FORMAT ?= clang-format-18
CLANG_FORMAT_STYLE := file:../.clang-format

BUILD_DIR := build
CFLAGS_COMMON := -std=gnu11 -O2 -g -Wall -Wextra -Wstrict-prototypes -Werror -Iinclude
SHIM_CFLAGS := $(CFLAGS_COMMON) -fPIC -U_FORTIFY_SOURCE
SHIM_LDFLAGS := -shared -ldl -pthread
TEST_CFLAGS := $(CFLAGS_COMMON)
TEST_LDFLAGS := -pthread

PRELOAD_SO := $(BUILD_DIR)/libsimdisk_preload.so
SHADOW_COMPAT_SO := $(BUILD_DIR)/libshadow_compat.so
SIMFAULTS_SO := $(BUILD_DIR)/libsimfaults_preload.so
SUPERVISOR_BIN := $(BUILD_DIR)/simfaults_supervisor
CONFORMANCE_BIN := $(BUILD_DIR)/conformance_worker
TEST_SHADOW_COMPAT_BIN := $(BUILD_DIR)/test_shadow_compat
TEST_SIMFAULTS_BIN := $(BUILD_DIR)/test_simfaults
TEST_PARTITIONS_BIN := $(BUILD_DIR)/test_partitions

FORMAT_FILES := \
	include/simdisk_wire.h \
	include/simfaults_ctl.h \
	shims/libsimdisk_preload.c \
	shims/libshadow_compat.c \
	shims/libsimfaults_preload.c \
	supervisor/simfaults_supervisor.c \
	tests/conformance_worker.c \
	tests/test_shadow_compat.c \
	tests/test_simfaults.c \
	tests/test_partitions.c

.PHONY: all shims supervisor tests run-tests format-check format clean

all: shims supervisor tests

shims: $(PRELOAD_SO) $(SHADOW_COMPAT_SO) $(SIMFAULTS_SO)

supervisor: $(SUPERVISOR_BIN)

tests: $(CONFORMANCE_BIN) $(TEST_SHADOW_COMPAT_BIN) $(TEST_SIMFAULTS_BIN) $(TEST_PARTITIONS_BIN)

run-tests: all
	./$(TEST_SHADOW_COMPAT_BIN)
	./$(TEST_SIMFAULTS_BIN)
	./$(TEST_PARTITIONS_BIN)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(PRELOAD_SO): shims/libsimdisk_preload.c include/simdisk_wire.h | $(BUILD_DIR)
	$(CC) $(SHIM_CFLAGS) shims/libsimdisk_preload.c -o $@ $(SHIM_LDFLAGS)

$(SHADOW_COMPAT_SO): shims/libshadow_compat.c | $(BUILD_DIR)
	$(CC) $(SHIM_CFLAGS) shims/libshadow_compat.c -o $@ $(SHIM_LDFLAGS)

$(SIMFAULTS_SO): shims/libsimfaults_preload.c include/simfaults_ctl.h | $(BUILD_DIR)
	$(CC) $(SHIM_CFLAGS) shims/libsimfaults_preload.c -o $@ $(SHIM_LDFLAGS)

$(SUPERVISOR_BIN): supervisor/simfaults_supervisor.c include/simfaults_ctl.h | $(BUILD_DIR)
	$(CC) $(TEST_CFLAGS) supervisor/simfaults_supervisor.c -o $@ $(TEST_LDFLAGS)

$(CONFORMANCE_BIN): tests/conformance_worker.c include/simdisk_wire.h | $(BUILD_DIR)
	$(CC) $(TEST_CFLAGS) tests/conformance_worker.c -o $@ $(TEST_LDFLAGS)

$(TEST_SHADOW_COMPAT_BIN): tests/test_shadow_compat.c | $(BUILD_DIR)
	$(CC) $(TEST_CFLAGS) tests/test_shadow_compat.c -o $@ $(TEST_LDFLAGS)

$(TEST_SIMFAULTS_BIN): tests/test_simfaults.c include/simfaults_ctl.h | $(BUILD_DIR)
	$(CC) $(TEST_CFLAGS) tests/test_simfaults.c -o $@ $(TEST_LDFLAGS)

$(TEST_PARTITIONS_BIN): tests/test_partitions.c include/simfaults_ctl.h | $(BUILD_DIR)
	$(CC) $(TEST_CFLAGS) tests/test_partitions.c -o $@ $(TEST_LDFLAGS)

format-check:
	$(CLANG_FORMAT) --style=$(CLANG_FORMAT_STYLE) --dry-run --Werror $(FORMAT_FILES)

format:
	$(CLANG_FORMAT) --style=$(CLANG_FORMAT_STYLE) -i $(FORMAT_FILES)

clean:
	rm -rf $(BUILD_DIR)
