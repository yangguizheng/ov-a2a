.DEFAULT_GOAL := all

CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra
PKG_CONFIG ?= pkg-config
OPENSSL_CFLAGS ?= $(shell $(PKG_CONFIG) --cflags libcrypto 2>/dev/null)
OPENSSL_LIBS ?= $(shell $(PKG_CONFIG) --libs libcrypto 2>/dev/null || printf '%s' '-lcrypto')
PYTHON ?= python3
TAMARIN ?= tamarin-prover
TAMARIN_FLAGS ?=
FIGURE_RESULTS_DIR ?= results

BUILD_DIR := build
RUN_RESULTS_DIR := $(BUILD_DIR)/results
BENCHMARKS := $(addprefix $(BUILD_DIR)/,ov_a2a_bench ov_a2a_sig_bench ov_a2a_wire_loopback)
LOOPBACK_FLAGS := -pthread
ifeq ($(shell uname -s),Darwin)
# Expose INADDR_LOOPBACK alongside the POSIX interfaces on macOS.
LOOPBACK_FLAGS += -D_DARWIN_C_SOURCE
endif

.PHONY: all bench sig-bench loopback figures verify

all: $(BENCHMARKS)

$(BUILD_DIR)/ov_a2a_wire_loopback: EXTRA_CFLAGS := $(LOOPBACK_FLAGS)

$(BUILD_DIR)/%: src/%.c | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(OPENSSL_CFLAGS) $(CFLAGS) $(EXTRA_CFLAGS) $(LDFLAGS) -o "$@" "$<" $(OPENSSL_LIBS) $(LDLIBS)

$(BUILD_DIR) $(RUN_RESULTS_DIR):
	mkdir -p "$@"

bench: $(BUILD_DIR)/ov_a2a_bench | $(RUN_RESULTS_DIR)
	./$(BUILD_DIR)/ov_a2a_bench "$(RUN_RESULTS_DIR)/ov_a2a_bench.json"

sig-bench: $(BUILD_DIR)/ov_a2a_sig_bench | $(RUN_RESULTS_DIR)
	./$(BUILD_DIR)/ov_a2a_sig_bench "$(RUN_RESULTS_DIR)/ov_a2a_sig_bench.json"

loopback: $(BUILD_DIR)/ov_a2a_wire_loopback | $(RUN_RESULTS_DIR)
	./$(BUILD_DIR)/ov_a2a_wire_loopback "$(RUN_RESULTS_DIR)/ov_a2a_wire_loopback.json"

figures:
	$(PYTHON) scripts/make_figures.py --results-dir "$(FIGURE_RESULTS_DIR)"

verify:
	$(TAMARIN) models/baseline_shared_hmac.spthy --prove $(TAMARIN_FLAGS)
	$(TAMARIN) models/ov_a2a.spthy --prove $(TAMARIN_FLAGS)
	$(TAMARIN) models/ov_a2a_sig.spthy --prove $(TAMARIN_FLAGS)
