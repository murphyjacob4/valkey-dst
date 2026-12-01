# Copyright (c) Valkey Contributors
# All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause

CARGO ?= $(shell command -v cargo 2>/dev/null || echo $$HOME/.cargo/bin/cargo)

.PHONY: all build shims certs test hygiene clean

all: build

shims:
	$(MAKE) -C c all

certs:
	./scripts/gen-test-certs.sh

build: shims certs
	$(CARGO) build --locked --workspace

test: shims certs
	$(MAKE) hygiene
	$(MAKE) -C c format-check
	$(MAKE) -C c run-tests
	$(CARGO) fmt --all -- --check
	$(CARGO) clippy --locked --workspace --all-targets -- -D warnings
	SIMDISK_REQUIRE_PRELOAD=1 $(CARGO) test --locked --workspace --all-targets

hygiene:
	@set -eu; \
	spdx_files=$$(find . \( -path ./target -o -path ./c/build -o -path ./suites/certs -o -path ./.git \) -prune -o \
		-type f \( -name '*.rs' -o -name '*.c' -o -name '*.h' -o -name '*.sh' \
		-o -name 'Makefile' -o -name 'Cargo.toml' -o -name '.gitignore' -o -name 'runtest-dst' \) -print); \
	for f in $$spdx_files; do \
		if ! grep -q 'SPDX-License-Identifier: BSD-3-Clause' "$$f"; then \
			echo "hygiene error: missing BSD-3-Clause SPDX header in $$f" >&2; \
			exit 1; \
		fi; \
	done; \
	scan_files=$$(find . \( -path ./target -o -path ./c/build -o -path ./suites/certs -o -path ./.git \) -prune -o -type f -print); \
	bad_re='([/]home/[A-Za-z0-9_.-]+/|[/]Users/[A-Za-z0-9_.-]+/|[/]usr/local/[A-Za-z0-9_.-]+/home/|[a]bsl::|[p]icire|(^|[[:space:]])([T]AG|[C]ONV)=[A-Za-z0-9_-]+)'; \
	for f in $$scan_files; do \
		if grep -nE "$$bad_re" "$$f" >&2; then \
			echo "hygiene error: forbidden workstation path, trailer, or dependency reference in $$f" >&2; \
			exit 1; \
		fi; \
	done

clean:
	$(CARGO) clean
	$(MAKE) -C c clean
	rm -rf suites/certs
