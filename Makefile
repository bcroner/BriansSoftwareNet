# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Edward Croner
# The OS repos compile src/ and drivers/ directly; this only runs the tests.
CFLAGS ?= -std=c11 -g -O1 -Wall -Wextra -Werror
SAN    ?= -fsanitize=address,undefined -fno-sanitize-recover

.PHONY: test test-host test-qemu clean
test: test-host test-qemu

test-host:
	@mkdir -p build
	$(CC) $(CFLAGS) $(SAN) -Iinclude src/bs_net.c tests/test_bs_net.c -o build/test_bs_net
	./build/test_bs_net

test-qemu:
	python3 tests/run_qemu.py

clean:
	rm -rf build
