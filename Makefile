CC = clang
PYTHON ?= python3
BUILD ?= build
CFLAGS ?= -std=c17 -O2 -g -Wall -Wextra -Wpedantic -Werror
CPPFLAGS = -D_POSIX_C_SOURCE=200809L -Iinclude
ifeq ($(shell uname -s),Darwin)
CPPFLAGS += -D_DARWIN_C_SOURCE
endif
LDFLAGS ?=

.PHONY: all debug test asan ubsan coverage analyze demo clean
all: $(BUILD)/pcap-inspect

$(BUILD):
	mkdir -p $@

$(BUILD)/pcap-inspect: src/main.c src/inspector.c include/inspector.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) src/main.c src/inspector.c $(LDFLAGS) -o $@

$(BUILD)/test_inspector: tests/test_inspector.c src/inspector.c include/inspector.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) tests/test_inspector.c src/inspector.c $(LDFLAGS) -o $@

$(BUILD)/main_faults.o: src/main.c include/inspector.h tests/faults.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Dmain=inspector_cli_main -DP100_FAULT_WRAP -include tests/faults.h -c src/main.c -o $@

$(BUILD)/pcap-inspect-faults: tests/faults.c tests/fault_main.c tests/faults.h src/inspector.c $(BUILD)/main_faults.o
	$(CC) $(CPPFLAGS) $(CFLAGS) tests/faults.c tests/fault_main.c src/inspector.c $(BUILD)/main_faults.o $(LDFLAGS) -o $@

debug:
	$(MAKE) BUILD=build/debug CFLAGS='-std=c17 -O0 -g3 -Wall -Wextra -Wpedantic -Werror' all

test: $(BUILD)/pcap-inspect $(BUILD)/test_inspector $(BUILD)/pcap-inspect-faults
	$(PYTHON) -c 'import subprocess; subprocess.run(["$(BUILD)/test_inspector"], check=True, timeout=30)'
	INSPECTOR_BIN=$(abspath $(BUILD)/pcap-inspect) INSPECTOR_FAULT_BIN=$(abspath $(BUILD)/pcap-inspect-faults) $(PYTHON) -m unittest discover -s tests -p 'test_integration.py' -v

asan:
	$(MAKE) BUILD=build/asan CFLAGS='-std=c17 -O1 -g -Wall -Wextra -Wpedantic -Werror -fno-omit-frame-pointer -fsanitize=address' LDFLAGS=-fsanitize=address test

ubsan:
	$(MAKE) BUILD=build/ubsan CFLAGS='-std=c17 -O1 -g -Wall -Wextra -Wpedantic -Werror -fno-omit-frame-pointer -fsanitize=undefined -fno-sanitize-recover=all' LDFLAGS=-fsanitize=undefined test

coverage:
	$(PYTHON) scripts/coverage.py

analyze:
	clang --analyze $(CPPFLAGS) -std=c17 -Wall -Wextra -Wpedantic -Werror -Xanalyzer -analyzer-output=text src/inspector.c src/main.c

demo: all
	INSPECTOR_BIN=$(abspath $(BUILD)/pcap-inspect) $(PYTHON) tests/demo.py

clean:
	rm -rf build
