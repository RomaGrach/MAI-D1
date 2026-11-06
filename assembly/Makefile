CC = cc
CFLAGS = -O3 -std=c11 -Wall -Wextra -Werror
all: build/libpacket.so build/bench build/asm/libpacket.so

build/asm/libpacket.so: src/packet.S | build
	mkdir -p build/asm
	$(CC) -fPIC -shared -DENTRY=packet_header -DPOLICY=packet_allowed $< -o $@

build:
	mkdir -p $@

build/libpacket.so: ../security/src/packet.c src/packet.S tests/wide_reference.c | build
	$(CC) $(CFLAGS) -fPIC -shared $^ -o $@

build/bench: tests/bench.c tests/wide_reference.c ../security/src/packet.c src/packet.S | build
	$(CC) $(CFLAGS) $^ -o $@

test: all
	python3 tests/check.py

bench: test
	./build/bench

.PHONY: all test bench
