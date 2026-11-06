CC = cc
CFLAGS = -O3 -std=c11 -Wall -Wextra -Werror
all: build/libpacket.so build/bench

build:
	mkdir -p $@

build/libpacket.so: src/packet.c src/packet.S | build
	$(CC) $(CFLAGS) -fPIC -shared $^ -o $@

build/bench: tests/bench.c src/packet.c src/packet.S | build
	$(CC) $(CFLAGS) $^ -o $@

test: all
	python3 tests/check.py

bench: test
	./build/bench

.PHONY: all test bench
