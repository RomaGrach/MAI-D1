CC = cc
CFLAGS = -O3 -std=c11 -Wall -Wextra -Werror
PACKET ?= src/packet.c

build/tunnel: src/tunnel.c $(PACKET) | build
	$(CC) $(CFLAGS) $^ -lssl -lcrypto -o $@

build:
	mkdir -p $@

test: build/tunnel
	python3 tests/session.py

.PHONY: test
