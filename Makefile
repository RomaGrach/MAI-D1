CC = cc
CFLAGS = -O3 -std=c11 -Wall -Wextra -Werror
build/tunnel: src/tunnel.c build/libpacket.so | build
	$(CC) $(CFLAGS) $< -Lbuild -lpacket -Wl,-rpath,'$$ORIGIN' -lssl -lcrypto -o $@

build/libpacket.so: src/packet.c | build
	$(CC) $(CFLAGS) -fPIC -shared $< -o $@

build:
	mkdir -p $@

test: build/tunnel
	python3 tests/session.py
	python3 tests/wire.py

.PHONY: test
