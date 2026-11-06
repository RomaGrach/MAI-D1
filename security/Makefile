CC = cc
CFLAGS = -O3 -std=c11 -Wall -Wextra -Werror
build/tunnel: src/tunnel.c src/datagram.c src/records.c src/d1.h build/libpacket.so | build
	$(CC) $(CFLAGS) $(filter %.c,$^) -Lbuild -lpacket -Wl,-rpath,'$$ORIGIN' -lssl -lcrypto -o $@

build/libpacket.so: src/packet.c src/replay.c | build
	$(CC) $(CFLAGS) -fPIC -shared $^ -o $@

build:
	mkdir -p $@

test: build/tunnel
	python3 tests/session.py
	python3 tests/wire.py
	python3 tests/datagrams.py
	$(CC) $(CFLAGS) tests/vector.c src/records.c src/replay.c -lcrypto -o build/vector
	./build/vector

.PHONY: test
