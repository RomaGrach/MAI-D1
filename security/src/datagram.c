#define _POSIX_C_SOURCE 200809L
#include "d1.h"
#include <openssl/crypto.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

int packet_allowed(const uint8_t *, size_t, uint32_t, uint32_t);

static int agree(SSL *tls, int server, int bucket)
{
    /* The authenticated hello binds the version, mode and inner MTU. */
    uint8_t ours[] = {'M','A','I','D',1,(uint8_t)bucket,D1_MTU>>8,D1_MTU&255};
    uint8_t theirs[sizeof(ours)];
    if (!server && SSL_write(tls, ours, sizeof(ours)) != sizeof(ours)) return 0;
    for (size_t p = 0; p < sizeof(theirs);) {
        int n = SSL_read(tls, theirs + p, (int)(sizeof(theirs) - p));
        if (n <= 0) return 0;
        p += (size_t)n;
    }
    if (memcmp(ours, theirs, sizeof(ours))) return 0;
    return !server || SSL_write(tls, ours, sizeof(ours)) == sizeof(ours);
}

static int derive(SSL *tls, struct direction *key, const char *label, uint8_t profile)
{
    unsigned char material[36];
    int ok = SSL_export_keying_material(tls, material, sizeof(material), label,
                                        strlen(label), &profile, 1, 1);
    if (ok) {
        memcpy(key->key, material, 32);
        memcpy(key->salt, material + 32, 4);
    }
    OPENSSL_cleanse(material, sizeof(material));
    return ok;
}

int d1_run(SSL *tls, int tun, int udp, int server, int bucket, uint32_t local, uint32_t peer)
{
    const char c2s[] = "EXPORTER-MAI-D1-v1-client-to-server";
    const char s2c[] = "EXPORTER-MAI-D1-v1-server-to-client";
    struct direction tx = {0}, rx = {0};
    struct replay window = {0};
    uint64_t seq = 0;
    int result = 1;
    if (!agree(tls, server, bucket)
        || !derive(tls, &tx, server ? s2c : c2s, (uint8_t)bucket)
        || !derive(tls, &rx, server ? c2s : s2c, (uint8_t)bucket)) goto done;
    struct pollfd fds[] = {{SSL_get_fd(tls), POLLIN, 0}, {tun, POLLIN, 0}, {udp, POLLIN, 0}};
    fprintf(stderr, "MAI-D1/1 ready; profile=%s mtu=%d\n", bucket ? "bucket" : "raw", D1_MTU);
    uint8_t ip[D1_MTU + 1], wire[D1_MAX + 1];
    struct timespec started, now;
    if (clock_gettime(CLOCK_MONOTONIC, &started)) goto done;
    for (;;) {
        if (clock_gettime(CLOCK_MONOTONIC, &now)) break;
        if (now.tv_sec - started.tv_sec >= 3600 || seq == UINT32_MAX) { result = 0; break; }
        int n = poll(fds, 3, 1000);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 || fds[0].revents) break;
        if ((fds[1].revents | fds[2].revents) & (POLLHUP | POLLNVAL | POLLERR)) break;
        if (fds[1].revents & POLLIN) {
            ssize_t len = read(tun, ip, sizeof(ip));
            if (len <= 0) break;
            if ((size_t)len <= D1_MTU && packet_allowed(ip, len, local, peer)) {
                int size = d1_seal(&tx, ++seq, bucket, ip, (size_t)len, wire);
                if (!size || send(udp, wire, size, 0) != size) break;
            }
        }
        if (fds[2].revents & POLLIN) {
            ssize_t size = recv(udp, wire, sizeof(wire), 0);
            if (size < 0) break;
            int len = d1_open(&rx, &window, bucket, wire, (size_t)size, ip);
            if (len && packet_allowed(ip, len, peer, local) && write(tun, ip, len) != len) break;
        }
    }
done:
    OPENSSL_cleanse(&tx, sizeof(tx));
    OPENSSL_cleanse(&rx, sizeof(rx));
    return result;
}
