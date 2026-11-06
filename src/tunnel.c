#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

unsigned packet_header(const uint8_t *, size_t);
enum { MAX_IP = 1500 };

static int transfer(SSL *tls, uint8_t *buf, size_t len, int sending)
{
    while (len) {
        int count = sending ? SSL_write(tls, buf, (int)len) : SSL_read(tls, buf, (int)len);
        if (count <= 0)
            return 0;
        buf += count;
        len -= (size_t)count;
    }
    return 1;
}

static int allowed(const uint8_t *ip, size_t len, struct in_addr src, struct in_addr dst)
{
    return packet_header(ip, len) && memcmp(ip + 12, &src, 4) == 0
                                  && memcmp(ip + 16, &dst, 4) == 0;
}

static int forward(SSL *tls, int tun, struct in_addr local, struct in_addr peer)
{
    int sock = SSL_get_fd(tls);
    struct pollfd fds[] = {{sock, POLLIN, 0}, {tun, POLLIN, 0}};
    uint8_t frame[2 + MAX_IP + 1];
    unsigned long tx = 0, rx = 0, dropped = 0;
    for (;;) {
        int pending = SSL_pending(tls);
        int ready = poll(fds, 2, pending ? 0 : -1);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) break;
        if (pending || (fds[0].revents & POLLIN)) {
            if (!transfer(tls, frame, 2, 0)) break;
            size_t size = (unsigned)frame[0] * 256u + frame[1];
            if (size < 20 || size > MAX_IP || !transfer(tls, frame + 2, size, 0)) break;
            if (allowed(frame + 2, size, peer, local)) {
                if (write(tun, frame + 2, size) != (ssize_t)size) break;
                ++rx;
            } else {
                ++dropped;
            }
        }
        if (fds[1].revents & POLLIN) {
            ssize_t size = read(tun, frame + 2, MAX_IP + 1);
            if (size <= 0) break;
            if (allowed(frame + 2, (size_t)size, local, peer)) {
                frame[0] = (uint8_t)(size >> 8);
                frame[1] = (uint8_t)size;
                if (!transfer(tls, frame, (size_t)size + 2, 1)) break;
                ++tx;
            } else {
                ++dropped;
            }
        }
        if ((fds[0].revents | fds[1].revents) & (POLLERR | POLLHUP | POLLNVAL)) break;
    }
    fprintf(stderr, "closed tx=%lu rx=%lu dropped=%lu\n", tx, rx, dropped);
    return SSL_get_shutdown(tls) & SSL_RECEIVED_SHUTDOWN ? 0 : 1;
}

/* The launcher passes connected TCP and TUN descriptors, certificates and peer policy. */
int main(int argc, char **argv)
{
    if (argc != 11) {
        fprintf(stderr, "use tools/node.py to launch this worker\n");
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    int server = strcmp(argv[1], "server") == 0;
    int sock = atoi(argv[2]), tun = atoi(argv[3]);
    struct in_addr local, peer;
    if (!inet_pton(AF_INET, argv[9], &local) || !inet_pton(AF_INET, argv[10], &peer)) return 2;
    int status = 1;
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    SSL *tls = NULL;
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION)
             || !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION)
             || SSL_CTX_load_verify_locations(ctx, argv[4], NULL) != 1
             || SSL_CTX_use_certificate_chain_file(ctx, argv[5]) != 1
             || SSL_CTX_use_PrivateKey_file(ctx, argv[6], SSL_FILETYPE_PEM) != 1
             || SSL_CTX_check_private_key(ctx) != 1) goto done;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    SSL_CTX_set_num_tickets(ctx, 0);
    tls = SSL_new(ctx);
    if (!tls) goto done;
    SSL_set_hostflags(tls, X509_CHECK_FLAG_NO_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    if (SSL_set1_host(tls, argv[7]) != 1 || SSL_set_fd(tls, sock) != 1) goto done;
    if ((server ? SSL_accept(tls) : SSL_connect(tls)) != 1) goto done;
    if (SSL_get_verify_result(tls) != X509_V_OK) goto done;
    fprintf(stderr, "authenticated %s via %s %s, node=%s\n",
            argv[7], SSL_get_version(tls), SSL_get_cipher(tls), argv[8]);
    status = forward(tls, tun, local, peer);
done:
    if (status) ERR_print_errors_fp(stderr);
    SSL_free(tls);
    SSL_CTX_free(ctx);
    return status;
}
