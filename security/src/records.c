#include "d1.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <string.h>

size_t d1_length(size_t n, int bucket)
{
    if (!n || n > D1_MTU) return 0;
    size_t total = n + D1_OVERHEAD;
    static const size_t sizes[] = {256, 512, 1024, 1400};
    if (!bucket) return total;
    for (size_t i = 0; i < sizeof(sizes)/sizeof(sizes[0]); ++i)
        if (total <= sizes[i]) return sizes[i];
    return 0;
}

static void nonce_for(uint8_t nonce[12], const struct direction *dir, const uint8_t seq[8])
{
    memcpy(nonce, dir->salt, 4);
    memcpy(nonce + 4, seq, 8);
}

/* Caller supplies D1_MAX bytes of writable wire storage. One fresh sequence per call. */
int d1_seal(const struct direction *dir, uint64_t seq, int bucket,
            const uint8_t *ip, size_t n, uint8_t *wire)
{
    size_t total = d1_length(n, bucket);
    if (!total || !seq || seq > UINT32_MAX) return 0;
    uint8_t plain[D1_MAX] = {0}, nonce[12];
    for (int i = 7; i >= 0; --i) { wire[i] = (uint8_t)seq; seq >>= 8; }
    nonce_for(nonce, dir, wire);
    plain[0] = (uint8_t)(n >> 8);
    plain[1] = (uint8_t)n;
    memcpy(plain + 2, ip, n);
    int body = (int)total - 8 - D1_TAG, used = 0, tail = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ok = ctx && EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, dir->key, nonce)
        && EVP_EncryptUpdate(ctx, NULL, &used, wire, 8)
        && EVP_EncryptUpdate(ctx, wire + 8, &used, plain, body) && used == body
        && EVP_EncryptFinal_ex(ctx, wire + 8 + used, &tail) && tail == 0
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, D1_TAG, wire + total - D1_TAG);
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(plain, sizeof(plain));
    return ok ? (int)total : 0;
}

/* Verify tag and framing before committing the replay window or exposing plaintext. */
int d1_open(const struct direction *dir, struct replay *window, int bucket,
            const uint8_t *wire, size_t total, uint8_t *ip)
{
    if (total <= D1_OVERHEAD || total > D1_MAX) return 0;
    uint64_t seq = 0;
    for (int i = 0; i < 8; ++i) seq = (seq << 8) | wire[i];
    if (!seq || seq > UINT32_MAX) return 0;
    uint8_t plain[D1_MAX], nonce[12];
    nonce_for(nonce, dir, wire);
    int body = (int)total - 8 - D1_TAG, used = 0, tail = 0, result = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx && EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, dir->key, nonce)
        && EVP_DecryptUpdate(ctx, NULL, &used, wire, 8)
        && EVP_DecryptUpdate(ctx, plain, &used, wire + 8, body) && used == body
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, D1_TAG, (void *)(wire + total - D1_TAG))
        && EVP_DecryptFinal_ex(ctx, plain + used, &tail) && tail == 0) {
        size_t n = (size_t)plain[0] * 256u + plain[1];
        if (n > 0 && n + 2 <= (size_t)body && d1_length(n, bucket) == total
            && replay_accept(window, seq)) {
            memcpy(ip, plain + 2, n);
            result = (int)n;
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(plain, sizeof(plain));
    return result;
}
