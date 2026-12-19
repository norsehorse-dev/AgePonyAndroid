/*
 * scrypt's memory-hard middle (ROMix over BlockMix/Salsa20/8, RFC 7914), for AgePony 5.4.0.
 *
 * Only this part is native. PBKDF2-HMAC-SHA256 on either side of it stays in Kotlin, so the
 * password never crosses into C: what arrives here is the PBKDF2 output block, mixed in place.
 *
 * It exists because a secret key written by minisign is locked with N = 2^20, r = 8, which needs
 * one 1 GiB block. That doesn't fit in an Android app's Java heap; memory mapped here is outside
 * it. The block is wiped before it is unmapped.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

#include "scrypt_romix.h"

static inline uint32_t le32dec(const uint8_t *p) {
    return (uint32_t) p[0] | ((uint32_t) p[1] << 8) | ((uint32_t) p[2] << 16) | ((uint32_t) p[3] << 24);
}

static inline void le32enc(uint8_t *p, uint32_t x) {
    p[0] = (uint8_t) x;
    p[1] = (uint8_t) (x >> 8);
    p[2] = (uint8_t) (x >> 16);
    p[3] = (uint8_t) (x >> 24);
}

#define ROTL(a, b) (((a) << (b)) | ((a) >> (32 - (b))))

static void salsa20_8(uint32_t b[16]) {
    uint32_t x[16];
    size_t   i;

    memcpy(x, b, sizeof x);
    for (i = 0; i < 8; i += 2) {
        x[4] ^= ROTL(x[0] + x[12], 7);
        x[8] ^= ROTL(x[4] + x[0], 9);
        x[12] ^= ROTL(x[8] + x[4], 13);
        x[0] ^= ROTL(x[12] + x[8], 18);
        x[9] ^= ROTL(x[5] + x[1], 7);
        x[13] ^= ROTL(x[9] + x[5], 9);
        x[1] ^= ROTL(x[13] + x[9], 13);
        x[5] ^= ROTL(x[1] + x[13], 18);
        x[14] ^= ROTL(x[10] + x[6], 7);
        x[2] ^= ROTL(x[14] + x[10], 9);
        x[6] ^= ROTL(x[2] + x[14], 13);
        x[10] ^= ROTL(x[6] + x[2], 18);
        x[3] ^= ROTL(x[15] + x[11], 7);
        x[7] ^= ROTL(x[3] + x[15], 9);
        x[11] ^= ROTL(x[7] + x[3], 13);
        x[15] ^= ROTL(x[11] + x[7], 18);
        x[1] ^= ROTL(x[0] + x[3], 7);
        x[2] ^= ROTL(x[1] + x[0], 9);
        x[3] ^= ROTL(x[2] + x[1], 13);
        x[0] ^= ROTL(x[3] + x[2], 18);
        x[6] ^= ROTL(x[5] + x[4], 7);
        x[7] ^= ROTL(x[6] + x[5], 9);
        x[4] ^= ROTL(x[7] + x[6], 13);
        x[5] ^= ROTL(x[4] + x[7], 18);
        x[11] ^= ROTL(x[10] + x[9], 7);
        x[8] ^= ROTL(x[11] + x[10], 9);
        x[9] ^= ROTL(x[8] + x[11], 13);
        x[10] ^= ROTL(x[9] + x[8], 18);
        x[12] ^= ROTL(x[15] + x[14], 7);
        x[13] ^= ROTL(x[12] + x[15], 9);
        x[14] ^= ROTL(x[13] + x[12], 13);
        x[15] ^= ROTL(x[14] + x[13], 18);
    }
    for (i = 0; i < 16; i++) {
        b[i] += x[i];
    }
}

/* BlockMix: in and out are 2r blocks of 16 words; x is 16 words of scratch. */
static void blockmix(const uint32_t *in, uint32_t *out, uint32_t *x, size_t r) {
    size_t i, k;

    memcpy(x, &in[(2 * r - 1) * 16], 64);
    for (i = 0; i < 2 * r; i++) {
        for (k = 0; k < 16; k++) {
            x[k] ^= in[i * 16 + k];
        }
        salsa20_8(x);
        /* Even blocks go to the first half, odd blocks to the second. */
        memcpy(&out[((i / 2) + (i & 1) * r) * 16], x, 64);
    }
}

static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *) p;
    while (n-- > 0) {
        *v++ = 0;
    }
}

int agepony_scrypt_romix(uint8_t *b, size_t blen, unsigned log_n, size_t r, size_t p) {
    const size_t words = 32 * r; /* one 128r-byte block as 32-bit words */
    size_t       block_bytes, v_bytes, map_bytes, i, k, n, j;
    uint32_t    *v, *x, *y, *scratch;
    uint8_t     *chunk;
    void        *map;

    if (b == NULL || r == 0 || p == 0 || log_n < 1 || log_n > 30) {
        return AGEPONY_SCRYPT_BAD_ARGS;
    }
    if (r > 64 || p > 1024) {
        return AGEPONY_SCRYPT_BAD_ARGS;
    }
    block_bytes = 128 * r;
    if (blen != block_bytes * p) {
        return AGEPONY_SCRYPT_BAD_ARGS;
    }
    n = (size_t) 1 << log_n;
    if (n > (SIZE_MAX - 3 * block_bytes) / block_bytes) {
        return AGEPONY_SCRYPT_NO_MEMORY; /* would overflow on a 32-bit device */
    }
    v_bytes   = n * block_bytes;
    map_bytes = v_bytes + 2 * block_bytes + 64;
    map = mmap(NULL, map_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED) {
        return AGEPONY_SCRYPT_NO_MEMORY;
    }
    v       = (uint32_t *) map;
    x       = v + n * words;
    y       = x + words;
    scratch = y + words;

    for (i = 0; i < p; i++) {
        chunk = b + i * block_bytes;
        for (k = 0; k < words; k++) {
            x[k] = le32dec(chunk + 4 * k);
        }
        for (k = 0; k < n; k += 2) {
            memcpy(&v[k * words], x, block_bytes);
            blockmix(x, y, scratch, r);
            memcpy(&v[(k + 1) * words], y, block_bytes);
            blockmix(y, x, scratch, r);
        }
        for (k = 0; k < n; k += 2) {
            const uint32_t *vj;
            size_t          w;

            j  = x[(2 * r - 1) * 16] & (n - 1);
            vj = &v[j * words];
            for (w = 0; w < words; w++) {
                x[w] ^= vj[w];
            }
            blockmix(x, y, scratch, r);
            j  = y[(2 * r - 1) * 16] & (n - 1);
            vj = &v[j * words];
            for (w = 0; w < words; w++) {
                y[w] ^= vj[w];
            }
            blockmix(y, x, scratch, r);
        }
        for (k = 0; k < words; k++) {
            le32enc(chunk + 4 * k, x[k]);
        }
    }
    wipe(map, map_bytes);
    munmap(map, map_bytes);
    return AGEPONY_SCRYPT_OK;
}
