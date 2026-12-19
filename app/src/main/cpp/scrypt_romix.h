#ifndef AGEPONY_SCRYPT_ROMIX_H
#define AGEPONY_SCRYPT_ROMIX_H

#include <stddef.h>
#include <stdint.h>

#define AGEPONY_SCRYPT_OK        0
#define AGEPONY_SCRYPT_NO_MEMORY 1
#define AGEPONY_SCRYPT_BAD_ARGS  2

/*
 * Mix the p blocks of 128*r bytes in b, in place, with N = 2^log_n. blen must be 128*r*p.
 * Maps 128*r*N bytes outside the caller's heap, wipes them and unmaps them before returning.
 */
int agepony_scrypt_romix(uint8_t *b, size_t blen, unsigned log_n, size_t r, size_t p);

#endif
