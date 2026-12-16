#ifdef __EMSCRIPTEN__
    #include <emscripten.h>
#else
    // Mock the macro so GCC doesn't crash
    #define EMSCRIPTEN_KEEPALIVE 
#endif

#include "solve_pow.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include "sha256.h"

#ifdef UNIT_TEST
    #define STATIC
#else
    #define STATIC static
#endif

#define SUCCESS 0

// pointer address must not be NULL.
#define ERR_INVALID_ARG_NULL_ADDRESS -1

// challenge_size must be less than SIZE_MAX - nonce_max_size.
#define ERR_INVALID_ARG_CHALLENGE_SIZE -2

// nonce_min_size must be positive integer.
#define ERR_INVALID_ARG_NONCE_MIN_SIZE -3

// nonce_max_size must be greater than nonce_min_size, and less than 9 (In order to prevent over load. Limiter error).
#define ERR_INVALID_ARG_NONCE_MAX_SIZE -4

// difficulty must be positive integer and less than 33.
#define ERR_INVALID_ARG_DIFFICULTY -5

// Exceeded max mining attempts (max nonce size). 
#define ERR_EXCEED_MAX_ATTEMPT -6

// Failed to allocate memory.
#define ERR_FAIL_ALLOCATION -7


STATIC bool verify_data(
    const uint8_t* digest, 
    uint8_t difficulty
) {
    uint8_t required_zero_bytes = difficulty / 8;
    uint8_t required_zero_bits = difficulty % 8;    // Number of 0 bits in remainder: Not 0 bits in the entire digest.
    // Verify bytes
    for (uint8_t i = 0; i < required_zero_bytes; i++) {
        if (digest[i] != 0) {
            return false;
        }
    }

    // Verify bits
    if (required_zero_bits > 0) {
        uint8_t mask = (uint8_t)(0xFF << (8 - required_zero_bits));
        uint8_t bits = digest[required_zero_bytes] & mask;  // Extracted leading bits. If one of leading bits isn't 0, this won't be 0.
        if (bits != 0) {
            return false;
        }
    }

    return true;
}


STATIC int update_data(
    uint8_t** data_ptr, 
    size_t* data_size_ptr, 
    size_t challenge_size,
    size_t nonce_max_size
) {
    uint8_t* data = *data_ptr;
    size_t data_size = *data_size_ptr;

    // Increment nonce
    for (size_t i = challenge_size; i < data_size; i++) {
        data[i]++; // In C, uint8_t 255 + 1 automatically becomes 0
        if (data[i] != 0) {
            *data_ptr = data;
            return SUCCESS;
        }
    }

    // Resize data
    if ((data_size - challenge_size) >= nonce_max_size) {
        return ERR_EXCEED_MAX_ATTEMPT; // Nonce max size exceeded. Stop mining to prevent over load.
    }
    data_size++;
    uint8_t* new_data = realloc(data, data_size);
    if (new_data == NULL) {
        return ERR_FAIL_ALLOCATION;
    }
    new_data[data_size - 1] = 0;

    *data_ptr = new_data;
    *data_size_ptr = data_size;
    return SUCCESS;
}


EMSCRIPTEN_KEEPALIVE
int solve_pow(
    const uint8_t* challenge, 
    size_t challenge_size, 
    size_t nonce_min_size, 
    size_t nonce_max_size,
    uint8_t difficulty, 
    uint8_t** out_data,
    size_t* out_data_size
) {
    if (challenge == NULL || out_data == NULL || out_data_size == NULL) {
        return ERR_INVALID_ARG_NULL_ADDRESS;
    }
    if (challenge_size == 0 || challenge_size > SIZE_MAX - nonce_max_size) {
        return ERR_INVALID_ARG_CHALLENGE_SIZE;
    }
    if (nonce_min_size == 0 || nonce_min_size > 7) {
        return ERR_INVALID_ARG_NONCE_MIN_SIZE;
    }
    if (nonce_max_size <= nonce_min_size || nonce_max_size > 8) {
        return ERR_INVALID_ARG_NONCE_MAX_SIZE;
    }
    if (difficulty == 0 || difficulty > 32) {
        return ERR_INVALID_ARG_DIFFICULTY;
    }
    // Initialize nonce buffer (challenge + initial nonce)
    size_t data_size = challenge_size + nonce_min_size;
    uint8_t* data = malloc(data_size);
    if (data == NULL) {
        return ERR_FAIL_ALLOCATION;
    }
    memcpy(data, challenge, challenge_size);
    memset(data + challenge_size, 0, nonce_min_size);
    uint8_t digest[32]; 

    while (true) {
        sha256_easy_hash(data, data_size, digest);
        if (verify_data(digest, difficulty)) {
            *out_data = data;
            *out_data_size = data_size;
            return SUCCESS;
        }
        int status = update_data(&data, &data_size, challenge_size, nonce_max_size);
        if (status != SUCCESS) {
            free(data);
            return status;
        }
    }
}