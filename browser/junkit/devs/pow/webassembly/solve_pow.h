#ifndef SOLVE_POW_H
#define SOLVE_POW_H

#include <stdint.h>
#include <stddef.h>

// Error Codes (Copy these from your .c file)
#define SUCCESS 0
#define ERR_INVALID_ARG_NULL_ADDRESS -1
#define ERR_INVALID_ARG_CHALLENGE_SIZE -2
#define ERR_INVALID_ARG_NONCE_MIN_SIZE -3
#define ERR_INVALID_ARG_NONCE_MAX_SIZE -4
#define ERR_INVALID_ARG_DIFFICULTY -5
#define ERR_EXCEED_MAX_ATTEMPT -6
#define ERR_FAIL_ALLOCATION -7

// Function Prototype
int solve_pow(
    const uint8_t* challenge, 
    size_t challenge_size, 
    size_t nonce_min_size, 
    size_t nonce_max_size,
    uint8_t difficulty, 
    uint8_t** out_data,
    size_t* out_data_size
);

#endif