#include "unity.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h> 
#include "solve_pow.h"

// Mock the Emscripten macro
#define EMSCRIPTEN_KEEPALIVE 

bool verify_data(const uint8_t* digest, uint8_t difficulty);
int update_data(uint8_t** data_ptr, size_t* data_size_ptr, size_t challenge_size, size_t nonce_max_size);

uint8_t mock_digest[32];

void setUp(void) {
    memset(mock_digest, 0xFF, 32); // Default to a "hard" hash
}

void tearDown(void) {

}

void test_Verify_Should(void) {
    // 1. Setup Input Data
    size_t data_size = 3;
    uint8_t* data = malloc(data_size);
    uint8_t* result_ptr = NULL; 
    size_t result_size = 0;

    uint8_t digest[] = {0x00, 0x00, 0x0A}; // 16 zero bits
    uint8_t difficulty = 16;

    bool result = verify_data(digest, difficulty);

    difficulty = 24;
    result = verify_data(digest, difficulty);

    TEST_ASSERT_FALSE(result);

    // 00000000 01011111 ...
    digest[1] = 0x5F;
    difficulty = 9;
    result = verify_data(digest, difficulty);

    TEST_ASSERT_TRUE(result);

    difficulty = 10;
    result = verify_data(digest, difficulty);

    TEST_ASSERT_FALSE(result);

    free(data);
}

void test_Update_ShouldCarryAndResizeCorrectly(void) {
    size_t challenge_size = 1;
    size_t nonce_max_size = 2;
    size_t data_size = 3;

    // Carry check
    // Challenge = 0xAA, Nonce = [255, 10]
    uint8_t* data = malloc(data_size);
    data[0] = 0xAA; // challenge
    data[1] = 0xFF; // nonce digit 1
    data[2] = 0x0A; // nonce digit 10
    int status_code = update_data(&data, &data_size, challenge_size, nonce_max_size);
    
    TEST_ASSERT_EQUAL(0, status_code);
    TEST_ASSERT_EQUAL_HEX8(0x00, data[1]); // 255 -> 0
    TEST_ASSERT_EQUAL_HEX8(0x0B, data[2]); // 10  -> 11

    // Resize check
    // Challenge = 0xAA, Nonce = [255, 255]
    nonce_max_size = 3;
    data[1] = 0xFF;
    data[2] = 0xFF;
    status_code = update_data(&data, &data_size, challenge_size, nonce_max_size);

    TEST_ASSERT_EQUAL(0, status_code);
    TEST_ASSERT_EQUAL(4, data_size);
    TEST_ASSERT_EQUAL_HEX8(0x00, data[1]); // 255 -> 0
    TEST_ASSERT_EQUAL_HEX8(0x00, data[2]); // 255 -> 0
    TEST_ASSERT_EQUAL_HEX8(0x00, data[3]); // 0

    // Error check
    // Challenge = 0xAA, Nonce = [255, 255]
    data[1] = 0xFF;
    data[2] = 0xFF;
    data[3] = 0xFF;
    status_code = update_data(&data, &data_size, challenge_size, nonce_max_size);

    TEST_ASSERT_EQUAL(ERR_EXCEED_MAX_ATTEMPT, status_code);
    free(data);
}

void test_ShouldReturnErrorOnInvalidArgs(void) {
    uint8_t challenge[] = { 0xAA, 0xBB };
    uint8_t* out_data = NULL;
    size_t out_data_size = 0;

    // 1. Check NULL pointers first (Your code does this first)
    TEST_ASSERT_EQUAL_INT(ERR_INVALID_ARG_NULL_ADDRESS, 
        solve_pow(NULL, 1, 1, 5, 2, &out_data, &out_data_size));

    // 2. Check challenge size
    TEST_ASSERT_EQUAL_INT(ERR_INVALID_ARG_CHALLENGE_SIZE, 
        solve_pow(challenge, 0, 1, 5, 2, &out_data, &out_data_size));

    // 3. Check nonce min size (Must be > 0)
    TEST_ASSERT_EQUAL_INT(ERR_INVALID_ARG_NONCE_MIN_SIZE, 
        solve_pow(challenge, 1, 0, 5, 2, &out_data, &out_data_size));

    // 4. Check nonce max size (Must be > min AND <= 9)
    TEST_ASSERT_EQUAL_INT(ERR_INVALID_ARG_NONCE_MAX_SIZE, 
        solve_pow(challenge, 1, 1, 1, 2, &out_data, &out_data_size));
    
    TEST_ASSERT_EQUAL_INT(ERR_INVALID_ARG_NONCE_MAX_SIZE, 
        solve_pow(challenge, 1, 1, 10, 2, &out_data, &out_data_size));

    // 5. Check difficulty (Must be > 0 and <= 32)
    TEST_ASSERT_EQUAL_INT(ERR_INVALID_ARG_DIFFICULTY, 
        solve_pow(challenge, 1, 1, 5, 0, &out_data, &out_data_size));
    
    TEST_ASSERT_EQUAL_INT(ERR_INVALID_ARG_DIFFICULTY, 
        solve_pow(challenge, 1, 1, 5, 33, &out_data, &out_data_size));

    free(out_data);
}

void test_ShouldReturnData(void) {
    uint8_t challenge[] = { 0xAA, 0xBB };
    uint8_t* out_data = NULL;
    size_t out_data_size = 0;
    int status = solve_pow(challenge, 2, 1, 5, 16, &out_data, &out_data_size);

    TEST_ASSERT_EQUAL(SUCCESS, status);
    TEST_ASSERT_NOT_NULL(out_data);
    TEST_ASSERT_NOT_EQUAL(0, out_data_size);

    printf("out_data: ");
    for (int i = 0; i < out_data_size; i++) {
        printf("%d ", out_data[i]);
    }
    printf("\n");
    printf("out_data_size: %zu \n", out_data_size);

    free(out_data);
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_Verify_Should);
    RUN_TEST(test_Update_ShouldCarryAndResizeCorrectly);
    RUN_TEST(test_ShouldReturnErrorOnInvalidArgs);
    RUN_TEST(test_ShouldReturnData);
    return UNITY_END();
}

/** 
gcc -DUNIT_TEST unity.c solve_pow.c sha256.c solve_pow_test.c -o solve_pow_test.exe

emcc solve_pow.c sha256.c `
   -o initPowModule.js `
   -s EXPORTED_FUNCTIONS="['_solve_pow', '_malloc', '_free']" `
   -s EXPORTED_RUNTIME_METHODS="['HEAPU8', 'HEAPU32', 'ccall', 'cwrap', 'getValue']" `
   -s MODULARIZE=1 `
   -s EXPORT_ES6=1 `
   -s EXPORT_NAME="initPowModule" `
   -O3
*/