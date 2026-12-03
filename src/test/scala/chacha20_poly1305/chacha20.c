#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#define MAX_BLOCKS 16

// Store information for one test case
typedef struct {
    char id[128];

    uint8_t key[32];
    uint8_t nonce[12];
    uint8_t plaintext[MAX_BLOCKS][64];

    uint32_t counter;
    int blocks, count;

    int has_key, has_nonce, has_counter, has_blocks;
} Test;


// Rotate a 32-bit value to the left
uint32_t rotl(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}


// Load 4 bytes as a little-endian 32-bit word
uint32_t load32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

// Store a 32-bit word as 4 little-endian bytes
void store32(uint8_t *p, uint32_t x) {
    for (int i = 0; i < 4; i++)
        p[i] = (uint8_t)(x >> (8 * i));
}

// Convert a hexadecimal character into its numeric value
int hexvalue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;

    return -1;
}

// Convert a hexadecimal string into bytes
int hexbytes(const char *s, uint8_t *b, int n) {
    if (strlen(s) != (size_t)(n * 2))
        return 0;

    for (int i = 0; i < n; i++) {
        int high = hexvalue(s[2 * i]);
        int low  = hexvalue(s[2 * i + 1]);

        if (high < 0 || low < 0)
            return 0;

        b[i] = (uint8_t)((high << 4) | low);
    }

    return 1;
}

// Convert bytes into a hexadecimal string
void byteshex(const uint8_t *b, int n, char *s) {
    for (int i = 0; i < n; i++)
        sprintf(s + 2 * i, "%02x", b[i]);

    s[2 * n] = '\0';
}

// Perform one ChaCha20 quarter-round
void qr(uint32_t *a, uint32_t *b,
        uint32_t *c, uint32_t *d) {

    *a += *b;
    *d = rotl(*d ^ *a, 16);

    *c += *d;
    *b = rotl(*b ^ *c, 12);

    *a += *b;
    *d = rotl(*d ^ *a, 8);

    *c += *d;
    *b = rotl(*b ^ *c, 7);
}

// Generate one 64-byte ChaCha20 keystream block
void chacha20(
    const uint8_t key[32],
    const uint8_t nonce[12],
    uint32_t counter,
    uint8_t output[64]
) {
    uint32_t state[16];
    uint32_t w[16];

    // Initialize the four constant words
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;

    // Load the eight key words
    for (int i = 0; i < 8; i++)
        state[4 + i] = load32(key + 4 * i);

    // Load the counter and three nonce words
    state[12] = counter;
    state[13] = load32(nonce);
    state[14] = load32(nonce + 4);
    state[15] = load32(nonce + 8);

    // Copy initial state into working state
    memcpy(w, state, sizeof(state));

    // Perform 10 double rounds = 20 rounds
    for (int i = 0; i < 10; i++) {

        // Column rounds
        qr(&w[0], &w[4], &w[8],  &w[12]);
        qr(&w[1], &w[5], &w[9],  &w[13]);
        qr(&w[2], &w[6], &w[10], &w[14]);
        qr(&w[3], &w[7], &w[11], &w[15]);

        // Diagonal rounds
        qr(&w[0], &w[5], &w[10], &w[15]);
        qr(&w[1], &w[6], &w[11], &w[12]);
        qr(&w[2], &w[7], &w[8],  &w[13]);
        qr(&w[3], &w[4], &w[9],  &w[14]);
    }

    // Add the original state to the final working state
    for (int i = 0; i < 16; i++)
        store32(output + 4 * i, w[i] + state[i]);
}

// Write 64 bytes to output file as hexadecimal
void write_bytes(FILE *f, const uint8_t *data) {
    char hex[129];

    byteshex(data, 64, hex);
    fprintf(f, "%s\n", hex);
}

// Validate test case and generate ciphertext
int process_test(Test *t, FILE *out) {

    if (!t->id[0] || !t->has_key || !t->has_nonce ||
        !t->has_counter || !t->has_blocks ||
        t->blocks < 1 || t->blocks > MAX_BLOCKS ||
        t->count != t->blocks ||
        (uint64_t)t->counter + t->blocks - 1 > UINT32_MAX) {

        printf("Invalid test case: %s\n", t->id);
        return 0;
    }

    fprintf(out, "TEST ID: %s\n", t->id);

    // Process every plaintext block
    for (int b = 0; b < t->blocks; b++) {

        uint8_t stream[64];
        uint8_t cipher[64];

        // Increment counter for each block
        uint32_t block_counter = t->counter + (uint32_t)b;

        // Generate the ChaCha20 keystream
        chacha20(t->key, t->nonce,
                 block_counter, stream);

        // XOR plaintext with keystream
        for (int i = 0; i < 64; i++)
            cipher[i] = t->plaintext[b][i] ^ stream[i];

        // Write ciphertext to golden output
        fprintf(out, "CIPHERTEXT BLOCK %d:\n", b + 1);
        write_bytes(out, cipher);

        printf("Processed: %s - Block %d\n", t->id, b + 1);
    }

    fprintf(out, "\n");
    return 1;
}

// Main function
int main(void) {

    FILE *in = fopen("test_vectors/chacha20_test_inputs.txt", "r");
    FILE *out = fopen("golden_model/chacha20_golden_results.txt", "w");

    // Check file opening
    if (!in || !out) {
        printf("Cannot open input or output file.\n");

        if (in) fclose(in);
        if (out) fclose(out);

        return 1;
    }

    Test t = {0};

    char line[512];
    char value[256];

    int active = 0;

    fprintf(out, "CHACHA20 GOLDEN MODEL RESULTS\n\n");

    // Read input file line by line
    while (fgets(line, sizeof(line), in)) {

        // Detect a new test case
        if (strncmp(line, "Test ID:", 8) == 0) {

            // Process previous test case
            if (active)
                process_test(&t, out);

            // Reset test structure
            memset(&t, 0, sizeof(t));

            if (sscanf(line, "Test ID: %127s", t.id) != 1)
                t.id[0] = '\0';

            active = 1;
            continue;
        }

        if (!active)
            continue;

        // Read key
        else if (strncmp(line, "Key:", 4) == 0) {
            if (sscanf(line, "Key: %255s", value) == 1)
                t.has_key = hexbytes(value, t.key, 32);
        }

        // Read nonce
        else if (strncmp(line, "Nonce:", 6) == 0) {
            if (sscanf(line, "Nonce: %255s", value) == 1)
                t.has_nonce = hexbytes(value, t.nonce, 12);
        }

        // Read counter
        else if (strncmp(line, "Counter:", 8) == 0) {
            unsigned int v;

            if (sscanf(line, "Counter: %u", &v) == 1) {
                t.counter = (uint32_t)v;
                t.has_counter = 1;
            }
        }

        // Read block number
        else if (strncmp(line, "Block Number:", 13) == 0) {
            if (sscanf(line, "Block Number: %d", &t.blocks) == 1)
                t.has_blocks = 1;
        }

        // Read plaintext blocks
        else if (strncmp(line, "Plaintext Block", 15) == 0) {

            int block_number;

            if (t.count >= MAX_BLOCKS ||
                sscanf(line, "Plaintext Block %d: %255s",
                       &block_number, value) != 2 ||
                block_number != t.count + 1 ||
                !hexbytes(value, t.plaintext[t.count], 64)) {

                t.count = MAX_BLOCKS + 1;
            }
            else {
                t.count++;
            }
        }
    }

    // Process final test case
    if (active)
        process_test(&t, out);

    fclose(in);
    fclose(out);

    return 0;
}
