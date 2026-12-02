
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#define MAX_BLOCKS 16

// Store all information for one test case
typedef struct {
    char id[128], latency[16];

    uint8_t key[32];
    uint8_t nonce[12];
    uint8_t plaintext[MAX_BLOCKS][64];

    uint32_t counter;
    int blocks, count;

    int has_key, has_nonce, has_counter;
    int has_latency, has_blocks;
} Test;


// Rotate a 32-bit value to the left
uint32_t rotl(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}


// Convert 4 bytes into a 32-bit word (little-endian)
uint32_t load32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}


// Convert a 32-bit word into 4 bytes (little-endian)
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
        int low = hexvalue(s[2 * i + 1]);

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


// Select state words and perform one quarter-round
void state_qr(uint32_t *w, int q) {

    static const int index[8][4] = {
        {0, 4, 8, 12},
        {1, 5, 9, 13},
        {2, 6, 10, 14},
        {3, 7, 11, 15},

        {0, 5, 10, 15},
        {1, 6, 11, 12},
        {2, 7, 8, 13},
        {3, 4, 9, 14}
    };

    qr(&w[index[q][0]], &w[index[q][1]],
       &w[index[q][2]], &w[index[q][3]]);
}


// Generate one 64-byte ChaCha20 keystream block
void chacha20(
    const uint8_t key[32],
    const uint8_t nonce[12],
    uint32_t counter,
    const char *latency,
    uint8_t output[64]
) {
    uint32_t state[16], w[16];

    // Set the four ChaCha20 constant words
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

    // Copy the initial state for the final addition
    memcpy(w, state, sizeof(state));

    // LOW: Perform 8 quarter-rounds in each of 10 cycles
    if (strcmp(latency, "Low") == 0) {

        for (int i = 0; i < 10; i++) {
            for (int q = 0; q < 8; q++)
                state_qr(w, q);
        }
    }

    // MEDIUM: Perform 4 quarter-rounds in each of 20 cycles
    else if (strcmp(latency, "Medium") == 0) {

        for (int i = 0; i < 20; i++) {
            int start = (i % 2 == 0) ? 0 : 4;

            for (int q = start; q < start + 4; q++)
                state_qr(w, q);
        }
    }

    // HIGH: Perform 1 quarter-round in each of 80 cycles
    else if (strcmp(latency, "High") == 0) {

        for (int i = 0; i < 80; i++)
            state_qr(w, i % 8);
    }

    // Add the initial state and convert the result into bytes
    for (int i = 0; i < 16; i++)
        store32(output + 4 * i, w[i] + state[i]);
}


// Return the number of cycles for the selected latency mode
int get_cycles(const char *latency) {
    if (strcmp(latency, "Low") == 0) return 10;
    if (strcmp(latency, "Medium") == 0) return 20;
    if (strcmp(latency, "High") == 0) return 80;

    return 0;
}


// Write 64 bytes to the output file as hexadecimal
void write_bytes(FILE *f, const uint8_t *data) {
    char hex[129];

    byteshex(data, 64, hex);
    fprintf(f, "%s\n", hex);
}


// Check a test case and generate its ciphertext
int process_test(Test *t, FILE *out) {

    int cycles = get_cycles(t->latency);

    // Check that all required test data is valid
    if (!t->id[0] || !t->has_key || !t->has_nonce ||
        !t->has_counter || !t->has_latency || !t->has_blocks ||
        cycles == 0 || t->blocks < 1 ||
        t->blocks > MAX_BLOCKS ||
        t->count != t->blocks ||
        (uint64_t)t->counter + t->blocks - 1 > UINT32_MAX) {

        printf("Invalid test case: %s\n", t->id);
        return 0;
    }

    fprintf(out, "TEST ID: %s\n", t->id);

    // Generate ciphertext for each plaintext block
    for (int b = 0; b < t->blocks; b++) {

        uint8_t stream[64], cipher[64];

        // Calculate the counter for the current block
        uint32_t block_counter = t->counter + (uint32_t)b;

        // Generate the 64-byte keystream
        chacha20(t->key, t->nonce, block_counter,
                 t->latency, stream);

        // XOR plaintext with keystream to get ciphertext
        for (int i = 0; i < 64; i++)
            cipher[i] = t->plaintext[b][i] ^ stream[i];

        // Write the ciphertext block to the output file
        fprintf(out, "CIPHERTEXT BLOCK %d:\n", b + 1);
        write_bytes(out, cipher);

        printf("Processed: %s - Block %d\n", t->id, b + 1);
    }

    fprintf(out, "\n");
    return 1;
}


// Read test cases from the input file and save the results
int main(void) {

    FILE *in = fopen("test_vectors/chacha20_test_inputs.txt", "r");
    FILE *out = fopen("golden_model/chacha20_golden_results.txt", "w");

    // Check whether both files opened successfully
    if (!in || !out) {
        printf("Cannot open input or output file.\n");

        if (in) fclose(in);
        if (out) fclose(out);

        return 1;
    }

    Test t = {0};

    char line[512], value[256];

    int active = 0;
    int passed = 0, failed = 0;

    fprintf(out, "CHACHA20 GOLDEN MODEL RESULTS\n\n");

    // Read the input file one line at a time
    while (fgets(line, sizeof(line), in)) {

        // Start a new test case when a Test ID is found
        if (strncmp(line, "Test ID:", 8) == 0) {

            // Process the previous test case, if one exists
            if (active) {
                if (process_test(&t, out)) passed++;
                else failed++;
            }

            memset(&t, 0, sizeof(t));

            if (sscanf(line, "Test ID: %127s", t.id) != 1)
                t.id[0] = '\0';

            active = 1;
            continue;
        }

        if (!active)
            continue;

        // Read the key and check its hexadecimal format
        else if (strncmp(line, "Key:", 4) == 0) {
            if (sscanf(line, "Key: %255s", value) == 1)
                t.has_key = hexbytes(value, t.key, 32);
        }

        // Read the nonce and check its hexadecimal format
        else if (strncmp(line, "Nonce:", 6) == 0) {
            if (sscanf(line, "Nonce: %255s", value) == 1)
                t.has_nonce = hexbytes(value, t.nonce, 12);
        }

        // Read the starting counter value
        else if (strncmp(line, "Counter:", 8) == 0) {
            unsigned int v;

            if (sscanf(line, "Counter: %u", &v) == 1) {
                t.counter = (uint32_t)v;
                t.has_counter = 1;
            }
        }

        // Read the selected hardware latency mode
        else if (strncmp(line, "Latency:", 8) == 0) {
            if (sscanf(line, "Latency: %15s", t.latency) == 1)
                t.has_latency = 1;
        }

        // Read the total number of plaintext blocks
        else if (strncmp(line, "Block Number:", 13) == 0) {
            if (sscanf(line, "Block Number: %d", &t.blocks) == 1)
                t.has_blocks = 1;
        }

        // Read each plaintext block and check its block number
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

    // Process the last test case after reaching the end of the file
    if (active) {
        if (process_test(&t, out)) passed++;
        else failed++;
    }

    // Write the number of successful and failed test cases
    fprintf(out, "SUMMARY\nPASSED: %d\nFAILED: %d\n",
            passed, failed);

    fclose(in);
    fclose(out);


    return failed ? 1 : 0;
}
