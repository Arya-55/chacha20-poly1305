
#include <stdio.h>
#include <stdint.h>
#include <string.h>

// Rotate left 
uint32_t rotate_left(uint32_t value, int bits)
{
    uint32_t result;

    result = (value << bits) | (value >> (32 - bits));

    return result;
}

// ChaCha20 Quarter Round
void quarter_round(uint32_t *a, uint32_t *b,
                   uint32_t *c, uint32_t *d)
{
    *a = *a + *b;
    *d = *d ^ *a;
    *d = rotate_left(*d, 16);

    *c = *c + *d;
    *b = *b ^ *c;
    *b = rotate_left(*b, 12);

    *a = *a + *b;
    *d = *d ^ *a;
    *d = rotate_left(*d, 8);

    *c = *c + *d;
    *b = *b ^ *c;
    *b = rotate_left(*b, 7);
}

// ChaCha20 Double Round
void double_round(uint32_t state[16])
{
    // Column rounds
    quarter_round(&state[0], &state[4],
                  &state[8], &state[12]);

    quarter_round(&state[1], &state[5],
                  &state[9], &state[13]);

    quarter_round(&state[2], &state[6],
                  &state[10], &state[14]);

    quarter_round(&state[3], &state[7],
                  &state[11], &state[15]);

    // Diagonal rounds
    quarter_round(&state[0], &state[5],
                  &state[10], &state[15]);

    quarter_round(&state[1], &state[6],
                  &state[11], &state[12]);

    quarter_round(&state[2], &state[7],
                  &state[8], &state[13]);

    quarter_round(&state[3], &state[4],
                  &state[9], &state[14]);
}

// Perform 20 rounds
void chacha20_rounds(uint32_t state[16])
{
    for (int i = 0; i < 10; i++)
    {
        double_round(state);
    }
}

// Convert 4 bytes into one 32-bit word
uint32_t load32_le(const uint8_t *bytes)
{
    return ((uint32_t)bytes[0]) |
           ((uint32_t)bytes[1] << 8) |
           ((uint32_t)bytes[2] << 16) |
           ((uint32_t)bytes[3] << 24);
}

// Convert 32-byte key into 8 words
void convert_key(uint8_t key_bytes[32], uint32_t key[8])
{
    for (int i = 0; i < 8; i++)
    {
        key[i] = load32_le(&key_bytes[i * 4]);
    }
}

// Convert 12-byte nonce into 3 words
void convert_nonce(uint8_t nonce_bytes[12], uint32_t nonce[3])
{
    for (int i = 0; i < 3; i++)
    {
        nonce[i] = load32_le(&nonce_bytes[i * 4]);
    }
}

// Initialize ChaCha20 state
void initialize_state(uint32_t state[16],
                      uint32_t key[8],
                      uint32_t counter,
                      uint32_t nonce[3])
{
    // Fixed constants
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;

    // 8 key words
    for (int i = 0; i < 8; i++)
    {
        state[4 + i] = key[i];
    }

    // Counter
    state[12] = counter;

    // 3 nonce words
    for (int i = 0; i < 3; i++)
    {
        state[13 + i] = nonce[i];
    }
}

// Convert one 32-bit word into 4 bytes
void store32_le(uint8_t output[4], uint32_t value)
{
    output[0] = value & 0xff;
    output[1] = (value >> 8) & 0xff;
    output[2] = (value >> 16) & 0xff;
    output[3] = (value >> 24) & 0xff;
}

// ChaCha20 Block Function
void chacha20_block(uint32_t state[16], uint8_t output[64])
{
    uint32_t working_state[16];

    // Copy original state
    for (int i = 0; i < 16; i++)
    {
        working_state[i] = state[i];
    }

    // Perform 20 rounds
    chacha20_rounds(working_state);

    // Add original state to working state
    for (int i = 0; i < 16; i++)
    {
        working_state[i] = working_state[i] + state[i];
    }

    // Convert 16 words into 64 output bytes
    for (int i = 0; i < 16; i++)
    {
        store32_le(&output[i * 4], working_state[i]);
    }
}
void chacha20_encrypt(uint8_t *plaintext,
                     uint8_t *ciphertext,
                     uint8_t *keystream,
                     int length)
{
    for (int i = 0; i < length; i++)
    {
        ciphertext[i] = plaintext[i] ^ keystream[i];
    }
}

int main()
{
    uint8_t key_bytes[32];
    uint8_t nonce_bytes[12];

    uint32_t key[8];
    uint32_t nonce[3];
    uint32_t state[16];

    uint32_t counter;
    uint8_t keystream[64];
    uint8_t ciphertext[64];

    char key_input[65];
    char nonce_input[25];
    char plaintext[65];

    // Enter key
    printf("Enter 64 hexadecimal characters for key: ");
    if (scanf("%64s", key_input) != 1)
        return 1;

    // Enter nonce
    printf("Enter 24 hexadecimal characters for nonce: ");
    if (scanf("%24s", nonce_input) != 1)
        return 1;

    // Check key and nonce lengths
    if (strlen(key_input) != 64 || strlen(nonce_input) != 24)
    {
        printf("Invalid key or nonce length.\n");
        return 1;
    }

    // Convert hexadecimal key into bytes
    for (int i = 0; i < 32; i++)
    {
        if (sscanf(&key_input[i * 2], "%2hhx", &key_bytes[i]) != 1)
        {
            printf("Invalid key input.\n");
            return 1;
        }
    }

    // Convert hexadecimal nonce into bytes
    for (int i = 0; i < 12; i++)
    {
        if (sscanf(&nonce_input[i * 2], "%2hhx", &nonce_bytes[i]) != 1)
        {
            printf("Invalid nonce input.\n");
            return 1;
        }
    }

    // Convert key and nonce
    convert_key(key_bytes, key);
    convert_nonce(nonce_bytes, nonce);

    // Enter counter
    printf("Enter counter (decimal): ");
    if (scanf("%u", &counter) != 1)
        return 1;

    // Initialize state
    initialize_state(state, key, counter, nonce);

    // Generate keystream
    chacha20_block(state, keystream);

    printf("\nChaCha20 keystream:\n");

    for (int i = 0; i < 64; i++)
    {
        printf("%02x ", keystream[i]);

        if ((i + 1) % 16 == 0)
            printf("\n");
    }

    // Enter plaintext
    printf("\nEnter plaintext (maximum 64 characters): ");

    if (scanf(" %64[^\n]", plaintext) != 1)
    {
        printf("Invalid plaintext.\n");
        return 1;
    }

    int length = strlen(plaintext);

    // Encrypt plaintext
    chacha20_encrypt(plaintext, ciphertext, keystream, length);

    // Display ciphertext
    printf("\nCiphertext:\n");

    for (int i = 0; i < length; i++)
    {
        printf("%02x ", ciphertext[i]);
    }

    printf("\n");

    return 0;
}
