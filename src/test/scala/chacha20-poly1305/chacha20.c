
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define MAX_PLAINTEXT_LEN 10000

/* =====================================================
   CONVERT HEX STRING TO BYTE ARRAY
   ===================================================== */

void hex_to_bytes(char *hex, uint8_t *bytes, int len)
{
    for(int i = 0; i < len; i++)
    {
        sscanf(hex + (2 * i), "%2hhx", &bytes[i]);
    }
}

/* =====================================================
   ROTATE LEFT
   ===================================================== */

uint32_t rotate_left(uint32_t value, int n)
{
    return (value << n) | (value >> (32 - n));
}

/* =====================================================
   CHACHA20 QUARTER ROUND
   ===================================================== */

void quarter_round(
    uint32_t *a,
    uint32_t *b,
    uint32_t *c,
    uint32_t *d)
{
    *a += *b;
    *d ^= *a;
    *d = rotate_left(*d, 16);

    *c += *d;
    *b ^= *c;
    *b = rotate_left(*b, 12);

    *a += *b;
    *d ^= *a;
    *d = rotate_left(*d, 8);

    *c += *d;
    *b ^= *c;
    *b = rotate_left(*b, 7);
}

/* =====================================================
   CHACHA20 BLOCK FUNCTION
   ===================================================== */

void chacha20_block(
    uint32_t output[16],
    uint32_t key[8],
    uint32_t counter,
    uint32_t nonce[3])
{
    uint32_t state[16];

    /* Constants */
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;

    /* Key */
    for(int i = 0; i < 8; i++)
    {
        state[4 + i] = key[i];
    }

    /* Counter */
    state[12] = counter;

    /* Nonce */
    state[13] = nonce[0];
    state[14] = nonce[1];
    state[15] = nonce[2];

    /* Copy initial state */
    for(int i = 0; i < 16; i++)
    {
        output[i] = state[i];
    }

    /* 20 rounds = 10 double rounds */
    for(int i = 0; i < 10; i++)
    {
        /* Column rounds */

        quarter_round(
            &output[0], &output[4],
            &output[8], &output[12]);

        quarter_round(
            &output[1], &output[5],
            &output[9], &output[13]);

        quarter_round(
            &output[2], &output[6],
            &output[10], &output[14]);

        quarter_round(
            &output[3], &output[7],
            &output[11], &output[15]);

        /* Diagonal rounds */

        quarter_round(
            &output[0], &output[5],
            &output[10], &output[15]);

        quarter_round(
            &output[1], &output[6],
            &output[11], &output[12]);

        quarter_round(
            &output[2], &output[7],
            &output[8], &output[13]);

        quarter_round(
            &output[3], &output[4],
            &output[9], &output[14]);
    }

    /* Add original state */
    for(int i = 0; i < 16; i++)
    {
        output[i] += state[i];
    }
}

/* =====================================================
   CONVERT BLOCK WORDS INTO 64 BYTES
   ===================================================== */

void block_to_bytes(
    uint32_t block[16],
    uint8_t output[64])
{
    for(int i = 0; i < 16; i++)
    {
        output[4*i] =
            (uint8_t)(block[i] & 0xFF);

        output[4*i + 1] =
            (uint8_t)((block[i] >> 8) & 0xFF);

        output[4*i + 2] =
            (uint8_t)((block[i] >> 16) & 0xFF);

        output[4*i + 3] =
            (uint8_t)((block[i] >> 24) & 0xFF);
    }
}

/* =====================================================
   ENCRYPT MESSAGE OF ANY LENGTH
   ===================================================== */

void encrypt_message(
    uint8_t *plaintext,
    uint8_t *ciphertext,
    int length,
    uint32_t key[8],
    uint32_t counter,
    uint32_t nonce[3])
{
    uint32_t block[16];
    uint8_t keystream[64];

    int offset = 0;

    while(offset < length)
    {
        /* Generate one 64-byte ChaCha20 block */
        chacha20_block(block, key, counter, nonce);

        /* Convert words into bytes */
        block_to_bytes(block, keystream);

        int remaining = length - offset;

        int bytes_to_process =
            (remaining > 64) ? 64 : remaining;

        /* XOR plaintext with keystream */
        for(int i = 0; i < bytes_to_process; i++)
        {
            ciphertext[offset + i] =
                plaintext[offset + i] ^ keystream[i];
        }

        offset += bytes_to_process;

        /* Next block */
        counter++;
    }
}

/* =====================================================
   MAIN FUNCTION
   ===================================================== */

int main()
{
    FILE *fp;

    char test_id[100];
    char key_hex[65];
    char nonce_hex[25];

    unsigned int counter;

    /* Open test vector file */
    fp = fopen("test_vectors.txt", "r");

    if(fp == NULL)
    {
        printf("Cannot open test_vectors.txt\n");
        return 1;
    }

    /* Get plaintext */
    char plaintext[MAX_PLAINTEXT_LEN];

    printf("Enter Plaintext:\n");

    if(fgets(plaintext, sizeof(plaintext), stdin) == NULL)
    {
        printf("Error reading plaintext\n");
        fclose(fp);
        return 1;
    }

    plaintext[strcspn(plaintext, "\n")] = '\0';

    int plaintext_len = strlen(plaintext);

    printf("\n=====================================\n");
    printf("Running all ChaCha20 test vectors\n");
    printf("=====================================\n");

    /* Process all test vectors */
    while(fscanf(fp,
                 "%99[^,],%64[^,],%24[^,],%u\n",
                 test_id,
                 key_hex,
                 nonce_hex,
                 &counter) == 4)
    {
        uint8_t key_bytes[32];
        uint8_t nonce_bytes[12];

        uint32_t key[8];
        uint32_t nonce[3];

        uint8_t ciphertext[MAX_PLAINTEXT_LEN];

        /* Convert hex strings to bytes */
        hex_to_bytes(key_hex, key_bytes, 32);
        hex_to_bytes(nonce_hex, nonce_bytes, 12);

        /* Convert key bytes into 8 words */
        for(int i = 0; i < 8; i++)
        {
            key[i] =
                ((uint32_t)key_bytes[4*i]) |
                ((uint32_t)key_bytes[4*i + 1] << 8) |
                ((uint32_t)key_bytes[4*i + 2] << 16) |
                ((uint32_t)key_bytes[4*i + 3] << 24);
        }

        /* Convert nonce bytes into 3 words */
        for(int i = 0; i < 3; i++)
        {
            nonce[i] =
                ((uint32_t)nonce_bytes[4*i]) |
                ((uint32_t)nonce_bytes[4*i + 1] << 8) |
                ((uint32_t)nonce_bytes[4*i + 2] << 16) |
                ((uint32_t)nonce_bytes[4*i + 3] << 24);
        }

        /* Encrypt plaintext */
        encrypt_message(
            (uint8_t *)plaintext,
            ciphertext,
            plaintext_len,
            key,
            counter,
            nonce
        );

        /* Display results */
        printf("\n-------------------------------------\n");
        printf("Test Case : %s\n", test_id);
        printf("-------------------------------------\n");

        printf("Ciphertext (HEX):\n");

        for(int i = 0; i < plaintext_len; i++)
        {
            printf("%02X", ciphertext[i]);
        }

        printf("\n");
    }

    fclose(fp);

    printf("\n=====================================\n");
    printf("All test vectors processed.\n");
    printf("=====================================\n");

    return 0;
}
