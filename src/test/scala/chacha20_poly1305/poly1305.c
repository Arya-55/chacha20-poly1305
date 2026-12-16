
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define MAX_MESSAGE_SIZE 1024

/* Structure to store one test case */
typedef struct
{
    char id[100];
    uint8_t key[32];
    uint8_t message[MAX_MESSAGE_SIZE];
    size_t message_length;
    size_t message_bytes;

    int has_key;
    int has_length;
    int has_message;
} Test;


/* Read four bytes in little-endian order */
static uint32_t load32(const uint8_t *p)
{
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}


/* Write four bytes in little-endian order */
static void store32(uint8_t *p, uint32_t value)
{
    p[0] = value;
    p[1] = value >> 8;
    p[2] = value >> 16;
    p[3] = value >> 24;
}


/* Convert a hexadecimal character into a number */
static int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;

    return -1;
}


/* Convert hexadecimal text into bytes */
static int hex_to_bytes(const char *text, uint8_t *output,
                        size_t max_bytes, size_t *count)
{
    size_t length = strlen(text);

    if (length % 2 != 0 || length / 2 > max_bytes)
        return 0;

    *count = length / 2;

    for (size_t i = 0; i < *count; i++)
    {
        int high = hex_value(text[2 * i]);
        int low = hex_value(text[2 * i + 1]);

        if (high < 0 || low < 0)
            return 0;

        output[i] = (high << 4) | low;
    }

    return 1;
}


/* Convert the final tag into hexadecimal text */
static void bytes_to_hex(const uint8_t *input, char *output)
{
    const char hex[] = "0123456789abcdef";

    for (int i = 0; i < 16; i++)
    {
        output[2 * i] = hex[input[i] >> 4];
        output[2 * i + 1] = hex[input[i] & 15];
    }

    output[32] = '\0';
}


/* Remove spaces at the beginning and end of a line */
static void trim(char *text)
{
    size_t length = strlen(text);

    while (length > 0 && isspace((unsigned char)text[length - 1]))
        text[--length] = '\0';

    while (isspace((unsigned char)*text))
        memmove(text, text + 1, strlen(text));
}


/* Poly1305 algorithm */
static void poly1305(const uint8_t key[32],
                     const uint8_t *message,
                     size_t length,
                     uint8_t tag[16])
{
    uint32_t r0, r1, r2, r3, r4;
    uint32_t r1_5, r2_5, r3_5, r4_5;

    uint32_t h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;
    uint32_t c, g0, g1, g2, g3, g4, mask;

    uint64_t d0, d1, d2, d3, d4, f;
    uint8_t buffer[16];

    /* Read and clamp the first 16 key bytes */
    r0 =  load32(key)      & 0x3ffffff;
    r1 = (load32(key + 3)  >> 2) & 0x3ffff03;
    r2 = (load32(key + 6)  >> 4) & 0x3ffc0ff;
    r3 = (load32(key + 9)  >> 6) & 0x3f03fff;
    r4 = (load32(key + 12) >> 8) & 0x00fffff;

    /* Precalculate multiplication by 5 */
    r1_5 = r1 * 5;
    r2_5 = r2 * 5;
    r3_5 = r3 * 5;
    r4_5 = r4 * 5;

    /* Process the message in 16-byte blocks */
    while (length > 0)
    {
        size_t block_length = (length >= 16) ? 16 : length;
        const uint8_t *block = message;

        /* Pad the last partial block */
        if (block_length < 16)
        {
            memset(buffer, 0, 16);
            memcpy(buffer, message, block_length);
            buffer[block_length] = 1;
            block = buffer;
        }

        /* Add the message block to h */
        h0 +=  load32(block)      & 0x3ffffff;
        h1 += (load32(block + 3)  >> 2) & 0x3ffffff;
        h2 += (load32(block + 6)  >> 4) & 0x3ffffff;
        h3 += (load32(block + 9)  >> 6) & 0x3ffffff;
        h4 += (load32(block + 12) >> 8);

        if (block_length == 16)
            h4 += (1 << 24);

        /* Multiply h by r */
        d0 = (uint64_t)h0*r0 + (uint64_t)h1*r4_5
           + (uint64_t)h2*r3_5 + (uint64_t)h3*r2_5
           + (uint64_t)h4*r1_5;

        d1 = (uint64_t)h0*r1 + (uint64_t)h1*r0
           + (uint64_t)h2*r4_5 + (uint64_t)h3*r3_5
           + (uint64_t)h4*r2_5;

        d2 = (uint64_t)h0*r2 + (uint64_t)h1*r1
           + (uint64_t)h2*r0 + (uint64_t)h3*r4_5
           + (uint64_t)h4*r3_5;

        d3 = (uint64_t)h0*r3 + (uint64_t)h1*r2
           + (uint64_t)h2*r1 + (uint64_t)h3*r0
           + (uint64_t)h4*r4_5;

        d4 = (uint64_t)h0*r4 + (uint64_t)h1*r3
           + (uint64_t)h2*r2 + (uint64_t)h3*r1
           + (uint64_t)h4*r0;

        /* Carry propagation */
        c = d0 >> 26; h0 = d0 & 0x3ffffff; d1 += c;
        c = d1 >> 26; h1 = d1 & 0x3ffffff; d2 += c;
        c = d2 >> 26; h2 = d2 & 0x3ffffff; d3 += c;
        c = d3 >> 26; h3 = d3 & 0x3ffffff; d4 += c;
        c = d4 >> 26; h4 = d4 & 0x3ffffff;

        /* Reduce modulo 2^130 - 5 */
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ffffff;
        h1 += c;

        message += block_length;
        length -= block_length;
    }

    /* Final carry propagation */
    c = h1 >> 26; h1 &= 0x3ffffff; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffff; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffff; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffff; h0 += c * 5;
    c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;

    /* Final modular reduction */
    g0 = h0 + 5;
    c = g0 >> 26; g0 &= 0x3ffffff;
    g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    g4 = h4 + c - (1 << 26);

    mask = (g4 >> 31) - 1;

    g0 &= mask; g1 &= mask; g2 &= mask;
    g3 &= mask; g4 &= mask;

    mask = ~mask;

    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    /* Add the second half of the key and create the tag */
    f = ((uint64_t)h0 | ((uint64_t)h1 << 26)) + load32(key + 16);
    store32(tag, (uint32_t)f);

    f = ((uint64_t)(h1 >> 6) | ((uint64_t)h2 << 20))
      + load32(key + 20) + (f >> 32);
    store32(tag + 4, (uint32_t)f);

    f = ((uint64_t)(h2 >> 12) | ((uint64_t)h3 << 14))
      + load32(key + 24) + (f >> 32);
    store32(tag + 8, (uint32_t)f);

    f = ((uint64_t)(h3 >> 18) | ((uint64_t)h4 << 8))
      + load32(key + 28) + (f >> 32);
    store32(tag + 12, (uint32_t)f);
}


/* Calculate and write one test result */
static int process_test(Test *test, FILE *output)
{
    uint8_t tag[16];
    char tag_text[33];

    if (!test->has_key || !test->has_length || !test->has_message)
        return 0;

    if (test->message_bytes != test->message_length)
        return 0;

    poly1305(test->key, test->message, test->message_length, tag);
    bytes_to_hex(tag, tag_text);

    fprintf(output, "TEST ID: %s\n", test->id);
    fprintf(output, "TAG: %s\n\n", tag_text);

    return 1;
}
 /* Main Function */
int main(void)
{
    FILE *in = fopen("test_vectors/poly1305_test_inputs.txt", "r");
    FILE *out;

    char line[4096];
    char value[4096];

    Test test = {0};
    int test_started = 0;
    int errors = 0;

    if (in == NULL)
    {
        printf("Cannot open input file.\n");
        return 1;
    }

    out = fopen("golden_model/poly1305_golden_results.txt", "w");

    if (out == NULL)
    {
        printf("Cannot create output file.\n");
        fclose(in);
        return 1;
    }

    fprintf(out, "POLY1305 GOLDEN MODEL RESULTS\n\n");

    while (fgets(line, sizeof(line), in))
    {
        trim(line);

        if (line[0] == '\0')
            continue;

        /* Start of a new test case */
        if (strncmp(line, "Test ID:", 8) == 0)
        {
            if (test_started && !process_test(&test, out))
                errors++;

            memset(&test, 0, sizeof(test));
            snprintf(test.id, sizeof(test.id), "%s", line + 8);
            trim(test.id);

            test_started = 1;
        }
        else if (strncmp(line, "Key:", 4) == 0)
        {
            size_t count;

            strcpy(value, line + 4);
            trim(value);

            test.has_key =
                hex_to_bytes(value, test.key, 32, &count) && count == 32;
        }
        else if (strncmp(line, "Message Length:", 15) == 0)
        {
            char *end;
            unsigned long count;

            strcpy(value, line + 15);
            trim(value);

            count = strtoul(value, &end, 10);

            test.has_length =
                value[0] != '\0' && *end == '\0' &&
                count <= MAX_MESSAGE_SIZE;

            if (test.has_length)
                test.message_length = count;
        }
        else if (strncmp(line, "Message:", 8) == 0)
        {
            strcpy(value, line + 8);
            trim(value);

            test.has_message =
                hex_to_bytes(value, test.message,
                             MAX_MESSAGE_SIZE, &test.message_bytes);
        }
    }

    /* Process the last test case */
    if (test_started && !process_test(&test, out))
        errors++;

    fclose(in);
    fclose(out);

    if (errors == 0)
        printf("Poly1305 calculation completed successfully.\n");
    else
        printf("There were %d invalid test case(s).\n", errors);

    printf("Results saved in: golden_model/poly1305_golden_results.txt\n");

    return errors ? 1 : 0;
}



