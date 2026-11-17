
#include <stdio.h>
#include <stdint.h>

// Rotate left function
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

int main()
{
    uint32_t a, b, c, d;

    a = 0x11111111;
    b = 0x01020304;
    c = 0x9b8d6f43;
    d = 0x01234567;


    // Call Quarter Round function
    quarter_round(&a, &b, &c, &d);

    printf("\nAfter Quarter Round:\n");
    printf("a = %08x\n", a);
    printf("b = %08x\n", b);
    printf("c = %08x\n", c);
    printf("d = %08x\n", d);

    return 0;
}

