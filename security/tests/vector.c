#include "../src/d1.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>
/* Independently encoded with Python cryptography's ChaCha20Poly1305:
   aad = (42).to_bytes(8,"big"), nonce = b"ABCD"+aad, body = b"\x00\x04test". */
int main(void)
{
    static const uint8_t expected[] = {
        0,0,0,0,0,0,0,42,0x78,0x67,0x7b,0xaa,0x93,0xac,0x0c,0xa0,0x50,
        0x06,0xdb,0xff,0x24,0x36,0xc7,0x92,0xdc,0x36,0x99,0xbf,0x8a,0xd0
    };
    struct direction dir = {{0},{'A','B','C','D'}};
    for (size_t i=0; i<sizeof(dir.key); ++i) dir.key[i]=(uint8_t)i;
    uint8_t wire[D1_MAX], output[D1_MTU];
    struct replay window = {0,0};
    assert(d1_seal(&dir,42,0,(const uint8_t *)"test",4,wire)==(int)sizeof(expected));
    assert(memcmp(wire,expected,sizeof(expected))==0);
    assert(d1_open(&dir,&window,0,expected,sizeof(expected),output)==4);
    assert(memcmp(output,"test",4)==0);
    puts("MAI-D1 raw interoperability vector PASS");
}
