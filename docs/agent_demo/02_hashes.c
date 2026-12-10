/* Demo 2: classic hash / checksum functions with no names left (stripped -O2). */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

uint32_t djb2(const unsigned char *p, uint64_t n) {
    uint32_t h = 5381;
    for (uint64_t i = 0; i < n; i++) h = h * 33 + p[i];
    return h;
}

uint32_t fnv1a(const unsigned char *p, uint64_t n) {
    uint32_t h = 0x811C9DC5u;
    for (uint64_t i = 0; i < n; i++) { h ^= p[i]; h *= 0x01000193u; }
    return h;
}

uint64_t scramble(uint64_t a, uint64_t b) { return ((a * 0x9E3779B1u) ^ (b >> 3)) + 17; }

int main(int argc, char **argv) {
    const char *s = argc > 1 ? argv[1] : "fakkak";
    printf("%u %u %lu\n", djb2((const unsigned char *)s, strlen(s)),
           fnv1a((const unsigned char *)s, strlen(s)), scramble(strlen(s), 7));
    return 0;
}
