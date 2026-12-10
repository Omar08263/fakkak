/* Demo 1: a toy licence-key checker (self-written, legal target). */
#include <stdint.h>
#include <string.h>
#include <stdio.h>

int verify_license(const char *k) {
    if (strlen(k) != 10) return 1;            /* wrong length   */
    if (strncmp(k, "OMR-", 4) != 0) return 2;  /* wrong prefix   */
    if (k[9] != '7') return 3;                 /* wrong checksum digit */
    return 0;                                  /* accepted       */
}

uint64_t days_left(uint64_t issued, uint64_t today) {
    int64_t d = (int64_t)(issued + 30 - today);
    return d < 0 ? 0 : (uint64_t)d;
}

int main(int argc, char **argv) {
    if (argc < 2) { puts("usage: lic KEY"); return 1; }
    int r = verify_license(argv[1]);
    puts(r == 0 ? "licence OK" : "invalid licence");
    printf("%lu\n", days_left(100, 110));
    return r;
}
