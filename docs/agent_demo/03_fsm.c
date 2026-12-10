/* Demo 3: a tiny protocol state machine (turnstile-like) + a saturating counter. */
#include <stdint.h>
#include <stdio.h>

/* states: 0 idle, 1 armed, 2 open, 3 locked-out ; symbols: 0 coin, 1 push, 2 reset, other = noise */
uint64_t step(uint64_t state, uint64_t sym) {
    switch (state) {
    case 0: return sym == 0 ? 1 : 0;
    case 1: return sym == 1 ? 2 : (sym == 0 ? 3 : 1);
    case 2: return sym == 1 ? 0 : 2;
    case 3: return sym == 2 ? 0 : 3;
    default: return 3;
    }
}

uint64_t sat_add(uint64_t a, uint64_t b) { uint64_t s = a + b; return s > 1000 ? 1000 : s; }

int main(int argc, char **argv) {
    uint64_t s = 0;
    for (int i = 1; i < argc; i++) s = step(s, (uint64_t)(argv[i][0] - '0'));
    printf("state=%lu total=%lu\n", s, sat_add(s, (uint64_t)argc));
    return 0;
}
