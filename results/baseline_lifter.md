| Level | Family | gcc | Stripped | N | Seeker `lifter` wins | Win rate | Mean test pass | Gave up | Median bloat (wins) |
|---|---|---|---|---|---|---|---|---|---|
| 0 | linear | -O0 | no | 25 | 25 | 100% | 100% | 0 | 2.86x |
| 1 | expr | -O1 | yes | 25 | 25 | 100% | 100% | 0 | 1.4x |
| 2 | deep-expr | -O2/-O3/-Os | yes | 25 | 25 | 100% | 100% | 0 | 2.41x |
| 3 | branch | -O0/-O1/-O2 | yes | 25 | 25 | 100% | 100% | 0 | 1.53x |
| 4 | loop | -O1/-O2 | yes | 25 | 25 | 100% | 100% | 0 | 13.46x |
| 5 | obfuscated | -O0/-O1/-O2/-O3 | yes | 25 | 25 | 100% | 100% | 0 | 0.96x |
| 6 | table | -O1/-O2 | yes | 25 | 25 | 100% | 100% | 0 | 6.04x |
| **all** | | | | 175 | 175 | 100% | | | |
