| Level | Family | gcc | Stripped | N | Seeker `hybrid` wins | Win rate | Mean test pass | Gave up | Median bloat (wins) |
|---|---|---|---|---|---|---|---|---|---|
| 0 | linear | -O0 | no | 10 | 10 | 100% | 100% | 0 | 2.71x |
| 1 | expr | -O1 | yes | 10 | 10 | 100% | 100% | 0 | 1.33x |
| 2 | deep-expr | -O2/-O3/-Os | yes | 10 | 10 | 100% | 100% | 0 | 2.62x |
| 3 | branch | -O0/-O1/-O2 | yes | 10 | 10 | 100% | 100% | 0 | 1.54x |
| 4 | loop | -O1/-O2 | yes | 10 | 9 | 90% | 90% | 1 | 1.0x |
| 5 | obfuscated | -O0/-O1/-O2/-O3 | yes | 10 | 10 | 100% | 100% | 0 | 1.12x |
| 6 | table | -O1/-O2 | yes | 10 | 0 | 0% | 1% | 4 | - |
| **all** | | | | 70 | 59 | 84% | | | |
