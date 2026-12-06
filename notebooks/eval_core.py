import os, re, random, subprocess, tempfile, json
HARNESS = r'''#include <stdio.h>
#include <stdint.h>
__attribute__((noipa)) uint64_t target(uint64_t a, uint64_t b);
int main(void){unsigned long long a,b;while(scanf("%llu %llu",&a,&b)==2)printf("%llu\n",(unsigned long long)target(a,b));return 0;}
'''
def extract_c(t):
    m = re.search(r"```(?:c|C)?\s*\n(.*?)```", t, re.S)
    code = m.group(1) if m else t
    return code if "target" in code else None
def build(src, d, name):
    c = os.path.join(d, name + ".c"); b = os.path.join(d, name)
    open(c, "w").write("#include <stdint.h>\n" + HARNESS + "\n" + src + "\n")
    r = subprocess.run(["gcc", "-O0", "-w", "-o", b, c], capture_output=True, text=True, timeout=60)
    return b if r.returncode == 0 else None
def run(b, inp):
    try:
        return subprocess.run([b], input=inp, capture_output=True, text=True, timeout=10).stdout.split()
    except subprocess.TimeoutExpired:
        return None
def equivalent(ref_src, cand_src, n=128, seed=0):
    """Functional check: compile ground truth and candidate natively, compare on random + edge inputs."""
    if not cand_src: return False
    rng = random.Random(seed)
    pairs = [(rng.getrandbits(64), rng.getrandbits(64)) for _ in range(n)] + [(0,0),(1,2),(2**64-1,5),(5,2**64-1)]
    inp = "\n".join(f"{a} {b}" for a, b in pairs) + "\n"
    with tempfile.TemporaryDirectory() as d:
        rb, cb = build(ref_src, d, "ref"), build(cand_src, d, "cand")
        if not rb or not cb: return False
        w, g = run(rb, inp), run(cb, inp)
        return w is not None and w == g and len(w) == len(pairs)
