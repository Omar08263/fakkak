"""Fakkak Agent v0 on a self-built x86-64 binary (cross-compiled; executed in the Unicorn harness)."""
import json
import os
import shutil
import subprocess

import pytest

pytest.importorskip("unicorn")
CC = shutil.which("x86_64-linux-gnu-gcc") or (shutil.which("gcc") if os.uname().machine == "x86_64" else None)
STRIP = shutil.which("x86_64-linux-gnu-strip") or (shutil.which("strip") if os.uname().machine == "x86_64" else None)
pytestmark = pytest.mark.skipif(CC is None, reason="needs an x86-64 C compiler (x86_64-linux-gnu-gcc)")

SRC = r"""
#include <stdint.h>
#include <string.h>
#include <stdio.h>
uint64_t mix(uint64_t a, uint64_t b){ return (a ^ (b << 3)) + 0x9e37u; }
uint64_t clamp(uint64_t x){ int64_t v=(int64_t)x; if(v<0) return 0; if(v>255) return 255; return v; }
uint32_t checksum(const unsigned char *p, uint64_t n){ uint32_t h=0; for(uint64_t i=0;i<n;i++) h=h*31+p[i]; return h; }
int check_key(const char *k){ if(strlen(k)!=8) return 2; if(strncmp(k,"FK-",3)) return 3; if(k[7]!='Z') return 4; return 0; }
int main(int c,char**v){ if(c>1){ printf("%d\n",check_key(v[1]));
  printf("%lu %lu %u\n",mix(c,2),clamp(c),checksum((unsigned char*)v[1],strlen(v[1]))); } return 0; }
"""
MIX_OK = "uint64_t mix(uint64_t a, uint64_t b){ return (a ^ (b << 3)) + 0x9e37u; }"
MIX_BAD = "uint64_t mix(uint64_t a, uint64_t b){ return (a ^ (b << 2)) + 0x9e37u; }"
CLAMP_OK = "uint64_t clamp(uint64_t x){ int64_t v=(int64_t)x; if(v<0) return 0; if(v>255) return 255; return v; }"


@pytest.fixture(scope="module")
def bins(tmp_path_factory):
    d = tmp_path_factory.mktemp("agent")
    (d / "t.c").write_text(SRC)
    out = {}
    for opt in ("O0", "O2"):
        b = d / f"t_{opt}"
        subprocess.run([CC, f"-{opt}", "-fno-inline", "-o", str(b), str(d / "t.c")], check=True)
        out[opt] = str(b)
    s = d / "t_O2_s"
    shutil.copy(out["O2"], s)
    if STRIP:
        subprocess.run([STRIP, str(s)], check=True)
        out["O2s"] = str(s)
    return out


@pytest.fixture(autouse=True)
def tmp_memory(tmp_path, monkeypatch):
    monkeypatch.setenv("FAKKAK_MEMORY", str(tmp_path / "mem.sqlite"))


def tool(name, **kw):
    from fakkak.agent.tools import run_tool
    r = run_tool(name, kw)
    json.dumps(r, ensure_ascii=False, default=str)       # every result is JSON-able
    assert r.get("summary_ar")
    return r


def test_inspect(bins):
    r = tool("inspect", binary=bins["O2"])
    assert r["arch"] == "x86-64" and r["pie"] and not r["stripped"]
    assert "strlen" in r["imports"]
    assert {"mix", "clamp", "checksum", "check_key"} <= {s["name"] for s in r["symbols"]}


def test_functions_and_signatures(bins):
    fs = {f["name"]: f for f in tool("functions", binary=bins["O0"])["functions"]}
    assert fs["mix"]["signature_guess"] == "u64:u64,u64"
    assert fs["clamp"]["signature_guess"] == "u64:u64"
    assert fs["checksum"]["signature_guess"] == "u32:buf,len"
    assert fs["check_key"]["signature_guess"] == "u32:str"


def test_stripped_discovery_skips_crt(bins):
    if "O2s" not in bins:
        pytest.skip("no strip")
    r = tool("functions", binary=bins["O2s"])
    user = [f for f in r["functions"] if f["user"] and f["name"] != "main"]
    assert len(user) == 4                         # frame_dummy / tm_clones glue is not "user" code
    assert sorted(f["signature_guess"] for f in user) == sorted(["u64:u64,u64", "u64:u64", "u32:buf,len", "u32:str"])


def test_disasm_and_loops(bins):
    r = tool("disasm", binary=bins["O2"], function="checksum")
    assert r["count"] > 3 and r["loops"]
    k = tool("disasm", binary=bins["O2"], function="check_key")
    assert any("strlen" in ln for ln in k["lines"])
    assert not k["loops"]                         # backward jump to a shared epilogue is not a loop


def test_call(bins):
    assert tool("call", binary=bins["O2"], function="mix", args=[1, 2])["ret"] == (1 ^ (2 << 3)) + 0x9e37
    assert tool("call", binary=bins["O2"], function="clamp", args=[-5])["ret"] == 0
    assert tool("call", binary=bins["O0"], function="check_key", args=["FK-abcdZ"])["ret"] == 0


@pytest.mark.parametrize("opt", ["O0", "O2"])
def test_verify_tiers(bins, opt):
    from fakkak.agent.verify import smt_available
    want = "smt_proven" if smt_available() else "test_proven"
    assert tool("verify", binary=bins[opt], function="mix", c_source=MIX_OK, sig="u64:u64,u64")["tier"] == want
    assert tool("verify", binary=bins[opt], function="clamp", c_source=CLAMP_OK, sig="u64:u64")["tier"] == want
    bad = tool("verify", binary=bins[opt], function="mix", c_source=MIX_BAD, sig="u64:u64,u64")
    assert bad["tier"] == "refuted" and "مثال مضاد" in bad["reason_ar"]
    broken = tool("verify", binary=bins[opt], function="mix", c_source="not C", sig="u64:u64,u64", smt=False)
    assert broken["tier"] == "unverifiable"


def test_verify_test_tier_without_smt(bins):
    r = tool("verify", binary=bins["O2"], function="mix", c_source=MIX_OK, sig="u64:u64,u64", smt=False)
    assert r["tier"] == "test_proven"


def test_memory_recall_across_binaries(bins):
    tool("verify", binary=bins["O2"], function="mix", c_source=MIX_OK, sig="u64:u64,u64", smt=False)
    if "O2s" in bins:
        r = tool("recall", binary=bins["O2s"], function=_addr(bins["O2"], "mix"))
        assert r["matches"] and r["matches"][0]["match"] == "exact"
        assert r["matches"][0]["reverified"] in ("test_proven", "smt_proven")


def _addr(path, name):
    from fakkak.agent.tools import info_for
    return hex(info_for(path).resolve(name).addr)


def test_specmine_clamp(bins):
    r = tool("mine_spec", binary=bins["O2"], function="clamp")
    assert r["facts"]["range"] == [0, 255] or tuple(r["facts"]["range"]) == (0, 255)
    rng = [c for c in r["claims"] if c["kind"] == "range"][0]
    assert rng["status"] == "proven"


def test_specmine_checksum_known_hash(bins):
    r = tool("mine_spec", binary=bins["O2"], function="checksum")
    assert r["facts"].get("recurrence", {}).get("known") == "Java String.hashCode"


@pytest.mark.parametrize("opt", ["O0", "O2"])
def test_specmine_key(bins, opt):
    r = tool("mine_spec", binary=bins[opt], function="check_key")
    key = r["facts"]["accepting_input"]
    assert len(key) == 8 and key.startswith("FK-") and key.endswith("Z")
    assert tool("call", binary=bins[opt], function="check_key", args=[key])["ret"] == 0


def test_ask(bins):
    r = tool("ask", binary=bins["O2"], function="check_key", returns=0)
    assert r["answer"] == "counterexample" and r["replayed_ret"] == 0


def test_investigate_report(bins, tmp_path):
    out = tmp_path / "r.md"
    r = tool("investigate", binary=bins["O2"], question="إيه المفتاح اللي بيقبله البرنامج؟", out=str(out))
    md = out.read_text()
    assert "## الإجابة المختصرة" in md and "## الحدود" in md and "FK-" in md
    roles = {f["name"]: f["role"] for f in r["functions"]}
    assert roles["check_key"] == "validator" and roles["clamp"] == "clamp" and roles["checksum"] == "hash"
    assert r["claims"]["proven"] >= 5


def test_mcp_tool_list_and_fallback(bins):
    from fakkak.agent.mcp_server import handle, tool_list
    names = {t["name"] for t in tool_list()}
    assert {"inspect", "verify", "investigate", "mine_spec"} <= names
    resp = handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                   "params": {"name": "call", "arguments": {"binary": bins["O2"], "function": "clamp", "args": [999]}}})
    assert json.loads(resp["result"]["content"][0]["text"])["ret"] == 255
    assert handle({"jsonrpc": "2.0", "id": 4, "method": "nope"})["error"]["code"] == -32601


def test_cli_agent_call(bins, capsys):
    from fakkak.cli import main
    with pytest.raises(SystemExit) as e:
        main(["agent", "call", bins["O2"], "mix", "1", "2"])
    assert e.value.code == 0 and "40520" in capsys.readouterr().out
