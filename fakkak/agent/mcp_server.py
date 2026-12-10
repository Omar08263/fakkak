"""MCP server exposing the Fakkak agent tools (inspect, functions, disasm, xrefs, lift, call,
verify, mine_spec, recall, ask, investigate) to any MCP client (Claude Desktop, IDEs, other agents).

    python -m fakkak.agent.mcp_server            # stdio

Uses the official `mcp` SDK (FastMCP in mcp 1.x, MCPServer in 2.x) when installed; otherwise a minimal built-in JSON-RPC 2.0
stdio server built from the same TOOLS registry + json_schema (initialize, tools/list, tools/call).
"""
from __future__ import annotations

import json
import sys
import traceback

from .tools import TOOLS, json_schema, run_tool

SERVER_NAME = "fakkak"
PROTOCOL_VERSION = "2024-11-05"


def tool_list() -> list:
    return [{"name": n, "description": d, "inputSchema": json_schema(p)} for n, (_, d, p) in TOOLS.items()]


def _result(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, default=str)


def _server_class():
    try:                                    # mcp 1.x
        from mcp.server.fastmcp import FastMCP
        return FastMCP
    except ImportError:                     # mcp 2.x renamed FastMCP -> MCPServer
        from mcp.server.mcpserver import MCPServer
        return MCPServer


def build_fastmcp():
    """FastMCP/MCPServer app with one tool per registry entry. Each wrapper carries the real
    tool's signature, so the SDK derives the same input schema as json_schema()."""
    import functools
    import inspect
    app = _server_class()(SERVER_NAME)
    for name, (fn, desc, _params) in TOOLS.items():
        def make(name=name, fn=fn):
            @functools.wraps(fn)
            def _call(**kwargs):
                return _result(run_tool(name, kwargs))
            _call.__signature__ = inspect.signature(fn).replace(return_annotation=str)
            _call.__annotations__ = {**getattr(fn, "__annotations__", {}), "return": str}
            return _call
        app.add_tool(make(), name=name, description=desc)
    return app


# ------------------------------------------------------------------ fallback server
def handle(msg: dict) -> dict | None:
    """One JSON-RPC message -> response (None for notifications)."""
    mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
    if mid is None:
        return None
    try:
        if method == "initialize":
            res = {"protocolVersion": params.get("protocolVersion", PROTOCOL_VERSION),
                   "capabilities": {"tools": {"listChanged": False}},
                   "serverInfo": {"name": SERVER_NAME, "version": "0.1.0"}}
        elif method == "ping":
            res = {}
        elif method == "tools/list":
            res = {"tools": tool_list()}
        elif method == "tools/call":
            name = params.get("name")
            if name not in TOOLS:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"unknown tool {name}"}}
            try:
                out = run_tool(name, params.get("arguments") or {})
                res = {"content": [{"type": "text", "text": _result(out)}], "isError": False}
            except Exception as e:  # noqa: BLE001  tool errors are results, not protocol errors
                res = {"content": [{"type": "text", "text": f"{type(e).__name__}: {e}"}], "isError": True}
        else:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}
        return {"jsonrpc": "2.0", "id": mid, "result": res}
    except Exception as e:  # noqa: BLE001
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": str(e),
                                                        "data": traceback.format_exc()[-2000:]}}


def serve_plain(inp=sys.stdin, out=sys.stdout):
    for line in inp:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        else:
            resp = handle(msg)
        if resp is not None:
            out.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out.flush()


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if "--plain" not in argv:
        try:
            build_fastmcp().run()
            return
        except ImportError:
            pass
    serve_plain()


if __name__ == "__main__":
    main()
