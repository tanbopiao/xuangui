# -*- coding: utf-8 -*-
"""xuangui-mcp: zero-dependency MCP stdio server (JSON-RPC 2.0).

Connect from any MCP host:
    {"command": "xuangui-mcp", "env": {"AXIOM_KEY": "<64-hex-key>"}}

Tools:
- xuangui_adjudicate        Adjudicate a cognition seed (3-way verdict + residue stripping + invariant purification)
- xuangui_bench_adjudicate  Concurrent adjudication benchmark (consistency + throughput)
- xuangui_verify_receipt    Verify a receipt (HMAC + freshness + external anchor)
- xuangui_run_probes        Run the red-team probe suite against this service
- xuangui_health_report     Health report with evidence-boundary statement
- xuangui_make_receipt      Issue a receipt (demo/testing)

Key source: environment variable AXIOM_KEY (hex, 32 bytes = 64 hex chars).
Falls back to a built-in demo key, clearly labelled.
"""
from __future__ import annotations

import json
import os
import sys

from .core import health_report, make_receipt, run_probes, verify_receipt
from .verdict import adjudicate, bench_adjudicate

SERVER_INFO = {"name": "xuangui", "version": "0.2.0"}

TOOLS = [
    {
        "name": "xuangui_adjudicate",
        "description": (
            "Adjudicate a cognition seed: three-way verdict (ALLOW/DENY/ESCALATE) + "
            "residue stripping (encoding tricks / nested wrappers / key aliases) + "
            "invariant purification (topological/causal/logical). Purity is an "
            "asymptotic observation."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "seed": {"type": "object", "description": "The cognition seed to adjudicate (structured object)"},
            },
            "required": ["seed"],
        },
    },
    {
        "name": "xuangui_bench_adjudicate",
        "description": "Concurrent adjudication benchmark: multi-thread consistency (no cross-talk) + throughput observation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "seed": {"type": "object", "description": "Benchmark seed"},
                "threads": {"type": "integer", "description": "Thread count (default 8)"},
                "rounds": {"type": "integer", "description": "Rounds per thread (default 100)"},
            },
            "required": ["seed"],
        },
    },
    {
        "name": "xuangui_verify_receipt",
        "description": "Verify a receipt: strict HMAC-SHA256 recomputation + time freshness + external anchor comparison. Encoding tricks are always rejected.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt": {"type": "object", "description": "Receipt to verify"},
                "anchor": {"type": "string", "description": "Expected external anchor (optional)"},
                "freshness_seconds": {"type": "integer", "description": "Freshness window in seconds (optional)"},
            },
            "required": ["receipt"],
        },
    },
    {
        "name": "xuangui_run_probes",
        "description": "Run the red-team probe suite against this service's key (tamper / encoding tricks / nesting / anchor swap / expiry). Healthy only if all are rejected.",
        "inputSchema": {
            "type": "object",
            "properties": {"anchor": {"type": "string", "description": "Expected anchor (optional)"}},
        },
    },
    {
        "name": "xuangui_health_report",
        "description": "Generate a health report: probe statistics + evidence-boundary statement.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "xuangui_make_receipt",
        "description": "Issue a receipt (demo/testing): payload + HMAC + optional anchor.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "payload": {"type": "object", "description": "Business payload"},
                "anchor": {"type": "string", "description": "External anchor (optional)"},
            },
            "required": ["payload"],
        },
    },
]

DEMO_KEY = bytes.fromhex("00" * 32)  # Demo key: used only when AXIOM_KEY is not configured


def get_key() -> tuple[bytes, bool]:
    raw = os.environ.get("AXIOM_KEY", "")
    if raw:
        try:
            return bytes.fromhex(raw), True
        except ValueError:
            pass
    return DEMO_KEY, False


# ---------- Tool implementations ----------

def tool_verify_receipt(args: dict) -> dict:
    key, _ = get_key()
    result = verify_receipt(
        args.get("receipt", {}),
        key,
        expected_anchor=args.get("anchor"),
        freshness_seconds=args.get("freshness_seconds"),
    )
    return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}]}


def tool_run_probes(args: dict) -> dict:
    key, _ = get_key()
    result = run_probes(key, expected_anchor=args.get("anchor"))
    return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}]}


def tool_health_report(args: dict) -> dict:
    key, using_demo = get_key()
    result = health_report(key)
    result["key_source"] = "environment variable AXIOM_KEY" if using_demo else "built-in demo key (configure AXIOM_KEY soon)"
    return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}]}


def tool_adjudicate(args: dict) -> dict:
    result = adjudicate(args.get("seed", {}))
    return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}]}


def tool_bench_adjudicate(args: dict) -> dict:
    result = bench_adjudicate(
        args.get("seed", {}),
        threads=int(args.get("threads", 8)),
        rounds=int(args.get("rounds", 100)),
    )
    return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}]}


def tool_make_receipt(args: dict) -> dict:
    key, _ = get_key()
    receipt = make_receipt(args.get("payload", {}), key, anchor=args.get("anchor"))
    return {"content": [{"type": "text", "text": json.dumps(receipt, ensure_ascii=False)}]}


HANDLERS = {
    "xuangui_adjudicate": tool_adjudicate,
    "xuangui_bench_adjudicate": tool_bench_adjudicate,
    "xuangui_verify_receipt": tool_verify_receipt,
    "xuangui_run_probes": tool_run_probes,
    "xuangui_health_report": tool_health_report,
    "xuangui_make_receipt": tool_make_receipt,
}

# ---------- JSON-RPC / MCP protocol layer ----------

def handle_request(req: dict) -> dict | None:
    """Handle a single JSON-RPC request. Returns the response (None for notifications)."""
    method = req.get("method")
    req_id = req.get("id")

    def reply(result=None, error=None):
        if req_id is None:
            return None
        resp = {"jsonrpc": "2.0", "id": req_id}
        if error is not None:
            resp["error"] = error
        else:
            resp["result"] = result
        return resp

    if method == "initialize":
        return reply({"protocolVersion": "2024-11-05",
                      "capabilities": {"tools": {}},
                      "serverInfo": SERVER_INFO})
    if method in ("notifications/initialized", "initialized"):
        return None  # notification, no reply
    if method == "tools/list":
        return reply({"tools": TOOLS})
    if method == "tools/call":
        params = req.get("params", {})
        name = params.get("name")
        handler = HANDLERS.get(name)
        if handler is None:
            return reply(error={"code": -32602, "message": f"unknown tool: {name}"})
        return reply({"content": handler(params.get("arguments", {}))["content"],
                      "isError": False})
    return reply(error={"code": -32601, "message": f"unknown method: {method}"})


def serve(stdin=None, stdout=None) -> int:
    """Main loop: read JSON lines, write responses. Returns the number of requests handled."""
    fin = stdin if stdin is not None else sys.stdin
    fout = stdout if stdout is not None else sys.stdout
    count = 0
    for line in fin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            fout.write(json.dumps({"jsonrpc": "2.0", "id": None,
                                   "error": {"code": -32700, "message": "parse error"}},
                                  ensure_ascii=False) + "\n")
            fout.flush()
            continue
        resp = handle_request(req)
        count += 1
        if resp is not None:
            fout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            fout.flush()
    return count


def cli() -> int:
    return serve()


if __name__ == "__main__":
    raise SystemExit(cli())
