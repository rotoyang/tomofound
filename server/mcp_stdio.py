"""A small MCP server over stdio, standard library only.

tomofound needs three tools and one prompt. The official SDK brings about 25
transitive packages, a virtualenv and a first-start `pip install` for that —
slow to set up, and a lot of unpinned code for a security tool to run.
"""

from __future__ import annotations

import json
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")


class RpcError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


class StdioServer:
    """`tools`: name -> {"spec": <tools/list entry>, "call": f(progress, **args)}.
    `prompts`: name -> {"spec": <prompts/list entry>, "render": f(args) -> text}."""

    def __init__(self, name, version, instructions, tools, prompts):
        self.info = {"name": name, "version": version}
        self.instructions = instructions
        self.tools = tools
        self.prompts = prompts
        self._lock = threading.Lock()
        self._out = None

    def _send(self, message: dict) -> None:
        data = json.dumps({"jsonrpc": "2.0", **message}, ensure_ascii=False).encode("utf-8", "replace") + b"\n"
        with self._lock:
            try:
                self._out.write(data)
                self._out.flush()
            except (BrokenPipeError, ValueError):
                pass  # client went away

    def _progress(self, params: dict):
        token = (params.get("_meta") or {}).get("progressToken")
        count = 0

        def report(message: str) -> None:
            nonlocal count
            if token is not None:
                count += 1
                self._send({"method": "notifications/progress", "params": {
                    "progressToken": token, "progress": count, "message": message}})
        return report

    def _call_tool(self, params: dict) -> dict:
        tool = self.tools.get(params.get("name"))
        if tool is None:
            raise RpcError(-32602, f"unknown tool: {params.get('name')}; "
                                   f"available: {', '.join(self.tools)}")
        schema = tool["spec"]["inputSchema"]
        given = params.get("arguments") or {}
        args = {k: v for k, v in given.items() if k in schema["properties"] and v is not None}
        missing = [k for k in schema.get("required", []) if k not in args]
        try:
            if missing:
                raise ValueError(f"missing argument: {', '.join(missing)}")
            result = tool["call"](self._progress(params), **args)
        except Exception as e:  # noqa: BLE001 — the model should see it, the server should live
            result = {"error": f"{type(e).__name__}: {e}"}
        return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
                "isError": "error" in result}

    def dispatch(self, method: str, params: dict) -> dict:
        if method == "initialize":
            wanted = params.get("protocolVersion")
            return {
                "protocolVersion": wanted if wanted in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
                "capabilities": {"tools": {}, "prompts": {}},
                "serverInfo": self.info,
                "instructions": self.instructions,
            }
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": [t["spec"] for t in self.tools.values()]}
        if method == "tools/call":
            return self._call_tool(params)
        if method == "prompts/list":
            return {"prompts": [p["spec"] for p in self.prompts.values()]}
        if method == "prompts/get":
            prompt = self.prompts.get(params.get("name"))
            if prompt is None:
                raise RpcError(-32602, f"unknown prompt: {params.get('name')}")
            return {"messages": [{"role": "user", "content": {
                "type": "text", "text": prompt["render"](params.get("arguments") or {})}}]}
        raise RpcError(-32601, f"method not found: {method}")

    def _handle(self, message) -> None:
        if not isinstance(message, dict) or "method" not in message or "id" not in message:
            return  # notification, or a reply to a request we never make
        reply = {"id": message["id"]}
        try:
            params = message.get("params")
            reply["result"] = self.dispatch(message["method"], params if isinstance(params, dict) else {})
        except RpcError as e:
            reply["error"] = {"code": e.code, "message": str(e)}
        except Exception as e:  # noqa: BLE001
            reply["error"] = {"code": -32603, "message": f"{type(e).__name__}: {e}"}
        self._send(reply)

    def serve(self, stdin=None, stdout=None) -> None:
        """Answer requests until stdin closes."""
        stdin = stdin or sys.stdin.buffer
        self._out = stdout or sys.stdout.buffer
        # stdout carries the protocol; a stray print must not corrupt it.
        sys.stdout = sys.stderr
        # Tool calls run on threads so ping and tools/list stay responsive.
        pool = ThreadPoolExecutor(max_workers=4)
        for line in stdin:
            if not line.strip():
                continue
            try:
                message = json.loads(line)
            except ValueError:
                self._send({"id": None, "error": {"code": -32700, "message": "parse error"}})
                continue
            for m in message if isinstance(message, list) else [message]:
                if isinstance(m, dict) and m.get("method") == "tools/call":
                    pool.submit(self._handle, m)
                else:
                    self._handle(m)
        pool.shutdown(wait=True)
