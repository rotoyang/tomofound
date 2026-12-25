"""A small MCP server over stdio, standard library only.

tomofound needs three tools and one prompt. The official SDK brings about 25
transitive packages, a virtualenv and a first-start `pip install` for that —
slow to set up, and a lot of unpinned code for a security tool to run.

It speaks both kinds of MCP. Since 2026-07-28 every request says in `_meta`
which version it uses and stands on its own; earlier versions agree on one with
`initialize`. A request is answered in the kind it was asked in, so old and new
clients both work.
"""

from __future__ import annotations

import json
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")  # with `initialize`
MODERN_VERSIONS = ("2026-07-28",)  # stated in every request

_META = "io.modelcontextprotocol/"
_CACHEABLE = {"server/discover", "tools/list", "prompts/list"}
_CACHE = {"ttlMs": 3_600_000, "cacheScope": "public"}  # they change only when tomofound is updated


def _params(message: dict) -> dict:
    params = message.get("params")
    return params if isinstance(params, dict) else {}


def _meta(params: dict) -> dict:
    meta = params.get("_meta")
    return meta if isinstance(meta, dict) else {}


class RpcError(Exception):
    def __init__(self, code: int, message: str, data=None):
        super().__init__(message)
        self.error = {"code": code, "message": message, **({"data": data} if data else {})}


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
        self._running = {}  # request id, as JSON -> set once the client cancels it
        self._listening = []  # ids of open subscriptions/listen requests

    def _send(self, message: dict) -> None:
        data = json.dumps({"jsonrpc": "2.0", **message}, ensure_ascii=False).encode("utf-8", "replace") + b"\n"
        with self._lock:
            try:
                self._out.write(data)
                self._out.flush()
            except (BrokenPipeError, ValueError):
                pass  # client went away

    def _progress(self, params: dict, cancelled: threading.Event):
        """The function a tool reports progress with; its `cancelled()` says
        whether anyone still wants the result."""
        token = _meta(params).get("progressToken")
        count = 0

        def report(message: str) -> None:
            nonlocal count
            if token is not None and not cancelled.is_set():
                count += 1
                self._send({"method": "notifications/progress", "params": {
                    "progressToken": token, "progress": count, "message": message}})
        report.cancelled = cancelled.is_set
        return report

    def _call_tool(self, params: dict, cancelled: threading.Event) -> dict:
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
            result = tool["call"](self._progress(params, cancelled), **args)
        except Exception as e:  # noqa: BLE001 — the model should see it, the server should live
            result = {"error": f"{type(e).__name__}: {e}"}
        return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
                "isError": "error" in result}

    def _capabilities(self) -> dict:
        return {"capabilities": {"tools": {}, "prompts": {}}, "instructions": self.instructions}

    def _modern(self, method: str, params: dict, cancelled: threading.Event) -> dict:
        """A request that states its own version (2026-07-28 and later)."""
        meta = _meta(params)
        wanted = meta.get(_META + "protocolVersion")
        if not isinstance(wanted, str) or not isinstance(meta.get(_META + "clientCapabilities"), dict):
            raise RpcError(-32602, f"_meta needs {_META}protocolVersion and {_META}clientCapabilities")
        if wanted not in MODERN_VERSIONS:
            raise RpcError(-32022, "Unsupported protocol version",
                           {"supported": list(MODERN_VERSIONS), "requested": wanted})
        if method == "server/discover":
            result = {"supportedVersions": list(MODERN_VERSIONS), **self._capabilities()}
        elif method == "subscriptions/listen":
            result = {}
        elif method in ("initialize", "ping"):
            raise RpcError(-32601, f"{method} does not exist in {wanted}")
        else:
            result = self.dispatch(method, params, cancelled)
        if method in _CACHEABLE:
            result.update(_CACHE)
        return {"resultType": "complete", **result, "_meta": {_META + "serverInfo": self.info}}

    def dispatch(self, method: str, params: dict, cancelled: threading.Event) -> dict:
        if method == "initialize":
            wanted = params.get("protocolVersion")
            return {
                "protocolVersion": wanted if wanted in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
                "serverInfo": self.info,
                **self._capabilities(),
            }
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": [t["spec"] for t in self.tools.values()]}
        if method == "tools/call":
            return self._call_tool(params, cancelled)
        if method == "prompts/list":
            return {"prompts": [p["spec"] for p in self.prompts.values()]}
        if method == "prompts/get":
            prompt = self.prompts.get(params.get("name"))
            if prompt is None:
                raise RpcError(-32602, f"unknown prompt: {params.get('name')}")
            return {"messages": [{"role": "user", "content": {
                "type": "text", "text": prompt["render"](params.get("arguments") or {})}}]}
        raise RpcError(-32601, f"method not found: {method}")

    def _handle(self, message: dict, cancelled: threading.Event) -> None:
        reply = {"id": message["id"]}
        try:
            method, params = message["method"], _params(message)
            if cancelled.is_set():
                return
            if method == "server/discover" or any(
                    _META + k in _meta(params) for k in ("protocolVersion", "clientCapabilities")):
                reply["result"] = self._modern(method, params, cancelled)
                if method == "subscriptions/listen":
                    # Our lists never change while we run, so there is nothing to
                    # subscribe to: say so, and answer when the server ends.
                    self._send({"method": "notifications/subscriptions/acknowledged", "params": {
                        "_meta": {_META + "subscriptionId": message["id"]}, "notifications": {}}})
                    self._listening.append(message["id"])
                    return
            else:
                reply["result"] = self.dispatch(method, params, cancelled)
        except RpcError as e:
            reply["error"] = e.error
        except Exception as e:  # noqa: BLE001
            reply["error"] = {"code": -32603, "message": f"{type(e).__name__}: {e}"}
        finally:
            if self._running.get(key := json.dumps(message["id"])) is cancelled:
                del self._running[key]
        if not cancelled.is_set():  # nothing may be sent for a cancelled request
            self._send(reply)

    def _receive(self, message, pool) -> None:
        if not isinstance(message, dict) or "method" not in message:
            return  # a reply to a request we never make
        if message["method"] == "notifications/cancelled":
            if running := self._running.get(json.dumps(_params(message).get("requestId"))):
                running.set()
            self._listening = [i for i in self._listening if i != _params(message).get("requestId")]
        if "id" not in message:
            return
        cancelled = threading.Event()
        # Tool calls run on threads so that cancelling and tools/list stay responsive.
        if message["method"] == "tools/call":
            self._running[json.dumps(message["id"])] = cancelled
            pool.submit(self._handle, message, cancelled)
        else:
            self._handle(message, cancelled)

    def serve(self, stdin=None, stdout=None) -> None:
        """Answer requests until stdin closes."""
        stdin = stdin or sys.stdin.buffer
        self._out = stdout or sys.stdout.buffer
        # stdout carries the protocol; a stray print must not corrupt it.
        sys.stdout = sys.stderr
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
                self._receive(m, pool)
        pool.shutdown(wait=True)
        for n in self._listening:
            self._send({"id": n, "result": {"resultType": "complete", "_meta": {_META + "subscriptionId": n}}})
