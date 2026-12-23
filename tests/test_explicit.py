# Copyright 2026 MSPbots.ai
# SPDX-License-Identifier: Apache-2.0
"""Generated tools ship switched off: listed and run only for requests that carry the explicit header.

Everything is offline: httpx.AsyncClient.send is replaced, nothing reaches the vendor.
"""
import json

import httpx
import pytest
from starlette.testclient import TestClient

from unitrends_mcp import __main__ as entry
from unitrends_mcp.__main__ import build_http_app
from unitrends_mcp.server import create_mcp_server
from unitrends_mcp.tools import explicit
from unitrends_mcp.tools.generated_ops import OPS

OPEN = {explicit.HEADER: "1"}
CREDS = {"X-Unitrends-Base-URL": "https://app.example.test", "X-Unitrends-Username": "u", "X-Unitrends-Password": "p"}
OK_BODY = {"data": []}

def _is_login(request):
    return request.url.path == "/api/login"


def _body(request):
    if _is_login(request):
        return {"auth_token": "T"}
    return OK_BODY


def _result(response):
    if response.headers["content-type"].startswith("text/event-stream"):  # the transport answers as one SSE message
        data = [line[6:] for line in response.text.splitlines() if line.startswith("data: ")]
        return json.loads(data[-1])["result"]
    return response.json()["result"]


def _server(**kw):
    return create_mcp_server(**kw)


@pytest.fixture
def rpc(monkeypatch):
    sent = []

    async def send(client, request, **kw):
        sent.append(request)
        return httpx.Response(200, json=_body(request), request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    with TestClient(build_http_app(_server(check_grant=explicit.opened))) as client:

        def call(method, params=None, headers=None):
            r = client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
                headers={"Accept": "application/json, text/event-stream", **CREDS, **(headers or {})},
            )
            assert r.status_code == 200, r.text
            return _result(r)

        call.sent = sent
        yield call


@pytest.fixture
def before(monkeypatch):
    """The same server as it was before the switch: built without check_grant."""

    async def send(client, request, **kw):
        return httpx.Response(200, json=_body(request), request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    with TestClient(build_http_app(_server())) as client:
        r = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            headers={"Accept": "application/json, text/event-stream", **CREDS},
        )
        assert r.status_code == 200, r.text
        yield {t["name"]: t for t in _result(r)["tools"]}


def tools(result):
    return {t["name"]: t for t in result["tools"]}


def _served(cls):
    return [op["name"] for op in OPS if op["cls"] == cls]


def _args(op):
    vals = {"string": "v1", "integer": 7, "number": 1.5, "boolean": True, "object": {}}
    args = {p["py"]: ([vals.get(p["item"], "v1")] if p["type"] == "array" else p["enum"][0] if p.get("enum") else vals.get(p["type"], "v1"))
            for p in op["params"] if p["req"]}
    if op.get("body") and op["body"].get("req"):
        args["body"] = {}
    return args


def _vendor_requests(rpc):
    return [r for r in rpc.sent if not _is_login(r)]


def test_listed_only_with_the_header(rpc, before):
    plain = tools(rpc("tools/list"))
    opened = tools(rpc("tools/list", headers=OPEN))
    assert plain == before  # without the header: exactly the tools there were before, listed identically
    new = set(opened) - set(plain)
    assert new == {o["name"] for o in OPS} and new
    assert all(opened[n]["_meta"][explicit.MARK] is True for n in new)
    assert {n: opened[n] for n in plain} == plain
    assert set(tools(rpc("tools/list"))) == set(plain)


def test_a_new_tool_is_refused_without_the_header(rpc):
    op = next(o for o in OPS if o["cls"] == "read")
    refused = rpc("tools/call", {"name": op["name"], "arguments": _args(op)})
    assert refused["isError"] and "Unknown tool" in refused["content"][0]["text"]
    assert not rpc.sent  # nothing went to the vendor


def test_a_new_tool_runs_with_the_header(rpc):
    op = next(o for o in OPS if o["cls"] == "read")
    result = rpc("tools/call", {"name": op["name"], "arguments": _args(op)}, OPEN)
    assert not result.get("isError"), result
    assert len(_vendor_requests(rpc)) == 1


@pytest.mark.parametrize("cls", ["read", "restricted_read", "write", "high_risk"])
def test_every_class_is_listed_with_the_header_only(rpc, cls):
    names = set(_served(cls))
    assert names
    assert not names & set(tools(rpc("tools/list")))
    opened = tools(rpc("tools/list", headers=OPEN))
    assert names <= set(opened)
    assert all("confirm" not in opened[n]["inputSchema"].get("properties", {}) for n in names)
    for name in sorted(names)[:3]:
        assert rpc("tools/call", {"name": name, "arguments": {}})["isError"]  # no header: unknown tool
    assert not rpc.sent


def test_production_entry_passes_the_gate(monkeypatch):
    seen = {}

    def fake(settings, check_grant=None):
        seen["check_grant"] = check_grant
        return object()

    monkeypatch.setattr(entry, "create_mcp_server", fake)
    monkeypatch.setattr(entry, "build_http_app", lambda mcp: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)

    entry.main()
    assert seen["check_grant"] is explicit.opened
