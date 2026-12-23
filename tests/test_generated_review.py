"""Rules for the generated tools that read secrets or change data: withheld fields, one send, unknown results, paging, notes."""
import json

import httpx
import pytest

from unitrends_mcp.api_client import GeneratedClient, UnitrendsClient, UnitrendsCredentials
from unitrends_mcp.tools import generated as G
from unitrends_mcp.tools import generated_shape
from unitrends_mcp.tools.generated_ops import OPS

BY = {o["name"]: o for o in OPS}
ALL = ("read", "restricted_read", "write", "high_risk")


def _factory():
    return GeneratedClient(UnitrendsClient(UnitrendsCredentials("https://app.example.test", "u", "p")))


def _server(**kw):
    from mcp.server.fastmcp import FastMCP
    app = FastMCP("t")
    G.register(app, _factory, check_grant=lambda n: True, served=ALL, **kw)
    return app


class Upstream:
    """Fake appliance: answers login, records every other request, replies with the configured response."""

    def __init__(self, monkeypatch, make):
        self.calls = []
        self.make = make

        async def send(client, request, **kw):
            await request.aread()
            if request.url.path.endswith("/login"):
                return httpx.Response(200, json={"auth_token": "T"}, request=request)
            self.calls.append(request)
            r = self.make(request)
            if isinstance(r, Exception):
                raise r
            r.request = request
            return r

        async def fast(*a, **k):
            return None

        monkeypatch.setattr(httpx.AsyncClient, "send", send)
        monkeypatch.setattr("asyncio.sleep", fast)


async def _call(app, name, **args):
    res = await app.call_tool(name, args)
    content = res[0] if isinstance(res, tuple) else res
    return json.loads("\n".join(c.text for c in content))


WRITE = "unitrends_put_hostname"
READ = "unitrends_get_alerts"
SECRET_READ = "unitrends_get_credentials"


def test_class_counts():
    cls = [o["cls"] for o in OPS]
    assert cls.count("read") == 163 and cls.count("restricted_read") == 53
    assert cls.count("write") == 15 and cls.count("high_risk") == 193
    assert sum(o["method"] == "DELETE" for o in OPS) == 47


def test_served_is_still_read_only():
    assert G.SERVED == ("read",)


def test_every_tool_says_not_tested_and_sensitive():
    app = _server()
    tools = {t.name: t for t in app._tool_manager.list_tools()}
    assert set(BY) <= set(tools)
    for n, op in BY.items():
        assert "[not yet tested with a live account]" in tools[n].description, n
        assert tools[n].meta["requiresExplicitGrant"] is True
        assert ("[sensitive data]" in tools[n].description) is (op["cls"] == "restricted_read")


def test_default_served_reads_only():
    from mcp.server.fastmcp import FastMCP
    app = FastMCP("t")
    G.register(app, _factory, check_grant=lambda n: True)
    names = {t.name for t in app._tool_manager.list_tools()}
    assert names == {o["name"] for o in OPS if o["cls"] == "read"}


@pytest.mark.asyncio
async def test_secrets_never_returned(monkeypatch):
    body = {"result": [{"id": 1, "username": "bob", "password": "pw1", "Passphrase": "pp", "auth_token": "t",
                        "snmp_community": "public", "chap_password": "c", "ssh_key": "k",
                        "nested": {"secret": "s", "token": "x", "keep": "ok"},
                        "pairs": [{"name": "forum_password", "value": "hunter2"}]}]}
    Upstream(monkeypatch, lambda r: httpx.Response(200, json=body))
    app = _server()
    for name in (SECRET_READ, WRITE, READ):
        args = {"body": {"hostname": "x"}, "confirm": True} if name == WRITE else {}
        text = json.dumps(await _call(app, name, **args))
        for leaked in ("pw1", "pp", '"t"', "public", "hunter2", '"k"', '"s"', '"x"'):
            assert leaked not in text, (name, leaked)
        assert "bob" in text and "ok" in text


@pytest.mark.asyncio
async def test_write_sent_once_and_body_forwarded(monkeypatch):
    up = Upstream(monkeypatch, lambda r: httpx.Response(200, json={"result": [{"code": 0}]}))
    out = await _call(_server(), WRITE, body={"hostname": "h"}, confirm=True)
    assert out == {"result": [{"code": 0}]}
    assert len(up.calls) == 1 and json.loads(up.calls[0].content) == {"hostname": "h"}


@pytest.mark.asyncio
@pytest.mark.parametrize("make", [
    lambda r: httpx.Response(500, json={"message": "boom"}),
    lambda r: httpx.Response(502, text="bad gateway"),
    lambda r: httpx.Response(503, json={}),
    lambda r: httpx.Response(200, content=b""),
    lambda r: httpx.Response(204),
    lambda r: httpx.Response(302, headers={"Location": "https://other.example.test/x"}),
    lambda r: httpx.ReadTimeout("slow"),
    lambda r: httpx.RemoteProtocolError("closed"),
], ids=["500", "502", "503", "empty200", "204", "redirect", "timeout", "disconnect"])
async def test_unknown_result_is_not_retryable_and_sent_once(monkeypatch, make):
    up = Upstream(monkeypatch, make)
    out = await _call(_server(), WRITE, body={"hostname": "h"}, confirm=True)
    err = out["error"]
    assert err["retryable"] is False
    assert "may" in err["message"].lower() and ("check" in err["message"].lower() or "verify" in err["message"].lower())
    assert len(up.calls) == 1  # no retry, no redirect followed


@pytest.mark.asyncio
async def test_rate_limited_write_says_not_carried_out(monkeypatch):
    Upstream(monkeypatch, lambda r: httpx.Response(429, headers={"Retry-After": "1"}, json={}))
    err = (await _call(_server(), WRITE, body={"hostname": "h"}, confirm=True))["error"]
    assert err["retryable"] is True and err["code"] == "rate_limited"
    assert "not carried out" in err["message"].lower()


@pytest.mark.asyncio
async def test_vendor_reason_kept_for_client_errors(monkeypatch):
    Upstream(monkeypatch, lambda r: httpx.Response(400, json={"result": [{"code": 1, "message": "hostname is invalid"}]}))
    err = (await _call(_server(), WRITE, body={"hostname": "h"}, confirm=True))["error"]
    assert err["code"] == "invalid_argument" and "hostname is invalid" in err["message"] and err["retryable"] is False


@pytest.mark.asyncio
async def test_login_failure_is_not_an_unknown_result(monkeypatch):
    async def send(client, request, **kw):
        return httpx.Response(401, json={}, request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    err = (await _call(_server(), WRITE, body={"hostname": "h"}, confirm=True))["error"]
    assert "may" not in err["message"].lower()


@pytest.mark.asyncio
async def test_read_still_retried_and_empty_read_ok(monkeypatch):
    seq = iter([httpx.Response(503, json={}), httpx.Response(200, json={"a": 1})])
    up = Upstream(monkeypatch, lambda r: next(seq))
    assert await _call(_server(), READ) == {"a": 1}
    assert len(up.calls) == 2


@pytest.mark.asyncio
async def test_paging_note_when_cut(monkeypatch):
    rows = [{"id": i, "n": "x"} for i in range(120)]
    Upstream(monkeypatch, lambda r: httpx.Response(200, json={"result": rows}))
    app = _server(shape=generated_shape.shape)
    out = await _call(app, "unitrends_get_backups_files_id", id="1")
    assert "paging" in out and "last" in out["paging"] and "count" in out["paging"]
    out = await _call(app, "unitrends_get_backups_files", bid="1", skip=0, max=50)
    assert "skip" in out["paging"]
    Upstream(monkeypatch, lambda r: httpx.Response(200, json={"result": rows[:5]}))
    assert "paging" not in await _call(app, READ)


@pytest.mark.asyncio
async def test_text_too_long_gets_paging_note(monkeypatch):
    huge = {f"k{i}": "y" * 500 for i in range(200)}
    Upstream(monkeypatch, lambda r: httpx.Response(200, json=huge))
    out = await _call(_server(shape=generated_shape.shape), "unitrends_get_summary_current")
    assert out["truncated"] is True and "paging" in out


def test_filters_cannot_reach_withheld_values():
    """No restricted read takes a parameter that matches on a withheld value."""
    bad = ("password", "passphrase", "secret", "token", "community", "key", "chap")
    for op in OPS:
        if op["cls"] == "restricted_read":
            for p in op["params"]:
                assert not any(b in p["py"].lower() for b in bad), (op["name"], p["py"])
