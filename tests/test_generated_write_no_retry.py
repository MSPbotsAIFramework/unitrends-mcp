"""A generated write is sent exactly once on 5xx; a GET is retried."""
import httpx
import pytest

from unitrends_mcp.api_client import GeneratedClient, UnitrendsClient, UnitrendsCredentials, UnitrendsError


def _client(monkeypatch, status, calls):
    async def send(self, request, **kw):
        if request.url.path.endswith("/login"):
            return httpx.Response(200, json={"auth_token": "T"}, request=request)
        calls.append(request)
        return httpx.Response(status, json={"e": 1}, request=request)

    async def _fast(*a, **k):
        return None

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    monkeypatch.setattr("asyncio.sleep", _fast)
    return GeneratedClient(UnitrendsClient(UnitrendsCredentials("https://app.example.test", "u", "p")))


@pytest.mark.parametrize("status", [500, 503])
@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE"])
async def test_write_not_retried(monkeypatch, status, method):
    calls = []
    gc = _client(monkeypatch, status, calls)
    with pytest.raises(UnitrendsError):
        await gc.request(method, "/api/storage/1", json_body={"a": 1} if method != "DELETE" else None)
    assert len(calls) == 1


async def test_get_is_retried(monkeypatch):
    calls = []
    gc = _client(monkeypatch, 503, calls)
    with pytest.raises(UnitrendsError):
        await gc.request("GET", "/api/alerts")
    assert len(calls) == 3
