"""Registrar for spec-generated tools (see generated_ops.py).

Every generated tool (reads included) is shipped switched off: it carries
_meta.requiresExplicitGrant=true and is listed and run only for requests that ask for it
(explicit.py). Without a check_grant callable none is registered at all.
Write and high_risk tools additionally need confirm=true. Responses are trimmed.
"""
import inspect
import json
import re
from typing import Annotated, Any, Literal
from urllib.parse import quote, unquote

import httpx
from mcp.types import ToolAnnotations
from pydantic import Field

from . import explicit
from . import generated_ops as _gops
from .generated_ops import OPS

# optional vendor-wide extra parameter on every tool, e.g. {"name": "organization_id", "kwarg": "organization_id", "desc": "..."};
# passed to client.request(<kwarg>=value) when set.
EXTRA_PARAM = getattr(_gops, "EXTRA_PARAM", None)
# optional: response keys never returned (exact names, and a pattern that also covers the value of a {name, value} pair,
# the way custom fields come back), and the tools no live account has called yet (True for all, or a set of names)
DROP_FIELDS = frozenset(k.lower() for k in getattr(_gops, "DROP_FIELDS", ()))
DROP_PATTERN = re.compile(getattr(_gops, "DROP_PATTERN", None) or r"(?!)", re.IGNORECASE)
_PAIR_NAMES = ("name", "label", "fieldname", "field_name")
_PAIR_VALUES = frozenset(("value", "display", "old_value", "new_value"))
UNTESTED = getattr(_gops, "UNTESTED", False)
# optional: kinds of JSON:API records never returned (singular, lower case), however the call brought them along
DROP_TYPES = frozenset(getattr(_gops, "DROP_TYPES", ()))

# Classes that are registered at all. The header that opens gated tools can be set by any caller (explicit.py), so it is
# no protection for tools that change data or return secrets: those stay out until something stronger decides (T-725).
SERVED = ("read",)

MAX_CHARS = 24000
MAX_ITEMS = 50
MAX_STR = 600
_PY = {"string": str, "integer": int, "number": float, "boolean": bool, "object": dict[str, Any]}


def error_envelope(code: str, message: str, retryable: bool = False, status: int | None = None) -> str:
    err = {"code": code, "message": message[:400], "retryable": retryable}
    if status is not None:
        err["http_status"] = status
    return json.dumps({"error": err}, ensure_ascii=False)


_FREE_TEXT = re.compile(r"^(name|title|description|notes?|content|body|summary|subject|label|text|value|display)$|^(?!.*(type|kind|class|category|resource|asset|item)).*name$")
_COUNT = re.compile(r"count|total", re.IGNORECASE)
_KIND_KEYS = frozenset(("kind", "field_kind", "field_type", "fieldtype"))


def _norm(v: str) -> str:
    return re.sub(r"[\s_-]+", "", re.split(r"::|/", v.strip().rstrip("/"))[-1]).lower()


def _is_kind(v: Any) -> bool:
    """True when a value names a withheld kind: any case, singular or plural, spaces, hyphens or underscores."""
    n = _norm(v) if isinstance(v, str) else ""
    return bool(n) and n.removesuffix("s") in DROP_TYPES


def _held(o: Any, refs: frozenset = frozenset()) -> bool:
    """A record of a withheld kind (whatever key says so), or a link that names one."""
    if not DROP_TYPES or not isinstance(o, dict):
        return False
    attrs = o.get("attributes")
    if _norm(str(o.get("type") or "")).removesuffix("s") == "flexibleassetfield":  # a field definition, not an entry
        return False
    rels = o.get("relationships") if _norm(str(o.get("type") or "")).startswith("relateditem") else None
    for rel in rels.values() if isinstance(rels, dict) else ():
        t = rel.get("data") if isinstance(rel, dict) else None
        if isinstance(t, dict) and _is_kind(t.get("type")):
            return True
    if refs and "attributes" not in o and (str(o.get("type")).lower(), str(o.get("id"))) in refs:
        return True
    for d in (o, attrs):
        if isinstance(d, dict):
            for k, v in d.items():
                if _FREE_TEXT.match(re.sub(r"[\s-]+", "_", str(k)).lower()):
                    continue
                if _is_kind(v) or (isinstance(v, list) and any(_is_kind(x) for x in v)):
                    return True
                if isinstance(v, dict) and k != "attributes" and any(_is_kind(x) for x in v.values()):
                    return True
    return False


def _refs(o: Any, out: set) -> set:
    """(type, id) of every record of a withheld kind found anywhere, so references to it can go as well."""
    if isinstance(o, dict):
        if _held(o) and o.get("id") is not None and isinstance(o.get("type"), str):
            out.add((o["type"].lower(), str(o["id"])))
        for v in o.values():
            _refs(v, out)
    elif isinstance(o, list):
        for v in o:
            _refs(v, out)
    return out


# Custom asset fields come back as {name: value} without the field type, so a secret is recognised by its name.
_SECRET_WORDS = frozenset(("pw", "pwd", "pass", "passwd", "passcode", "passphrase", "pin", "psk", "secret", "secrets", "token",
                           "credential", "credentials", "cred", "creds", "otp", "totp", "mfa"))
_KEY_PREFIX = frozenset(("ssh", "access", "wifi", "wpa", "wep", "wlan", "api", "private", "secret", "auth", "vpn", "license", "licence",
                         "master", "shared", "signing", "recovery", "encryption", "security", "session", "activation", "product", "bitlocker"))
_NOT_SECRET_KEY = frozenset(("primary", "foreign", "sort", "hot", "short", "shortcut", "partition", "composite", "natural"))
_COMPACT = re.compile(r"(pw|pwd|passwd|psk)$|^(admin|user|device|sim|card|door|alarm|root)pin$|^(" + "|".join(sorted(_KEY_PREFIX)) + r")key$|snmpcommunity|passkey$|communitystring")


def _secret_name(key: str) -> bool:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", key)
    words = [w for w in re.split(r"[^a-z0-9]+", spaced.lower()) if w]
    if any(w in _SECRET_WORDS and not (w == "pin" and words[-1] in ("location", "count", "locations")) for w in words):
        return True
    if "community" in words and ("snmp" in words or len(words) == 1):
        return True
    if any(a in _KEY_PREFIX and b in ("key", "keys") for a, b in zip(words, words[1:])):
        return True
    if words and words[-1] in ("key", "keys") and (len(words) == 1 or not set(words[:-1]) & _NOT_SECRET_KEY):
        return True
    if words and words[-1] in ("file", "pair") and "key" in words[:-1] or words[:1] in (["keyfile"], ["keypair"]):
        return True
    if "combination" in words or "bearer" in words or ("snmp" in words and any(w.startswith(("v3", "auth", "priv")) or w in ("auth", "priv") for w in words)):
        return True
    if words and words[-1] in ("code", "codes") and set(words[:-1]) & {"security", "door", "alarm", "lockbox", "safe", "gate", "entry", "access", "unlock"}:
        return True
    if words and words[-1] in ("code", "codes") and words[0] in ("recovery", "backup", "2fa", "pairing", "unlock", "puk"):
        return True
    if "puk" in words or "community" in words and words[-1] in ("string", "name"):
        return True
    return len(words) == 1 and bool(_COMPACT.search(words[0]))


def slim(o: Any, depth: int = 0, refs: frozenset = frozenset(), traits: bool = False) -> Any:
    """Drop DROP_FIELDS and empty values, cap long strings and lists so responses stay small."""
    if _held(o, refs):
        return None
    if isinstance(o, dict):
        out = {}
        lost = "data" in o and (_held(o["data"], refs) or (isinstance(o["data"], list) and any(_held(x, refs) for x in o["data"])))
        hide = any(str(k).lower() in _PAIR_NAMES and isinstance(v, str)
                   and (DROP_PATTERN.search(re.sub(r"[\s-]+", "_", v.strip())) or (traits and _secret_name(v)))
                   for k, v in o.items())
        hide = hide or any(str(k).lower().replace("-", "_") in _KIND_KEYS and _is_kind_password(v) for k, v in o.items())
        for k, v in o.items():
            key = str(k).lower()
            if key in DROP_FIELDS or DROP_PATTERN.search(key) or (hide and key in _PAIR_VALUES) or (traits and _secret_name(str(k))):
                continue
            if lost and key == "meta" and isinstance(v, dict):
                v = {m: n for m, n in v.items() if not _COUNT.search(str(m))}  # a count would still tell what was there
            v = slim(v, depth + 1, refs, traits or key == "traits")
            if v is None or v == "" or v == [] or v == {}:
                continue
            out[k] = v
        return out
    if isinstance(o, list):
        o = [v for v in o if not _held(v, refs)]
        items = [slim(v, depth + 1, refs, traits) for v in o[:MAX_ITEMS]]
        if len(o) > MAX_ITEMS:
            items.append({"_truncated": f"{len(o) - MAX_ITEMS} more items omitted"})
        return items
    if isinstance(o, str) and len(o) > MAX_STR:
        return o[:MAX_STR] + "…"
    return o


def _is_kind_password(v: Any) -> bool:
    return isinstance(v, str) and _norm(v).removesuffix("s") == "password"


def _deep(prefix: str, v: Any, out: dict) -> None:
    """deepObject style: {"page": {"number": 2}} -> page[number]=2 (nested dicts recurse, lists repeat as key[]=...)."""
    if isinstance(v, dict):
        for k, x in v.items():
            if x is not None:
                _deep(f"{prefix}[{k}]", x, out)
    elif isinstance(v, bool):
        out[prefix] = "true" if v else "false"
    elif isinstance(v, (list, tuple)):
        out[prefix + "[]"] = [str(x) for x in v]
    else:
        out[prefix] = v


def render(data: Any) -> str:
    text = json.dumps(slim(data, refs=frozenset(_refs(data, set()))), ensure_ascii=False, separators=(",", ":"))
    if len(text) > MAX_CHARS:
        text = json.dumps({"truncated": True, "partial": text[:MAX_CHARS]}, ensure_ascii=False)
    return text


def _ann(op):
    cls, m = op["cls"], op["method"]
    if cls in ("read", "restricted_read"):
        return ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)
    return ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=m in ("DELETE", "PUT", "PATCH") or cls == "high_risk",
        idempotentHint=m in ("PUT", "DELETE"),
        openWorldHint=True,
    )


def _ptype(p):
    t = p["type"]
    if t == "array":
        if p.get("enum"):
            return list[Literal[tuple(p["enum"])]]
        return list[_PY.get(p["item"] or "string", str)]
    if p.get("enum") and t == "string":
        return Literal[tuple(p["enum"])]
    if p.get("enum") and t == "integer":
        return Literal[tuple(p["enum"])]
    return _PY.get(t, str)


def _build_fn(op, client_factory, check_grant, guard=None, shape=None):
    gated = True  # every generated tool is off by default (lead supplement 2026-12-22 11:45), reads included
    confirm_needed = op["cls"] in ("write", "high_risk")
    # writes (incl. GET-typed writes) are never marked retryable; a read may use POST (a query with a JSON body)
    is_write = confirm_needed or (op["method"] != "GET" and op["cls"] not in ("read", "restricted_read"))
    sig = []
    for p in op["params"]:
        desc = p["desc"] or p["wire"]
        if p.get("enum"):
            desc = f"{desc} (one of: {', '.join(map(str, p['enum']))})"
        ann = Annotated[_ptype(p), Field(description=f"[{p['loc']}] {desc}")]
        if p["req"]:
            sig.append(inspect.Parameter(p["py"], inspect.Parameter.KEYWORD_ONLY, annotation=ann))
        else:
            sig.append(inspect.Parameter(p["py"], inspect.Parameter.KEYWORD_ONLY, default=None, annotation=ann | None))
    if EXTRA_PARAM and EXTRA_PARAM["name"] not in {p["py"] for p in op["params"]}:
        sig.append(inspect.Parameter(
            EXTRA_PARAM["name"], inspect.Parameter.KEYWORD_ONLY, default=None,
            annotation=Annotated[str, Field(description=EXTRA_PARAM["desc"])] | None))
    b = op["body"]
    if b:
        bt = {"json": dict[str, Any] | list[Any], "form": dict[str, Any], "multipart": dict[str, Any], "text": str}[b["kind"]]
        ann = Annotated[bt, Field(description=b["desc"] or "Request body")]
        if b["req"]:
            sig.append(inspect.Parameter("body", inspect.Parameter.KEYWORD_ONLY, annotation=ann))
        else:
            sig.append(inspect.Parameter("body", inspect.Parameter.KEYWORD_ONLY, default=None, annotation=ann | None))
    if confirm_needed:
        sig.append(inspect.Parameter(
            "confirm", inspect.Parameter.KEYWORD_ONLY, default=False,
            annotation=Annotated[bool, Field(description="Must be true to execute this change")]))
    sig.sort(key=lambda x: x.default is not inspect.Parameter.empty)

    async def fn(**kw):
        if gated and (check_grant is None or check_grant(op["name"]) is not True):
            return error_envelope("unauthorized", "Explicit grant required")
        if confirm_needed and kw.pop("confirm", False) is not True:
            return error_envelope("invalid_argument", "Explicit confirmation required (confirm=true)")
        client = client_factory()
        if client is None:
            return error_envelope("not_configured", "No credentials configured for this vendor.")
        if guard is not None:  # vendor guardrails (allow-lists, protected targets) run BEFORE any vendor call
            denial = await guard(op, dict(kw), client)
            if denial is not None:
                return denial
        path, query, hdrs = op["path"], {}, {}
        for p in op["params"]:
            v = kw.get(p["py"])
            if v is None or p.get("local"):  # local params steer the client/guard and are never sent on the wire
                continue
            if isinstance(v, float) and v.is_integer():  # "number" params arrive as 5.0; send 5, not 5.0
                v = int(v)
            if p["loc"] == "path":
                s = str(v)
                if p.get("ns"):  # "ID or URL-encoded path": 'group/project' and pre-encoded 'group%2Fproject' are both sent encoded exactly once
                    s = unquote(s) if "%" in s else s
                    if any(seg in ("", ".", "..") for seg in s.split("/")):
                        return error_envelope("invalid_argument", f"Invalid value for {p['wire']}")
                    path = path.replace("{" + p["wire"] + "}", quote(s, safe=""))
                    continue
                if s in ("", ".", "..") or ("/" in s and not p.get("slash")) or (p.get("slash") and any(seg in (".", "..") for seg in s.split("/"))):
                    return error_envelope("invalid_argument", f"Invalid value for {p['wire']}")
                path = path.replace("{" + p["wire"] + "}", quote(s, safe="/" if p.get("slash") else ""))
            elif p["loc"] == "header":
                hdrs[p["wire"]] = str(v)
            else:
                if isinstance(v, bool):
                    v = "true" if v else "false"
                elif isinstance(v, list):
                    v = ["true" if x is True else "false" if x is False else x for x in v]  # array of boolean -> true/false, not True/False
                    if p.get("csv"):
                        v = ",".join(str(x) for x in v)
                if isinstance(v, dict):
                    _deep(p["wire"], v, query)
                    continue
                query[p["wire"]] = v
        body = kw.get("body")
        kwargs: dict[str, Any] = {"params": query or None}
        if hdrs:
            kwargs["headers"] = hdrs
        if EXTRA_PARAM and kw.get(EXTRA_PARAM["name"]) is not None and EXTRA_PARAM["name"] not in {p["py"] for p in op["params"]}:
            kwargs[EXTRA_PARAM["kwarg"]] = kw[EXTRA_PARAM["name"]]
        if op.get("scopes"):
            kwargs["scopes"] = op["scopes"]
        if confirm_needed and op["method"] == "GET":  # GET-typed operation that changes state: client must not retry it
            kwargs["side_effect"] = True
        if guard is not None and op.get("g"):
            kwargs["op"] = op
            kwargs["args"] = dict(kw)
        if b and body is not None:
            if b["kind"] == "json":
                kwargs["json_body"] = body
                if b.get("ct") and b["ct"] != "application/json" and not b["ct"].startswith("text/json"):
                    kwargs["headers"] = {**kwargs.get("headers", {}), "Content-Type": b["ct"]}  # e.g. application/json-patch+json
            elif b["kind"] == "form":
                kwargs["form_body"] = body
            elif b["kind"] == "multipart":
                kwargs["multipart_body"] = body
            else:
                kwargs.update(content=body, content_type=b["ct"])
        try:
            data = await client.request(op["method"], path, **kwargs)
        except httpx.HTTPError:
            return error_envelope("upstream_error", "Network error calling the vendor API.", not is_write)
        except Exception as exc:  # vendor client errors carry status_code
            if getattr(exc, "_code", None) and callable(getattr(exc, "to_envelope", None)):
                return exc.to_envelope()  # vendor error with an explicit, actionable code (e.g. delegation not configured)
            st = getattr(exc, "status_code", None)
            if st is None:  # network error / timeout / any client failure without an HTTP status: envelope, never a bare ToolError
                return error_envelope("upstream_error", "Network error calling the vendor API." + (" Could not confirm the change. Verify before retrying." if is_write else ""), not is_write)
            code = {400: "invalid_argument", 401: "unauthorized", 403: "unauthorized", 404: "not_found",
                    409: "conflict", 422: "invalid_argument", 429: "rate_limited"}.get(st, "upstream_error")
            msg = str(exc)
            refused = getattr(exc, "refused", None)  # the vendor said no, so nothing was changed; the client may know better than the status
            refused = refused if isinstance(refused, bool) else 400 <= st < 500 and st != 408
            if is_write and not refused:
                if "may already have been carried out" not in msg:
                    msg = "Could not confirm the change: it may already have been carried out. Check in the vendor system before retrying."
            again = getattr(exc, "retryable", None)  # the client knows a refusal sent as a 500 from an outage
            again = again if isinstance(again, bool) else st in (0, 429) or st >= 500
            return error_envelope(code, msg, st == 429 or (again and not is_write), st)  # 429: not carried out, so it can be sent again
        if data is None:
            if is_write:
                return json.dumps({"ok": True})
            return json.dumps({"empty": True, "note": "The vendor answered without any content."})
        text = shape(op, kw, data) if shape is not None else None  # vendor-specific paging
        return render(data) if text is None else text

    fn.__signature__ = inspect.Signature(sig, return_annotation=str)
    fn.__annotations__ = {q.name: q.annotation for q in sig} | {"return": str}  # fastmcp>=2 reads annotations, not __signature__
    fn.__name__ = op["name"]
    fn.__doc__ = op["summary"] or op["name"]
    return fn


def _add_tool(mcp, fn, **kw):
    """mcp<2 FastMCP.add_tool(fn, **kw); standalone fastmcp>=2 needs a Tool object."""
    if "name" in inspect.signature(mcp.add_tool).parameters:  # mcp.server.fastmcp; fastmcp 2.x also has _tool_manager but takes a Tool
        mcp.add_tool(fn, **kw)
    else:
        from fastmcp.tools import Tool
        mcp.add_tool(Tool.from_function(fn, **kw))


def register(mcp, client_factory, *, check_grant=None, existing=(), guard=None, shape=None, served=SERVED):
    for op in OPS:
        if op["name"] in existing:
            continue
        if op["cls"] not in served:
            continue
        if check_grant is None:
            continue  # all generated tools (reads too) are only registered behind the grant gate
        if op.get("g") and guard is None:
            continue  # guarded ops are never exposed without their guardrail hook (fail closed)
        gated = True
        meta = {"category": "generated", "tags": ["generated", op["cls"]], "requiresExplicitGrant": gated}
        note = {"read": "", "restricted_read": " [sensitive data]", "write": " [write: needs confirm=true]",
                "high_risk": " [high risk: needs confirm=true]"}[op["cls"]]
        if UNTESTED is True or (UNTESTED and op["name"] in UNTESTED):
            note += " [not yet tested with a live account]"
        _add_tool(
            mcp,
            _build_fn(op, client_factory, check_grant, guard, shape),
            name=op["name"],
            description=(op["summary"] or op["name"]) + f" ({op['method']} {op['path']})" + note,
            annotations=_ann(op),
            meta=meta,
        )
    if check_grant is not None:
        explicit.install(mcp, [op["name"] for op in OPS if op["name"] not in existing and op["cls"] in served])
