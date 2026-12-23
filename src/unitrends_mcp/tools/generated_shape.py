"""Paging text for generated Unitrends list tools: how to get the rest when an answer is cut."""
import json
from typing import Any

from . import generated as G


def _hint(op: dict) -> str:
    names = {p["py"] for p in op["params"]}
    if {"skip", "max"} <= names:
        return "Repeat the call with skip set to the number of rows already seen, and max for the page size."
    if {"last", "count"} <= names:
        return "Repeat the call with count for the page size and last set to the last item already seen."
    if "count" in names or "max_items" in names:
        return "Repeat the call with a smaller count or max_items, or narrow it with days, severity or the other filters."
    if names & {"start_date", "end_date", "days", "start_day", "end_day", "start_backup_date", "end_backup_date"}:
        return "Narrow it with a shorter date range or days."
    return "Narrow it with the filters this tool offers."


def _long(o: Any) -> bool:
    if isinstance(o, list):
        return len(o) > G.MAX_ITEMS or any(_long(v) for v in o)
    if isinstance(o, dict):
        return any(_long(v) for v in o.values())
    return False


def shape(op: dict, kw: dict, data: Any) -> str | None:
    if op["method"] != "GET" or not isinstance(data, (dict, list)):
        return None
    out = json.loads(G.render(data, strict=op["name"] not in G.SECRET_TOOLS))
    cut = (isinstance(out, dict) and out.get("truncated") is True and "partial" in out) or _long(data)
    if not cut:
        return None
    note = "This answer was cut to fit, so it is not the complete list. " + _hint(op)
    if isinstance(out, dict):
        out["paging"] = note
    else:
        out = {"items": out, "paging": note}
    return json.dumps(out, ensure_ascii=False, separators=(",", ":"))
