"""Находит инструменты: tools/<тема>/<инструмент>/tool.yaml. Код агента для нового инструмента менять не нужно."""
import os
import yaml
from common.runner import ROOT

INPUTS = {"domain", "ip", "url", "hash", "text", "host", "cve"}

def load(root=ROOT / "tools"):
    tools = {}
    for path in sorted(root.glob("*/*/tool.yaml")):
        spec = yaml.safe_load(path.read_text(encoding="utf-8"))
        for f in spec["functions"]:
            if f["input"] not in INPUTS or f["name"] in tools:
                raise ValueError(f"{path}: неверный input или повтор имени {f['name']}")
            tools[f["name"]] = {"args": [], "full_check": False, "found_ips": 0, "query_needs": [], "timeout": 60,
                                "modes": [], "mode_default": None, **f, "key": spec.get("key"),
                                "topic": path.parts[-3], "folder": "/".join(path.parts[-3:-1])}
            if f.get("modes") and not tools[f["name"]]["mode_default"]:
                tools[f["name"]]["mode_default"] = f["modes"][0]["name"]
    return tools

TOOLS = load()

def enabled():
    return {n: t for n, t in TOOLS.items() if not t["key"] or os.getenv(t["key"])}

def schemas():
    out = []
    for n, t in enabled().items():
        props = {t["input"]: {"type": "string"}}
        if t["modes"]:
            props["mode"] = {"type": "string", "enum": [m["name"] for m in t["modes"]],
                             "description": "режим: " + "; ".join(f"{m['name']} — {m['description']}" for m in t["modes"])}
        out.append({"type": "function", "function": {"name": n, "description": t["description"],
                    "parameters": {"type": "object", "properties": props, "required": [t["input"]]}}})
    return out
