"""Запускает инструмент отдельным процессом. Ошибка возвращается как {"error": ...}."""
import json, os, subprocess, sys
from pathlib import Path
from common.compact import compact

ROOT = Path(__file__).resolve().parent.parent

def run(tool, *args, timeout=60):
    try:
        p = subprocess.run([sys.executable, str(ROOT / "tools" / tool / "tool.py"), *args],
                           capture_output=True, text=True, encoding="utf-8", timeout=timeout, cwd=ROOT,
                           env={**os.environ, "PYTHONPATH": str(ROOT), "PYTHONIOENCODING": "utf-8"})
    except subprocess.TimeoutExpired:
        return {"error": f"{tool}: превышено время ожидания"}
    if p.returncode:
        error = (p.stderr.strip().splitlines() or ["неизвестная ошибка"])[-1][:300]
        if tool.split("/")[-1].startswith("rdap") and "HTTPError 404" in error:
            error = "запись не найдена в RDAP (HTTP 404)"
        return {"error": error}
    try:
        return compact(tool.split("/")[-1], json.loads(p.stdout))
    except ValueError:
        return {"error": f"{tool}: ответ не JSON"}
