"""IDA headless analysis MCP tools.

These tools intentionally use IDA in batch/headless mode.  They do not start a
long-lived IDA process, so the MCP server remains lightweight and deterministic.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import subprocess
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_IDA_PATHS = [
    r"D:\tools\re\IDA9.3\idat.exe",
    r"D:\tools\re\IDA9.0\idat.exe",
    r"D:\tools\re\IDA_Pro_7.7\idat.exe",
]


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _resolve_ida(ida_path: str | None = None) -> str:
    if ida_path:
        p = Path(ida_path)
        if p.exists():
            return str(p)
        raise FileNotFoundError(f"IDA path not found: {ida_path}")
    for candidate in DEFAULT_IDA_PATHS:
        if Path(candidate).exists():
            return candidate
    raise FileNotFoundError("No usable idat.exe found in known locations")


def _load_scan(scan_json: str | None = None) -> dict[str, Any]:
    root = _repo_root()
    p = Path(scan_json) if scan_json else root / "research" / "results" / "ida_slpd_quickscan.json"
    if not p.is_absolute():
        p = root / p
    with p.open("r", encoding="utf-8", errors="replace") as f:
        return json.load(f)


def _find_detail(data: dict[str, Any], name_or_ea: str) -> tuple[str, dict[str, Any]] | None:
    detail = data.get("detail", {})
    if name_or_ea in detail:
        return name_or_ea, detail[name_or_ea]

    q = name_or_ea.strip().lower()
    if q.startswith("0x"):
        try:
            ea = int(q, 16)
        except ValueError:
            ea = None
        if ea is not None:
            for name, item in detail.items():
                if int(item.get("ea", -1)) == ea:
                    return name, item

    matches = [(name, item) for name, item in detail.items() if q in name.lower()]
    if matches:
        matches.sort(key=lambda x: (len(x[0]), x[0]))
        return matches[0]
    return None


def register_ida_tools(server) -> None:
    """Register IDA analysis helpers with the MCP server."""

    @server.tool()
    async def ida_headless_scan(
        binary_path: str = "slpd",
        out_path: str = "research/results/ida_slpd_quickscan.json",
        ida_path: str = "",
        timeout_sec: int = 180,
    ) -> str:
        """用 IDA headless 重新分析 ELF，并输出 JSON 扫描结果。

        Args:
            binary_path: 待分析二进制，默认当前仓库 slpd。
            out_path: 输出 JSON 路径。
            ida_path: idat.exe 路径；为空时自动选 IDA9.3/9.0/7.7。
            timeout_sec: IDA 批处理超时。
        """

        root = _repo_root()
        bin_p = Path(binary_path)
        if not bin_p.is_absolute():
            bin_p = root / bin_p
        out_p = Path(out_path)
        if not out_p.is_absolute():
            out_p = root / out_p
        script_p = root / "research" / "scripts" / "ida_slpd_quickscan.py"
        if not bin_p.exists():
            return f"Error: binary not found: {bin_p}"
        if not script_p.exists():
            return f"Error: IDA script not found: {script_p}"
        out_p.parent.mkdir(parents=True, exist_ok=True)

        try:
            ida = _resolve_ida(ida_path or None)
            env = os.environ.copy()
            env["IDA_SLPD_OUT"] = str(out_p)
            cmd = [ida, "-A", f"-S{script_p}", str(bin_p)]
            proc = await asyncio.to_thread(
                subprocess.run,
                cmd,
                cwd=str(root),
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout_sec,
            )
            ok = out_p.exists()
            summary = {
                "cmd": cmd,
                "returncode": proc.returncode,
                "output": str(out_p) if ok else None,
                "stdout_tail": proc.stdout[-2000:],
                "stderr_tail": proc.stderr[-2000:],
            }
            if ok:
                try:
                    data = _load_scan(str(out_p))
                    summary["func_count"] = data.get("func_count")
                    summary["interesting_count"] = len(data.get("interesting", []))
                    summary["detail_count"] = len(data.get("detail", {}))
                except Exception as e:  # noqa: BLE001
                    summary["json_load_error"] = str(e)
            return json.dumps(summary, ensure_ascii=False, indent=2)
        except Exception as e:  # noqa: BLE001
            logger.exception("ida_headless_scan failed")
            return f"Error: {e}"

    @server.tool()
    async def ida_find_functions(pattern: str, scan_json: str = "research/results/ida_slpd_quickscan.json", limit: int = 50) -> str:
        """在 IDA 扫描结果中按函数名正则/子串查找函数。"""

        try:
            data = _load_scan(scan_json)
            flags = re.IGNORECASE
            try:
                rx = re.compile(pattern, flags)
                pred = lambda n: bool(rx.search(n))
            except re.error:
                q = pattern.lower()
                pred = lambda n: q in n.lower()
            rows = []
            for item in data.get("interesting", []):
                name = item.get("name", "")
                if pred(name):
                    rows.append({"name": name, "ea": hex(int(item.get("ea", 0))), "end": hex(int(item.get("end", 0)))})
                    if len(rows) >= limit:
                        break
            return json.dumps(rows, ensure_ascii=False, indent=2)
        except Exception as e:  # noqa: BLE001
            return f"Error: {e}"

    @server.tool()
    async def ida_get_pseudocode(name_or_ea: str, scan_json: str = "research/results/ida_slpd_quickscan.json", max_chars: int = 20000) -> str:
        """获取指定函数的反编译伪代码和地址。"""

        try:
            data = _load_scan(scan_json)
            hit = _find_detail(data, name_or_ea)
            if not hit:
                return f"Not found: {name_or_ea}"
            name, item = hit
            pseudo = item.get("pseudocode") or ""
            if len(pseudo) > max_chars:
                pseudo = pseudo[:max_chars] + "\n/* ... truncated ... */"
            return json.dumps(
                {"name": name, "ea": hex(int(item.get("ea", 0))), "pseudocode": pseudo},
                ensure_ascii=False,
                indent=2,
            )
        except Exception as e:  # noqa: BLE001
            return f"Error: {e}"

    @server.tool()
    async def ida_get_xrefs(name_or_ea: str, scan_json: str = "research/results/ida_slpd_quickscan.json") -> str:
        """获取指定函数的 xrefs_to 和 calls_from 摘要。"""

        try:
            data = _load_scan(scan_json)
            hit = _find_detail(data, name_or_ea)
            if not hit:
                return f"Not found: {name_or_ea}"
            name, item = hit
            obj = {
                "name": name,
                "ea": hex(int(item.get("ea", 0))),
                "xrefs_to": item.get("xrefs_to", []),
                "calls_from": item.get("calls_from", []),
            }
            return json.dumps(obj, ensure_ascii=False, indent=2)
        except Exception as e:  # noqa: BLE001
            return f"Error: {e}"

