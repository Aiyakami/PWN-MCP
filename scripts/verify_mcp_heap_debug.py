"""Verify ctf-debugger heap MCP/runtime capability surface.

This is a local static+registration verifier. It does not require a live GDB target;
it proves that the MCP tools are registered and that the GDB plugin contains the
runtime commands/files used by those tools.
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

EXPECTED_MCP_TOOLS = {
    "add_probe", "remove_probe", "list_probes",
    "heap_bins_json", "heap_find_chunk", "heap_chunk_bin",
    "track_chunk", "untrack_chunk", "tracked_chunks_status",
    "begin_request", "end_request", "request_timeline", "request_events",
    "mem_snapshot", "mem_diff", "run_heap_sweep",
}

EXPECTED_GDB_CLASSES = {
    "HeapBinsCommand", "HeapFindChunkCommand",
    "TrackChunkCommand", "UntrackChunkCommand", "TrackedStatusCommand",
    "RequestBeginCommand", "RequestEndCommand", "RequestTimelineCommand",
    "MemSnapshotCommand", "MemDiffCommand",
    "AddProbeCommand", "RemoveProbeCommand", "ListProbesCommand",
}

EXPECTED_GDB_COMMAND_STRINGS = {
    "heap-bins-json", "heap-find-chunk", "track-chunk", "untrack-chunk",
    "tracked-chunks-status", "request-begin", "request-end", "request-timeline",
    "mem-snapshot", "mem-diff", "add-probe-json", "remove-probe", "list-probes",
}

EXPECTED_REMOTE_FILES = {
    "BINS_FILE", "TRACK_FILE", "REQUEST_FILE", "MEMSNAP_FILE", "PROBES_FILE",
}


def fail(msg: str) -> None:
    print(f"[FAIL] {msg}")
    sys.exit(1)


def parse(path: Path) -> ast.Module:
    try:
        return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except SyntaxError as e:
        fail(f"syntax error in {path}: {e}")


def main() -> None:
    heap_tools = ROOT / "src" / "tools" / "heap_tools.py"
    heap_logger = ROOT / "remote_scripts" / "heap_logger.py"
    doc = ROOT / "docs" / "mcp_heap_debug_capabilities.md"
    for p in (heap_tools, heap_logger, doc):
        if not p.exists():
            fail(f"missing required file: {p}")

    tools_tree = parse(heap_tools)
    logger_tree = parse(heap_logger)

    funcs = {n.name for n in ast.walk(tools_tree) if isinstance(n, ast.AsyncFunctionDef)}
    missing_tools = sorted(EXPECTED_MCP_TOOLS - funcs)
    if missing_tools:
        fail(f"missing MCP tools: {missing_tools}")

    classes = {n.name for n in ast.walk(logger_tree) if isinstance(n, ast.ClassDef)}
    missing_classes = sorted(EXPECTED_GDB_CLASSES - classes)
    if missing_classes:
        fail(f"missing GDB command classes: {missing_classes}")

    logger_text = heap_logger.read_text(encoding="utf-8")
    missing_cmds = sorted(s for s in EXPECTED_GDB_COMMAND_STRINGS if s not in logger_text)
    if missing_cmds:
        fail(f"missing GDB command strings: {missing_cmds}")

    missing_files = sorted(s for s in EXPECTED_REMOTE_FILES if s not in logger_text)
    if missing_files:
        fail(f"missing remote JSON file constants: {missing_files}")

    doc_text = doc.read_text(encoding="utf-8")
    missing_doc = sorted(s for s in [
        "Probe 自动采样", "Bin 状态 JSON", "Chunk 生命周期", "请求级 Heap Timeline",
        "Memory Snapshot", "Payload Sweep", "不做",
    ] if s not in doc_text)
    if missing_doc:
        fail(f"documentation missing sections: {missing_doc}")

    # Verify actual tool registration without starting MCP server/GDB.
    sys.path.insert(0, str(ROOT))
    from src.tools.heap_tools import register_heap_tools

    class DummyServer:
        def __init__(self):
            self.names = []
        def tool(self):
            def deco(fn):
                self.names.append(fn.__name__)
                return fn
            return deco

    srv = DummyServer()
    register_heap_tools(srv)
    missing_registered = sorted(EXPECTED_MCP_TOOLS - set(srv.names))
    if missing_registered:
        fail(f"tools exist but are not registered: {missing_registered}")

    print("[OK] heap MCP/debugger capability surface verified")
    print(f"[OK] registered_tools={len(srv.names)} expected_heap_tools={len(EXPECTED_MCP_TOOLS)}")


if __name__ == "__main__":
    main()
