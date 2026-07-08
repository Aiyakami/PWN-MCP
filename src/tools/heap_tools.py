"""Heap-related MCP Tools for CTF Debugger."""

import asyncio
import json
import logging
import os
import subprocess
import tempfile
from pathlib import Path

from src.gdb_controller import gdb_controller
from src.heap_analyzer import HeapAnalyzer
from src.ssh_manager import ssh_manager

logger = logging.getLogger(__name__)

# Remote paths for heap data files
REMOTE_DELTA_FILE = "/tmp/heap_delta.json"
REMOTE_SNAPSHOT_FILE = "/tmp/heap_snapshot.json"
REMOTE_BINS_FILE = "/tmp/heap_bins.json"
REMOTE_TRACK_FILE = "/tmp/heap_track.json"
REMOTE_REQUEST_FILE = "/tmp/request_timeline.json"
REMOTE_MEMSNAP_FILE = "/tmp/mem_snapshots.json"
REMOTE_PROBES_FILE = "/tmp/probes.json"


def register_heap_tools(server) -> None:
    """Register all heap analysis tools with the MCP server.

    Args:
        server: The MCP Server instance to register tools on.
    """

    @server.tool()
    async def heap_begin_action(action_id: str) -> str:
        """标记一个堆操作阶段的开始。

        在发送 payload 到 CTF 程序之前调用此工具。
        配合 heap_end_action 使用，记录这一步操作引起的所有堆变化。

        Args:
            action_id: 操作标识符（如 "step_1", "spray_phase", "free_target"）

        Returns:
            确认信息
        """
        if not gdb_controller.is_running:
            return "Error: GDB is not running. Use gdb_start first."

        try:
            result = await asyncio.to_thread(
                gdb_controller.send_command, f"heap-begin {action_id}"
            )
            if "[HEAP] Begin action" in result:
                return f"Heap action '{action_id}' started. Send your payload, then call heap_end_action."
            return f"Unexpected response: {result}"
        except TimeoutError as e:
            return f"Timeout: {e}"
        except Exception as e:
            logger.error(f"Error in heap_begin_action: {e}")
            return f"Error: {e}"

    @server.tool()
    async def heap_end_action(
        event_types: str = "",
        caller_contains: str = "",
        action_contains: str = "",
        addr_start: str = "",
        addr_end: str = "",
        around_addr: str = "",
        around_size: int = 0,
        limit: int = 200,
        include_raw: bool = True,
    ) -> str:
        """结束当前请求/堆操作阶段，返回该请求创建的 chunk 记录。

        在单个网络请求或单个 connect/close 操作处理完毕、GDB 暂停后调用。
        默认输出按请求粒度映射的 heaplog 风格记录，例如:
        [calloc] nmemb=0x1 size=0x46 total=0x46 user=... chunk_addr=... chunk_sz=... caller=...
        [malloc] size=0xec user=... chunk_addr=... chunk_sz=... caller=...
        同时附带 Raw Delta JSON，供后续自动分析。

        Args:
            event_types: 可选，逗号分隔事件类型/分组过滤，如
                "alloc", "free", "malloc,calloc", 留空表示全部。
            caller_contains: 可选，按 caller 符号子串过滤，如
                "SLPParseSrvUrl"、"SLPBufferAlloc"。
            action_contains: 可选，按 action 名称子串过滤。
            addr_start: 可选，按 chunk/user 地址范围起点过滤，支持十六进制。
            addr_end: 可选，按 chunk/user 地址范围终点过滤，支持十六进制。
            around_addr: 可选，查看某地址附近的堆事件。
            around_size: around_addr 半径。
            limit: 最多返回多少条事件。
            include_raw: 是否附带 Raw Delta JSON；调堆风水时可设 False 减少噪声。

        Returns:
            JSON 格式的堆变化增量数据，包含:
            - action_id: 操作标识
            - events: 详细事件列表
            - delta: 增量汇总（新分配数、新释放数、详情）
            - summary: 一行文本摘要
            - cumulative: 累计状态
        """
        if not gdb_controller.is_running:
            return "Error: GDB is not running. Use gdb_start first."

        if not ssh_manager.is_connected:
            return "Error: Not connected to any SSH server. Use ssh_connect first."

        try:
            # Send heap-end command to GDB
            result = await asyncio.to_thread(
                gdb_controller.send_command, "heap-end"
            )

            if "[HEAP] Error" in result:
                return f"Heap error: {result}"

            # Download the delta file from remote
            raw_json = await asyncio.to_thread(
                ssh_manager.download_file, REMOTE_DELTA_FILE
            )

            # Parse and format
            delta = HeapAnalyzer.parse_delta(raw_json)
            filtered = None
            if any([event_types, caller_contains, action_contains, addr_start, addr_end, around_addr]):
                filtered = HeapAnalyzer.filter_events(
                    delta,
                    event_types=event_types,
                    caller_contains=caller_contains,
                    action_contains=action_contains,
                    addr_start=addr_start,
                    addr_end=addr_end,
                    around_addr=around_addr,
                    around_size=around_size,
                    limit=limit,
                )
            summary = HeapAnalyzer.format_delta_summary(delta, events=filtered)

            # Return both summary and raw JSON for detailed analysis
            output_parts = [
                "=== Request Heap Events ===",
                summary,
            ]
            if include_raw:
                output_parts.extend(["", "=== Raw Delta JSON ===", json.dumps(delta, indent=2)])
            return "\n".join(output_parts)

        except TimeoutError as e:
            return f"Timeout: {e}"
        except Exception as e:
            logger.error(f"Error in heap_end_action: {e}")
            return f"Error: {e}"

    @server.tool()
    async def heap_snapshot(
        caller_contains: str = "",
        action_contains: str = "",
        addr_start: str = "",
        addr_end: str = "",
        around_addr: str = "",
        around_size: int = 0,
        limit: int = 200,
        include_raw: bool = True,
    ) -> str:
        """获取完整的堆状态快照。

        在关键步骤后调用以验证完整堆布局。
        返回所有活跃 chunk 的地址、大小和来源信息。

        Args:
            caller_contains: 可选，按 caller 子串过滤活跃 chunk。
            action_contains: 可选，按 action 子串过滤活跃 chunk。
            addr_start: 可选，地址范围起点。
            addr_end: 可选，地址范围终点。
            around_addr: 可选，查看某地址附近的活跃 chunk。
            around_size: around_addr 半径。
            limit: 最多返回多少条。
            include_raw: 是否附带 Raw Snapshot JSON。

        Returns:
            格式化的堆快照，包含所有活跃 chunk 信息
        """
        if not gdb_controller.is_running:
            return "Error: GDB is not running. Use gdb_start first."

        if not ssh_manager.is_connected:
            return "Error: Not connected to any SSH server. Use ssh_connect first."

        try:
            # Send heap-snapshot command to GDB
            result = await asyncio.to_thread(
                gdb_controller.send_command, "heap-snapshot"
            )

            if "[HEAP] Error" in result:
                return f"Heap error: {result}"

            # Download the snapshot file from remote
            raw_json = await asyncio.to_thread(
                ssh_manager.download_file, REMOTE_SNAPSHOT_FILE
            )

            # Parse and format
            snapshot = HeapAnalyzer.parse_snapshot(raw_json)
            if any([caller_contains, action_contains, addr_start, addr_end, around_addr]):
                filtered = HeapAnalyzer.filter_events(
                    snapshot,
                    event_types="active",
                    caller_contains=caller_contains,
                    action_contains=action_contains,
                    addr_start=addr_start,
                    addr_end=addr_end,
                    around_addr=around_addr,
                    around_size=around_size,
                    limit=limit,
                )
                summary = "=== Filtered active chunks ===\n" + HeapAnalyzer.format_filtered_events(filtered)
            else:
                summary = HeapAnalyzer.format_snapshot_summary(snapshot)

            # Return both summary and raw JSON
            output_parts = [
                "=== Heap Snapshot Summary ===",
                summary,
            ]
            if include_raw:
                output_parts.extend(["", "=== Raw Snapshot JSON ===", json.dumps(snapshot, indent=2)])
            return "\n".join(output_parts)

        except TimeoutError as e:
            return f"Timeout: {e}"
        except Exception as e:
            logger.error(f"Error in heap_snapshot: {e}")
            return f"Error: {e}"

    @server.tool()
    async def heap_get_state() -> str:
        """获取当前堆状态概览（不生成文件，直接从 GDB 获取）。

        快速查看当前活跃 chunk 数量和累计统计。

        Returns:
            堆状态概览文本
        """
        if not gdb_controller.is_running:
            return "Error: GDB is not running. Use gdb_start first."

        try:
            result = await asyncio.to_thread(
                gdb_controller.send_command, "heap-status"
            )

            # Extract [HEAP] lines from output
            heap_lines = [
                line for line in result.split("\n") if "[HEAP]" in line
            ]
            if heap_lines:
                return "\n".join(heap_lines)
            return result if result else "(no heap status output)"

        except TimeoutError as e:
            return f"Timeout: {e}"
        except Exception as e:
            logger.error(f"Error in heap_get_state: {e}")
            return f"Error: {e}"

    @server.tool()
    async def heap_query_delta(
        event_types: str = "",
        caller_contains: str = "",
        action_contains: str = "",
        addr_start: str = "",
        addr_end: str = "",
        around_addr: str = "",
        around_size: int = 0,
        limit: int = 200,
        include_raw: bool = False,
    ) -> str:
        """查询最近一次 heap-end 产生的 /tmp/heap_delta.json，可按 caller/地址过滤。

        适合只关注布局后的 source 点相关日志，例如:
        - caller_contains="SLPParseSrvUrl"
        - around_addr="0x57eebce8", around_size=0x400
        - event_types="free"

        Args:
            event_types: 逗号分隔类型/分组，如 "alloc", "free", "malloc,calloc"。
            caller_contains: caller 符号子串过滤。
            action_contains: action 名称子串过滤。
            addr_start: 地址范围起点。
            addr_end: 地址范围终点。
            around_addr: 中心地址。
            around_size: 中心地址半径。
            limit: 最多返回多少条。
            include_raw: 是否附带完整 JSON。

        Returns:
            过滤后的 heaplog 风格文本。
        """
        if not ssh_manager.is_connected:
            return "Error: Not connected to any SSH server. Use ssh_connect first."
        try:
            raw_json = await asyncio.to_thread(
                ssh_manager.download_file, REMOTE_DELTA_FILE
            )
            delta = HeapAnalyzer.parse_delta(raw_json)
            filtered = HeapAnalyzer.filter_events(
                delta,
                event_types=event_types,
                caller_contains=caller_contains,
                action_contains=action_contains,
                addr_start=addr_start,
                addr_end=addr_end,
                around_addr=around_addr,
                around_size=around_size,
                limit=limit,
            )
            output = ["=== Filtered Delta Events ===", HeapAnalyzer.format_filtered_events(filtered)]
            if include_raw:
                output.extend(["", "=== Raw Delta JSON ===", json.dumps(delta, indent=2)])
            return "\n".join(output)
        except Exception as e:
            logger.error(f"Error in heap_query_delta: {e}")
            return f"Error: {e}"

    @server.tool()
    async def heap_query_log(
        caller_contains: str = "",
        action_contains: str = "",
        text_contains: str = "",
        addr_start: str = "",
        addr_end: str = "",
        around_addr: str = "",
        around_size: int = 0,
        event_types: str = "",
        last: int = 200,
    ) -> str:
        """查询 heap_logger 的完整文本日志 /tmp/heaplog.txt，并可按地址/caller/action 过滤。

        这个工具用于“只看某一段/某个 source 点附近日志”，不要求当前必须
        处于 heap action。heaplog.txt 每行是 JSON 事件。

        Args:
            caller_contains: caller 符号子串过滤。
            action_contains: action 名称子串过滤。
            text_contains: 原始 JSON 行文本子串过滤。
            addr_start: 地址范围起点。
            addr_end: 地址范围终点。
            around_addr: 中心地址。
            around_size: 中心地址半径。
            event_types: 类型/分组过滤，如 "malloc,calloc,free"。
            last: 返回最后 N 条匹配事件。

        Returns:
            过滤后的 heaplog 风格文本。
        """
        if not ssh_manager.is_connected:
            return "Error: Not connected to any SSH server. Use ssh_connect first."
        try:
            stdout, stderr, _ = await asyncio.to_thread(
                ssh_manager.exec_command,
                "test -f /tmp/heaplog.txt && cat /tmp/heaplog.txt || true",
            )
            raw = stdout if stdout else stderr
            events = []
            text_l = text_contains.lower()
            for line in raw.splitlines():
                if not line.strip().startswith("{"):
                    continue
                if text_l and text_l not in line.lower():
                    continue
                try:
                    events.append(json.loads(line))
                except Exception:
                    continue
            pseudo = {"delta": {"alloc_details": [], "free_details": []}}
            for ev in events:
                if ev.get("type") == "free":
                    pseudo["delta"]["free_details"].append(ev)
                else:
                    pseudo["delta"]["alloc_details"].append(ev)
            filtered = HeapAnalyzer.filter_events(
                pseudo,
                event_types=event_types,
                caller_contains=caller_contains,
                action_contains=action_contains,
                addr_start=addr_start,
                addr_end=addr_end,
                around_addr=around_addr,
                around_size=around_size,
                limit=0,
            )
            if last and len(filtered) > last:
                filtered = filtered[-last:]
            return "=== Filtered Heap Log ===\n" + HeapAnalyzer.format_filtered_events(filtered)
        except Exception as e:
            logger.error(f"Error in heap_query_log: {e}")
            return f"Error: {e}"


    async def _gdb_cmd(cmd: str, timeout: int = 10) -> str:
        if not gdb_controller.is_running:
            return "Error: GDB is not running. Use gdb_start first."
        try:
            return await asyncio.to_thread(gdb_controller.send_command, cmd, timeout)
        except Exception as e:
            logger.error("GDB command failed %s: %s", cmd, e)
            return f"Error: {e}"

    async def _download_json(remote_path: str) -> dict:
        raw = await asyncio.to_thread(ssh_manager.download_file, remote_path)
        return json.loads(raw or "{}")

    @server.tool()
    async def add_probe(location: str, commands: str = "[]", continue_: bool = True) -> str:
        """添加条件断点/自动采样 probe。commands 为 JSON 数组，每个元素是 GDB 命令。"""
        try:
            cmds = json.loads(commands) if isinstance(commands, str) else commands
            if not isinstance(cmds, list):
                return "Error: commands must be a JSON list"
            cfg = {"location": location, "commands": cmds, "continue": continue_}
            out = await _gdb_cmd("add-probe-json " + json.dumps(cfg), timeout=10)
            return out
        except Exception as e:
            return f"Error: {e}"

    @server.tool()
    async def remove_probe(id: str) -> str:
        """删除 probe。"""
        return await _gdb_cmd(f"remove-probe {id}")

    @server.tool()
    async def list_probes() -> str:
        """列出 probe 以及最近命中输出。"""
        out = await _gdb_cmd("list-probes")
        if not ssh_manager.is_connected:
            return out
        try:
            data = await _download_json(REMOTE_PROBES_FILE)
            return json.dumps(data, indent=2, ensure_ascii=False)
        except Exception:
            return out

    @server.tool()
    async def heap_bins_json(include_raw: bool = True) -> str:
        """导出 glibc bin 状态 JSON，包括 fastbins/unsorted/smallbins/largebins。"""
        if not ssh_manager.is_connected:
            return "Error: Not connected to any SSH server. Use ssh_connect first."
        out = await _gdb_cmd("heap-bins-json", timeout=20)
        try:
            data = await _download_json(REMOTE_BINS_FILE)
            if include_raw:
                return json.dumps(data, indent=2, ensure_ascii=False)
            return f"main_arena={data.get('main_arena')} fastbins={len(data.get('fastbins', {}))} unsorted={len(data.get('unsorted', []))} smallbins={len(data.get('smallbins', []))} largebins={len(data.get('largebins', []))}"
        except Exception as e:
            return f"{out}\nError downloading bins JSON: {e}"

    @server.tool()
    async def heap_find_chunk(addr: str) -> str:
        """查找指定 chunk 地址是否在 bin 中。addr 支持 0x 前缀。"""
        if not ssh_manager.is_connected:
            return "Error: Not connected to any SSH server. Use ssh_connect first."
        out = await _gdb_cmd(f"heap-find-chunk {addr}", timeout=20)
        try:
            data = await _download_json(REMOTE_BINS_FILE)
            slim = {"addr": data.get("addr"), "found": data.get("found"), "matches": data.get("matches", [])}
            return json.dumps(slim, indent=2, ensure_ascii=False)
        except Exception:
            return out

    @server.tool()
    async def heap_chunk_bin(addr: str) -> str:
        """返回指定 chunk 所属 bin 的简洁描述。"""
        found = await heap_find_chunk(addr)
        try:
            data = json.loads(found)
            if not data.get("found"):
                return f"{addr} not found in current bins"
            lines = []
            for m in data.get("matches", []):
                lines.append(f"{addr}: {m.get('kind')} index={m.get('index')} head={m.get('head','')} bin_header={m.get('bin_header','')}")
            return "\n".join(lines)
        except Exception:
            return found

    @server.tool()
    async def track_chunk(addr: str, size: int = 0x400) -> str:
        """开始追踪 chunk 地址的 header/bin/memory diff 生命周期。"""
        return await _gdb_cmd(f"track-chunk {addr} {size:#x}", timeout=20)

    @server.tool()
    async def untrack_chunk(addr: str) -> str:
        """停止追踪 chunk。"""
        return await _gdb_cmd(f"untrack-chunk {addr}", timeout=10)

    @server.tool()
    async def tracked_chunks_status(include_raw: bool = True) -> str:
        """输出已追踪 chunk 的当前 header、bin membership 和最近 diff。"""
        if not ssh_manager.is_connected:
            return "Error: Not connected to any SSH server. Use ssh_connect first."
        out = await _gdb_cmd("tracked-chunks-status", timeout=30)
        try:
            data = await _download_json(REMOTE_TRACK_FILE)
            if include_raw:
                return json.dumps(data, indent=2, ensure_ascii=False)
            chunks = data.get("tracked_chunks", {})
            lines = []
            for addr, st in chunks.items():
                last = st.get("last", {})
                ch = last.get("chunk", {})
                bins = last.get("bin_membership", [])
                lines.append(f"{addr}: size={ch.get('size_hex')} flags={ch.get('flags')} is_mmapped={ch.get('is_mmapped')} bins={bins} diff_count={last.get('diff_count')}")
            return "\n".join(lines) if lines else out
        except Exception as e:
            return f"{out}\nError downloading tracked status: {e}"

    @server.tool()
    async def begin_request(label: str) -> str:
        """开始一个网络请求粒度的 heap timeline。"""
        return await _gdb_cmd(f"request-begin {label}", timeout=10)

    @server.tool()
    async def end_request(label: str = "", wait_handler_return: bool = True) -> str:
        """结束请求粒度 timeline；wait_handler_return 参数保留用于上层编排。"""
        cmd = "request-end" + (f" {label}" if label else "")
        return await _gdb_cmd(cmd, timeout=20)

    @server.tool()
    async def request_timeline(label: str = "", include_raw: bool = True) -> str:
        """读取请求级 heap timeline。"""
        if not ssh_manager.is_connected:
            return "Error: Not connected to any SSH server. Use ssh_connect first."
        out = await _gdb_cmd("request-timeline" + (f" {label}" if label else ""), timeout=20)
        try:
            data = await _download_json(REMOTE_REQUEST_FILE)
            if label:
                data = data.get("requests", {}).get(label, {"label": label, "events": []})
            return json.dumps(data, indent=2, ensure_ascii=False) if include_raw else f"{label or 'all'} events={len(data.get('events', [])) if isinstance(data, dict) else 'n/a'}"
        except Exception:
            return out

    @server.tool()
    async def request_events(label: str, caller_contains: str = "", event_types: str = "", limit: int = 200) -> str:
        """按 label 查询请求内 heap 事件，可按 caller/type 过滤。"""
        raw = await request_timeline(label, include_raw=True)
        try:
            rec = json.loads(raw)
            events = rec.get("events", [])
            types = {x.strip() for x in event_types.split(",") if x.strip()}
            if types:
                events = [e for e in events if e.get("type") in types or ("alloc" in types and e.get("type") in ("malloc", "calloc", "realloc"))]
            if caller_contains:
                events = [e for e in events if caller_contains.lower() in str(e.get("caller", "")).lower()]
            if limit and len(events) > limit:
                events = events[-limit:]
            return HeapAnalyzer.format_filtered_events(events)
        except Exception as e:
            return f"Error: {e}\n{raw}"

    @server.tool()
    async def mem_snapshot(name: str, addr: str, size: int) -> str:
        """保存内存快照。"""
        return await _gdb_cmd(f"mem-snapshot {name} {addr} {size:#x}", timeout=20)

    @server.tool()
    async def mem_diff(name1: str, name2: str, include_raw: bool = True) -> str:
        """比较两个内存快照，输出 offset/old/new/u32/ascii。"""
        if not ssh_manager.is_connected:
            return "Error: Not connected to any SSH server. Use ssh_connect first."
        out = await _gdb_cmd(f"mem-diff {name1} {name2}", timeout=20)
        if include_raw:
            try:
                data = await _download_json(REMOTE_MEMSNAP_FILE)
                return json.dumps(data.get("last_diff", data), indent=2, ensure_ascii=False)
            except Exception:
                pass
        return out

    @server.tool()
    async def run_heap_sweep(configs: str, stop_conditions: str = "{}", command_template: str = "", out_dir: str = "research/results/heap_sweeps") -> str:
        """Payload sweep 框架。configs 为 JSON list；command_template 可用 {config_json} {out_json} 占位。"""
        try:
            cfgs = json.loads(configs)
            stops = json.loads(stop_conditions or "{}")
            if not isinstance(cfgs, list):
                return "Error: configs must be a JSON list"
            Path(out_dir).mkdir(parents=True, exist_ok=True)
            results = []
            for i, cfg in enumerate(cfgs):
                out_json = str(Path(out_dir) / f"sweep_{i:03d}.json")
                env = os.environ.copy()
                for k, v in cfg.items():
                    if isinstance(k, str):
                        env[str(k)] = str(v)
                env["OUT_JSON"] = out_json
                raw_output = ""
                rc = None
                if command_template:
                    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json", encoding="utf-8") as f:
                        json.dump(cfg, f)
                        cfg_path = f.name
                    cmd = command_template.format(config_json=cfg_path, out_json=out_json)
                    proc = await asyncio.create_subprocess_shell(cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, env=env)
                    stdout, _ = await proc.communicate()
                    rc = proc.returncode
                    raw_output = stdout.decode("utf-8", errors="replace")
                    try:
                        os.unlink(cfg_path)
                    except OSError:
                        pass
                data = {}
                if os.path.exists(out_json):
                    try:
                        data = json.loads(Path(out_json).read_text(encoding="utf-8"))
                    except Exception:
                        data = {}
                text_blob = json.dumps(data) + "\n" + raw_output
                metrics = {
                    "overflow_hit": any(x in text_blob for x in ("SLPParseSrvUrl", "overflow_hit", "SOURCE")),
                    "resolve_hit": "ResolveIpAddr" in text_blob or "resolve_hit" in text_blob,
                    "fake_preserved": "fake_preserved" in text_blob or "source_next_header" in text_blob,
                    "is_mmapped_preserved": "is_mmapped" in text_blob and ("true" in text_blob.lower() or "0x123" in text_blob),
                    "calloc_overlap_hit": "calloc_overlap_hit" in text_blob or "overlap" in text_blob.lower(),
                    "leak_marker_found": "leak_marker_found" in text_blob or "stage1_leak_marker_found" in text_blob,
                }
                row = {"index": i, "config": cfg, "returncode": rc, "out_json": out_json, "metrics": metrics}
                results.append(row)
                if stops and all(metrics.get(k) == v for k, v in stops.items()):
                    row["stop_reason"] = "stop_conditions_matched"
                    break
            summary_path = str(Path(out_dir) / "sweep_summary.json")
            Path(summary_path).write_text(json.dumps({"results": results}, indent=2, ensure_ascii=False), encoding="utf-8")
            return json.dumps({"summary_path": summary_path, "results": results}, indent=2, ensure_ascii=False)
        except Exception as e:
            logger.error(f"Error in run_heap_sweep: {e}")
            return f"Error: {e}"
