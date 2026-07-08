# ctf-debugger MCP Heap Debug Capabilities

本次补强的边界：debugger MCP 只负责运行时观测、heap 状态、请求对齐、内存 diff 和 sweep 编排；函数级静态调用路径、SLPDSocket/SLPBuffer/SLPMessage 静态结构恢复交给 IDA MCP。


## 不做的能力

以下能力不加入 debugger MCP，由 IDA MCP 承担：

1. 函数级静态调用路径分析；
2. `SLPDSocket` / `SLPBuffer` / `SLPMessage` 等结构体静态识别。

原因：debugger MCP 的职责是运行时观测、heap 状态、请求对齐、内存 diff 和自动化 sweep，不重复实现静态逆向能力。

## 1. Probe 自动采样

MCP 工具：

- `add_probe(location, commands, continue_=True)`
- `remove_probe(id)`
- `list_probes()`

GDB 侧命令：

- `add-probe-json {"location":"...","commands":["..."],"continue":true}`
- `remove-probe <id>`
- `list-probes`

用途：在运行时断到 `SLPParseSrvUrl+0x99`、`ResolveIpAddr`、`malloc_printerr` 等点时自动执行 GDB 命令，例如：

```json
[
  "x/16wx 0x57eebce8",
  "heap-find-chunk 0x57eebce8",
  "tracked-chunks-status"
]
```

命中结果写入 `/tmp/probes.json`，同时追加到 `/tmp/heaplog.txt`。

## 2. Bin 状态 JSON 化

MCP 工具：

- `heap_bins_json(include_raw=True)`
- `heap_find_chunk(addr)`
- `heap_chunk_bin(addr)`

GDB 侧命令：

- `heap-bins-json`
- `heap-find-chunk <addr>`

输出文件：`/tmp/heap_bins.json`

结构：

```json
{
  "fastbins": {},
  "unsorted": [],
  "smallbins": [],
  "largebins": []
}
```

说明：当前实现是 best-effort `main_arena` 解析，重点适配 Johnny POC 调试涉及的 i386 glibc 2.12/2.17；如果远端 libc 没有 `main_arena` 符号，会在 `notes` 中说明。

可回答：

- `source+0x40` fake 是否在 bin 中；
- fake 属于 fastbin / unsorted / smallbin / largebin 哪一类；
- ResolveIpAddr 消耗 fake 前后 bin 链是否变化。

## 3. Chunk 生命周期追踪

MCP 工具：

- `track_chunk(addr, size=0x400)`
- `untrack_chunk(addr)`
- `tracked_chunks_status(include_raw=True)`

GDB 侧命令：

- `track-chunk <addr> [size]`
- `untrack-chunk <addr>`
- `tracked-chunks-status`

输出文件：`/tmp/heap_track.json`

每次 malloc/free/request 边界会记录：

- chunk header；
- size / flags / IS_MMAPPED；
- fd / bk；
- bin membership；
- memory diff；
- request label；
- caller。

主要用于定位：

- fake chunk 什么时候被 ResolveIpAddr 吃掉；
- IS_MMAPPED 什么时候丢失；
- calloc 是否清零；
- r17 calloc/realloc 是否 overlap 到 r15 sendbuf。

## 4. 请求级 Heap Timeline 对齐

MCP 工具：

- `begin_request(label)`
- `end_request(label="", wait_handler_return=True)`
- `request_timeline(label="", include_raw=True)`
- `request_events(label, caller_contains="", event_types="", limit=200)`

GDB 侧命令：

- `request-begin <label>`
- `request-end [label]`
- `request-timeline [label]`

输出文件：`/tmp/request_timeline.json`

与旧的 `heap_begin_action/heap_end_action` 兼容；新接口显式使用 request label，避免 r9 的 resolver 事件误归到 r8。close/free 延迟可通过单独 label flush，例如：

```text
begin_request("r6.close.flush")
...
end_request("r6.close.flush")
```

## 5. Memory Snapshot / Diff

MCP 工具：

- `mem_snapshot(name, addr, size)`
- `mem_diff(name1, name2, include_raw=True)`

GDB 侧命令：

- `mem-snapshot <name> <addr> <size>`
- `mem-diff <name1> <name2>`

输出文件：`/tmp/mem_snapshots.json`

diff 输出包含：

- offset；
- old bytes；
- new bytes；
- old u32；
- new u32；
- ascii。

可用于确认：

- `sendbuf->start/curpos/end` 低位是否被修改；
- `source+0x40` size 是否从 `0x121` 变成 `0x123`；
- fd/bk 是否被 resolver 改写。

## 6. Payload Sweep 框架

MCP 工具：

- `run_heap_sweep(configs, stop_conditions="{}", command_template="", out_dir="research/results/heap_sweeps")`

`configs` 是 JSON list。每个 config 会被写入临时 JSON，并作为环境变量注入给 `command_template`。模板支持：

- `{config_json}`
- `{out_json}`

示例：

```json
[
  {"OV_KIND":"daadvert", "tail_len":256, "scope_pad":0, "errorcode":0, "authcount":0},
  {"OV_KIND":"daadvert", "tail_len":288, "scope_pad":16, "errorcode":0, "authcount":0}
]
```

每轮输出指标：

- `overflow_hit`
- `resolve_hit`
- `fake_preserved`
- `is_mmapped_preserved`
- `calloc_overlap_hit`
- `leak_marker_found`

summary 写入：`research/results/heap_sweeps/sweep_summary.json`。

## Johnny POC 调试推荐流程

1. 启动 GDB 并加载 `remote_scripts/heap_logger.py`。
2. 对 fake/source/sendbuf 关键地址执行 `track_chunk`。
3. 对关键点添加自动采样 probe：
   - `SLPParseSrvUrl+0x99`
   - `ResolveIpAddr`
   - `malloc_printerr`
   - overflow 后人工断点
4. 每个网络包前后调用：
   - `begin_request("rXX.description")`
   - 发送包
   - `end_request("rXX.description")`
5. 使用：
   - `request_events(label)` 查看请求对应 malloc/free；
   - `heap_find_chunk(addr)` 判断 fake 是否仍在 bin；
   - `tracked_chunks_status()` 判断 IS_MMAPPED 是否保留；
   - `mem_snapshot/mem_diff` 判断 sendbuf 字段是否被部分覆盖。

## 当前验收点覆盖

| 验收问题 | 对应工具 |
|---|---|
| 是否触发 SLPParseSrvUrl overflow | `add_probe`, `request_events` |
| 是否进入 ResolveIpAddr | `add_probe`, `request_events(caller_contains="ResolveIpAddr")` |
| source+0x40 fake 是否进入 bin | `heap_find_chunk`, `heap_chunk_bin` |
| fake 是否被 ResolveIpAddr 消耗 | `track_chunk`, `request_timeline`, `heap_bins_json` |
| IS_MMAPPED 是否保留到 r17 calloc | `tracked_chunks_status`, `mem_diff` |
| r17 calloc 是否 overlap r15 sendbuf | `track_chunk`, `mem_snapshot`, `request_events` |
