"""Heap Analyzer - Parse and aggregate heap log data."""

import json
import logging

logger = logging.getLogger(__name__)


class HeapAnalyzer:
    """Parse and aggregate heap log data from the GDB heap_logger plugin."""

    @staticmethod
    def parse_delta(raw_json: str) -> dict:
        """Parse heap_delta.json content.

        Args:
            raw_json: Raw JSON string from the delta file.

        Returns:
            Parsed delta dict, or error dict on failure.
        """
        try:
            return json.loads(raw_json)
        except json.JSONDecodeError as e:
            return {"error": f"Failed to parse delta: {e}", "raw": raw_json[:500]}

    @staticmethod
    def parse_snapshot(raw_json: str) -> dict:
        """Parse heap_snapshot.json content.

        Args:
            raw_json: Raw JSON string from the snapshot file.

        Returns:
            Parsed snapshot dict, or error dict on failure.
        """
        try:
            return json.loads(raw_json)
        except json.JSONDecodeError as e:
            return {"error": f"Failed to parse snapshot: {e}", "raw": raw_json[:500]}

    @staticmethod
    def filter_events(
        delta_or_snapshot: dict,
        event_types: str = "",
        caller_contains: str = "",
        action_contains: str = "",
        addr_start: str = "",
        addr_end: str = "",
        around_addr: str = "",
        around_size: int = 0,
        limit: int = 200,
    ) -> list[dict]:
        """Filter heap events/chunks by type, caller, action and address range.

        Args:
            delta_or_snapshot: Parsed heap delta or snapshot.
            event_types: Comma separated event types/kinds, e.g. "alloc,free",
                "malloc,calloc", or "active". Empty means all.
            caller_contains: Case-insensitive substring matched against caller.
            action_contains: Case-insensitive substring matched against action.
            addr_start: Optional inclusive chunk/user address start, hex/decimal.
            addr_end: Optional exclusive chunk/user address end, hex/decimal.
            around_addr: Optional center address. If set, address range becomes
                [around_addr-around_size, around_addr+around_size].
            around_size: Radius for around_addr.
            limit: Maximum number of returned events/chunks.

        Returns:
            Filtered event/chunk dictionaries.
        """

        def parse_int(v):
            if v is None or v == "":
                return None
            if isinstance(v, int):
                return v
            return int(str(v), 0)

        def event_addr(ev: dict) -> int | None:
            for key in ("chunk_addr", "ptr", "user"):
                val = ev.get(key)
                if val:
                    try:
                        return int(str(val), 16)
                    except Exception:
                        try:
                            return int(str(val), 0)
                        except Exception:
                            pass
            return None

        wanted = {x.strip().lower() for x in event_types.split(",") if x.strip()}
        caller_l = caller_contains.lower()
        action_l = action_contains.lower()

        center = parse_int(around_addr)
        if center is not None:
            radius = int(around_size or 0)
            start = center - radius
            end = center + radius + 1
        else:
            start = parse_int(addr_start)
            end = parse_int(addr_end)

        items: list[dict] = []
        if "active_chunks" in delta_or_snapshot:
            for c in delta_or_snapshot.get("active_chunks", []) or []:
                item = dict(c)
                item.setdefault("event_group", "active")
                items.append(item)
        else:
            d = delta_or_snapshot.get("delta", {}) or {}
            for a in d.get("alloc_details", []) or []:
                item = dict(a)
                item.setdefault("event_group", "alloc")
                items.append(item)
            for f_item in d.get("free_details", []) or []:
                item = dict(f_item)
                item.setdefault("event_group", "free")
                items.append(item)
            # Fallback for raw schema where only events are present.
            if not items:
                for ev in delta_or_snapshot.get("events", []) or []:
                    item = dict(ev)
                    typ = item.get("type", "")
                    item.setdefault(
                        "event_group",
                        "free" if typ == "free" else ("alloc" if typ else "event"),
                    )
                    items.append(item)

        out: list[dict] = []
        for ev in items:
            typ = str(ev.get("type", "")).lower()
            group = str(ev.get("event_group", "")).lower()
            if wanted and typ not in wanted and group not in wanted:
                continue
            if caller_l and caller_l not in str(ev.get("caller", "")).lower():
                continue
            if action_l and action_l not in str(ev.get("action", "")).lower():
                continue
            addr = event_addr(ev)
            if start is not None and (addr is None or addr < start):
                continue
            if end is not None and (addr is None or addr >= end):
                continue
            out.append(ev)
            if limit and len(out) >= limit:
                break
        return out

    @staticmethod
    def format_filtered_events(events: list[dict]) -> str:
        """Format filtered heap events/chunks in compact heaplog style."""
        if not events:
            return "(no matching heap events/chunks)"
        lines: list[str] = []
        for ev in events:
            typ = ev.get("type", "")
            group = ev.get("event_group", "")
            if group == "active" and typ not in ("malloc", "calloc", "realloc"):
                user = ev.get("user", ev.get("ptr", "0x0"))
                chunk = ev.get("chunk_addr", "0x0")
                chunk_sz = HeapAnalyzer._hex(ev.get("chunk_size", 0))
                size = HeapAnalyzer._hex(ev.get("size", 0))
                caller = ev.get("caller", "")
                action = ev.get("action", "?")
                lines.append(
                    f"[active] size={size} user={user} chunk_addr={chunk} "
                    f"chunk_sz={chunk_sz} action={action} caller={caller}"
                )
            elif typ == "free":
                lines.append(HeapAnalyzer._format_free_event(ev))
            else:
                lines.append(HeapAnalyzer._format_alloc_event(ev))
        return "\n".join(lines)

    @staticmethod
    def format_delta_summary(delta: dict, events: list[dict] | None = None) -> str:
        """Format delta into a request-to-chunk human-readable summary.

        The primary display is intentionally request-centric: for each
        heap-begin/heap-end action, show only the allocation-like events caused
        by that request in compact heaplog style.  Full JSON is still returned
        by the MCP tool for deeper analysis.

        Args:
            delta: Parsed delta dict.

        Returns:
            Formatted multi-line summary string.
        """
        if "error" in delta:
            return f"Error: {delta['error']}"

        lines = []
        lines.append(f"Action: {delta.get('action_id', 'unknown')}")
        lines.append(f"Summary: {delta.get('summary', 'N/A')}")
        if delta.get("schema_version"):
            lines.append(
                f"Schema: v{delta.get('schema_version')} "
                f"arch={delta.get('arch', '?')} ptr_size={delta.get('ptr_size', '?')}"
            )

        d = delta.get("delta", {})
        if d.get("alloc_by_type"):
            lines.append(f"  Alloc by type: {d['alloc_by_type']}")

        if events is None:
            alloc_details = d.get("alloc_details") or []
            free_details = d.get("free_details") or []
        else:
            alloc_details = [e for e in events if e.get("type") in ("malloc", "calloc", "realloc")]
            free_details = [e for e in events if e.get("type") == "free"]
            lines.append(f"  Filtered events: {len(events)}")

        lines.append("")
        lines.append("=== Request-created chunks ===")
        if alloc_details:
            for a in alloc_details:
                lines.append(HeapAnalyzer._format_alloc_event(a))
        else:
            lines.append("(no allocation-like heap events captured for this request)")

        if free_details:
            lines.append("")
            lines.append(f"=== Frees during request ({len(free_details)}) ===")
            for f_item in free_details:
                lines.append(HeapAnalyzer._format_free_event(f_item))

        cum = delta.get("cumulative", {})
        lines.append("")
        lines.append(
            f"Cumulative: {cum.get('active_chunks', '?')} active chunks "
            f"(total allocs: {cum.get('total_allocs', '?')}, "
            f"total frees: {cum.get('total_frees', '?')})"
        )

        # Keep the older detailed tabular section only for legacy schema v1.
        if delta.get("schema_version", 1) >= 2:
            return "\n".join(lines)

        if d.get("alloc_details"):
            lines.append(f"  Allocations ({d['new_allocs']}):")
            for a in d["alloc_details"]:
                alloc_type = a.get("type", "malloc")
                ptr = a.get("ptr", a.get("user", "0x0"))
                req_size = a.get("request_size", a.get("size", 0))
                chunk = a.get("chunk_addr", "?")
                chunk_size = a.get("chunk_size", 0)
                caller = a.get("caller", "")
                lines.append(
                    f"    - {ptr} ({alloc_type}, req: {hex(req_size)}, "
                    f"chunk: {chunk}, chunk_size: {hex(chunk_size)})"
                    + (f" caller={caller}" if caller else "")
                )
        if d.get("free_details"):
            lines.append(f"  Frees ({d['new_frees']}):")
            for f_item in d["free_details"]:
                ptr = f_item.get("ptr", f_item.get("user", "0x0"))
                chunk = f_item.get("chunk_addr", "?")
                chunk_size = f_item.get("chunk_size", f_item.get("size", 0))
                caller = f_item.get("caller", "")
                lines.append(
                    f"    - {ptr} (chunk: {chunk}, chunk_size: {hex(chunk_size)})"
                    + (f" caller={caller}" if caller else "")
                )

        cum = delta.get("cumulative", {})
        lines.append(
            f"  Cumulative: {cum.get('active_chunks', '?')} active chunks "
            f"(total allocs: {cum.get('total_allocs', '?')}, "
            f"total frees: {cum.get('total_frees', '?')})"
        )

        return "\n".join(lines)

    @staticmethod
    def _hex(value) -> str:
        if isinstance(value, int):
            return hex(value)
        try:
            return hex(int(value))
        except Exception:
            return "0x0"

    @staticmethod
    def _format_alloc_event(event: dict) -> str:
        typ = event.get("type", "malloc")
        user = event.get("user", event.get("ptr", "0x0"))
        chunk = event.get("chunk_addr", "0x0")
        chunk_sz = HeapAnalyzer._hex(event.get("chunk_size", 0))
        caller = event.get("caller", "")
        total = event.get("request_size", event.get("size", 0))

        if typ == "calloc":
            nmemb = event.get("nmemb", 1)
            elem = event.get("element_size", total)
            return (
                f"[calloc] nmemb={HeapAnalyzer._hex(nmemb)} "
                f"size={HeapAnalyzer._hex(elem)} total={HeapAnalyzer._hex(total)} "
                f"user={user} chunk_addr={chunk} chunk_sz={chunk_sz} caller={caller}"
            )
        if typ == "realloc":
            old = event.get("old_ptr", "0x0")
            moved = event.get("moved", False)
            return (
                f"[realloc] old={old} size={HeapAnalyzer._hex(total)} "
                f"new={user} chunk_addr={chunk} chunk_sz={chunk_sz} "
                f"moved={moved} caller={caller}"
            )
        return (
            f"[malloc] size={HeapAnalyzer._hex(total)} user={user} "
            f"chunk_addr={chunk} chunk_sz={chunk_sz} caller={caller}"
        )

    @staticmethod
    def _format_free_event(event: dict) -> str:
        user = event.get("user", event.get("ptr", "0x0"))
        chunk = event.get("chunk_addr", "0x0")
        chunk_sz = HeapAnalyzer._hex(event.get("chunk_size", event.get("size", 0)))
        caller = event.get("caller", "")
        return f"[free] user={user} chunk_addr={chunk} chunk_sz={chunk_sz} caller={caller}"

    @staticmethod
    def format_snapshot_summary(snapshot: dict) -> str:
        """Format snapshot into a human-readable summary.

        Args:
            snapshot: Parsed snapshot dict.

        Returns:
            Formatted multi-line summary string.
        """
        if "error" in snapshot:
            return f"Error: {snapshot['error']}"

        lines = []
        lines.append(f"Heap Snapshot: {snapshot.get('active_count', '?')} active chunks")
        lines.append(
            f"Total allocs: {snapshot.get('total_allocs', '?')}, "
            f"Total frees: {snapshot.get('total_frees', '?')}"
        )
        if snapshot.get("schema_version"):
            lines.append(
                f"Schema: v{snapshot.get('schema_version')} "
                f"arch={snapshot.get('arch', '?')} ptr_size={snapshot.get('ptr_size', '?')}"
            )
        if snapshot.get("active_by_action"):
            lines.append(f"Active by action: {snapshot['active_by_action']}")

        chunks = snapshot.get("active_chunks", [])
        if chunks:
            lines.append("Active chunks:")
            for c in chunks[:50]:  # Limit display to first 50
                lines.append(
                    f"  {c['ptr']} | req: {hex(c.get('size', 0))} | "
                    f"chunk: {c.get('chunk_addr', '?')} | "
                    f"chunk_size: {hex(c.get('chunk_size', 0))} | "
                    f"from: {c.get('action', '?')}"
                )
            if len(chunks) > 50:
                lines.append(f"  ... and {len(chunks) - 50} more")

        return "\n".join(lines)
