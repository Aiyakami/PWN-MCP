"""GDB Python Plugin - Action-based heap logger for CTF Debugger.

Loaded with: gdb -x heap_logger.py <binary>

Features adapted from mature heaplog.py:
- x86_64/i386 ABI-aware argument and return-value extraction
- raw/pending libc breakpoints for malloc/calloc/realloc/free
- user pointer -> chunk header conversion and chunk size field reading
- caller resolution to main-program call sites
- action-scoped delta JSON and full active heap snapshot JSON

Custom GDB commands:
    heap-begin <action_id>  - Start tracking a new action
    heap-end                - End current action, write /tmp/heap_delta.json
    heap-snapshot           - Export /tmp/heap_snapshot.json
    heap-status             - Show current statistics
    heap-config             - Show runtime config
"""

import gdb
import json
import os
import time

OUTPUT_DIR = "/tmp"
DELTA_FILE = os.path.join(OUTPUT_DIR, "heap_delta.json")
SNAPSHOT_FILE = os.path.join(OUTPUT_DIR, "heap_snapshot.json")
TEXT_LOG_FILE = os.path.join(OUTPUT_DIR, "heaplog.txt")
BINS_FILE = os.path.join(OUTPUT_DIR, "heap_bins.json")
TRACK_FILE = os.path.join(OUTPUT_DIR, "heap_track.json")
REQUEST_FILE = os.path.join(OUTPUT_DIR, "request_timeline.json")
MEMSNAP_FILE = os.path.join(OUTPUT_DIR, "mem_snapshots.json")
PROBES_FILE = os.path.join(OUTPUT_DIR, "probes.json")


# Tunables.  Keep defaults useful for CTF heap layout work.
MIN_SIZE = int(os.environ.get("HEAPLOG_MIN_SIZE", "0"), 0)
TRACK_ONLY_PROGRAM_CALLERS = os.environ.get("HEAPLOG_ALL_CALLERS", "0") != "1"
LOG_FREE_NULL = False

try:
    PTR_SIZE = int(gdb.parse_and_eval("sizeof(void*)"))
except Exception:
    PTR_SIZE = 8
IS_64 = PTR_SIZE == 8
MASK = (1 << (PTR_SIZE * 8)) - 1

CALLER_CACHE = {}
MAPPING_CACHE = []       # [(start, end, objfile, basename)]
PROGRAM_RANGES = []      # [(start, end)]
MAPPING_BUILT = False


def V(expr):
    return int(gdb.parse_and_eval(expr)) & MASK


def safe_int(expr, default=0):
    try:
        return V(expr)
    except Exception:
        return default


def read_ptr(addr):
    try:
        typ = "unsigned long long" if IS_64 else "unsigned int"
        return int(gdb.parse_and_eval(f"*({typ}*)({addr:#x})")) & MASK
    except Exception:
        return 0


def arg(n):
    if IS_64:
        regs = ["$rdi", "$rsi", "$rdx", "$rcx", "$r8", "$r9"]
        return safe_int(regs[n])
    # i386 cdecl at real function entry: [esp]=ret, [esp+4]=arg0.
    return read_ptr(safe_int("$esp") + 4 * (n + 1))


def retaddr():
    return read_ptr(safe_int("$rsp" if IS_64 else "$esp"))


def ret_value():
    return safe_int("$rax" if IS_64 else "$eax")


def user_to_chunk(user_ptr):
    if not user_ptr:
        return 0
    return (user_ptr - (0x10 if IS_64 else 0x8)) & MASK


def read_chunk_size(chunk_addr):
    """Read glibc malloc chunk size field, including flag bits."""
    if not chunk_addr:
        return 0
    try:
        typ = "unsigned long long" if IS_64 else "unsigned int"
        return int(gdb.parse_and_eval(f"*({typ}*)({chunk_addr:#x} + {PTR_SIZE})")) & MASK
    except Exception:
        return 0


def build_mapping_cache():
    global MAPPING_CACHE, PROGRAM_RANGES, MAPPING_BUILT
    MAPPING_CACHE = []
    PROGRAM_RANGES = []
    prog_path = gdb.current_progspace().filename or ""
    prog_base = os.path.basename(prog_path)
    try:
        output = gdb.execute("info proc mappings", to_string=True)
        for line in output.splitlines():
            parts = line.split()
            if len(parts) < 5:
                continue
            try:
                start = int(parts[0], 16)
                end = int(parts[1], 16)
            except Exception:
                continue
            objfile = parts[-1]
            if objfile.startswith("0x") or objfile.startswith("["):
                continue
            base = os.path.basename(objfile)
            MAPPING_CACHE.append((start, end, objfile, base))
            is_prog = False
            if prog_path:
                try:
                    is_prog = os.path.samefile(objfile, prog_path)
                except Exception:
                    is_prog = objfile == prog_path
            if not is_prog and prog_base:
                is_prog = base == prog_base
            if is_prog:
                PROGRAM_RANGES.append((start, end))
    except Exception:
        pass
    MAPPING_BUILT = True


def mapping_for_addr(addr):
    global MAPPING_BUILT
    if not MAPPING_BUILT:
        build_mapping_cache()
    for m in MAPPING_CACHE:
        if m[0] <= addr < m[1]:
            return m
    build_mapping_cache()
    for m in MAPPING_CACHE:
        if m[0] <= addr < m[1]:
            return m
    return None


def find_so_for_addr(addr):
    m = mapping_for_addr(addr)
    return m[3] if m else None


def is_libc_basename(name):
    base = os.path.basename(name or "")
    return base.startswith("libc.so") or base.startswith("libc-")


def is_libc_addr(addr):
    m = mapping_for_addr(addr)
    return bool(m and is_libc_basename(m[3]))


def current_pc():
    try:
        return V("$pc")
    except Exception:
        try:
            return int(gdb.newest_frame().pc()) & MASK
        except Exception:
            return 0


def in_libc_breakpoint():
    # Pending by-name breakpoints can occasionally resolve to non-libc helpers.
    # If mappings are unavailable early, do not block; otherwise require libc.
    pc = current_pc()
    m = mapping_for_addr(pc)
    return True if m is None else is_libc_basename(m[3])


def is_program_addr(addr):
    global MAPPING_BUILT
    if not addr:
        return False
    if not MAPPING_BUILT:
        build_mapping_cache()
    for start, end in PROGRAM_RANGES:
        if start <= addr < end:
            return True
    build_mapping_cache()
    for start, end in PROGRAM_RANGES:
        if start <= addr < end:
            return True
    return False


def program_caller():
    """Return first call site in the main program, or 0 if not found."""
    try:
        frame = gdb.newest_frame()
        if frame:
            frame = frame.older()
        while frame:
            pc = int(frame.pc()) & MASK
            if is_program_addr(pc):
                site = (pc - 1) & MASK
                return site if is_program_addr(site) else pc
            frame = frame.older()
    except Exception:
        pass
    ra = retaddr()
    if is_program_addr(ra):
        site = (ra - 1) & MASK
        return site if is_program_addr(site) else ra
    return 0


def resolve_caller(addr):
    if not addr:
        return "0x0"
    if addr in CALLER_CACHE:
        return CALLER_CACHE[addr]
    try:
        sym = gdb.execute("info symbol %#x" % addr, to_string=True).strip()
    except Exception:
        sym = ""
    if sym and "No symbol" not in sym:
        try:
            left_right = sym.split(" in section ")
            func_part = left_right[0]
            so_name = ""
            if len(left_right) >= 2:
                of_split = left_right[1].split(" of ")
                so_name = os.path.basename(of_split[-1]) if len(of_split) >= 2 else ""
            resolved = "%#x <%s%s>" % (addr, func_part, (" @ " + so_name) if so_name else "")
        except Exception:
            resolved = "%#x (%s)" % (addr, sym)
    else:
        so_name = find_so_for_addr(addr)
        resolved = "%#x [@ %s]" % (addr, so_name) if so_name else "%#x" % addr
    CALLER_CACHE[addr] = resolved
    return resolved


def entry_break_spec(name, libc_aliases=()):
    """Prefer raw libc entry address; fallback to pending private libc symbol."""
    for sym in list(libc_aliases) + [name]:
        for expr in (f"(void *)&{sym}", f"(void *){sym}"):
            try:
                addr = V(expr)
                if addr and is_libc_addr(addr):
                    return "*%#x" % addr
            except Exception:
                pass
    return libc_aliases[0] if libc_aliases else name


def text_log(line):
    try:
        with open(TEXT_LOG_FILE, "a") as f:
            f.write(line + "\n")
    except Exception:
        pass


def now_ms():
    return int(time.time() * 1000)



def write_json_file(path, obj):
    try:
        with open(path, "w") as f:
            json.dump(obj, f, indent=2, sort_keys=True)
    except Exception as e:
        text_log("write-json-error %s: %s" % (path, e))


def read_mem_bytes(addr, size):
    try:
        mem = gdb.selected_inferior().read_memory(int(addr), int(size))
        return bytes(mem)
    except Exception:
        return b""


def hexdump_bytes(data, max_len=256):
    data = data[:max_len]
    return data.hex()


def bytes_ascii(data, max_len=256):
    out = []
    for b in data[:max_len]:
        out.append(chr(b) if 32 <= b < 127 else ".")
    return "".join(out)


def chunk_info(chunk_addr, sample_size=0x40):
    chunk_addr = int(chunk_addr) & MASK
    prev_size = read_ptr(chunk_addr) if chunk_addr else 0
    size_field = read_chunk_size(chunk_addr) if chunk_addr else 0
    real_size = size_field & ~0x7
    flags = size_field & 0x7
    fd = read_ptr(chunk_addr + 2 * PTR_SIZE) if chunk_addr else 0
    bk = read_ptr(chunk_addr + 3 * PTR_SIZE) if chunk_addr else 0
    data = read_mem_bytes(chunk_addr, sample_size) if chunk_addr else b""
    return {
        "chunk_addr": hex(chunk_addr),
        "prev_size": prev_size,
        "prev_size_hex": hex(prev_size),
        "size": size_field,
        "size_hex": hex(size_field),
        "real_size": real_size,
        "real_size_hex": hex(real_size),
        "flags": flags,
        "prev_inuse": bool(flags & 1),
        "is_mmapped": bool(flags & 2),
        "non_main_arena": bool(flags & 4),
        "fd": hex(fd),
        "bk": hex(bk),
        "sample_hex": hexdump_bytes(data),
        "sample_ascii": bytes_ascii(data),
    }


def main_arena_addr():
    for expr in ("&main_arena", "(void *)&main_arena"):
        try:
            return V(expr)
        except Exception:
            pass
    return 0


def safe_walk_singly(head, limit=64):
    out = []
    seen = set()
    cur = head
    while cur and cur not in seen and len(out) < limit:
        seen.add(cur)
        ci = chunk_info(cur, 0x20)
        out.append(ci)
        cur = read_ptr(cur + 2 * PTR_SIZE)  # fd
    return out


def safe_walk_doubly(bin_hdr, limit=96):
    out = []
    seen = set([bin_hdr])
    cur = read_ptr(bin_hdr)
    while cur and cur not in seen and len(out) < limit:
        seen.add(cur)
        ci = chunk_info(cur, 0x20)
        out.append(ci)
        cur = read_ptr(cur + 2 * PTR_SIZE)  # fd
    return out


def dump_bins():
    """Best-effort glibc malloc_state dump, tuned for i386 glibc 2.12/2.17 and x64 fallback."""
    arena = main_arena_addr()
    res = {
        "schema_version": 1,
        "arch": "x86_64" if IS_64 else "i386",
        "ptr_size": PTR_SIZE,
        "main_arena": hex(arena) if arena else "0x0",
        "fastbins": {},
        "unsorted": [],
        "smallbins": [],
        "largebins": [],
        "notes": [],
    }
    if not arena:
        res["notes"].append("main_arena symbol unavailable; load libc symbols or use a debug glibc")
        return res
    fast_off = 0x10 if IS_64 else 0x8
    bins_base = arena + (0x70 if IS_64 else 0x38)
    for i in range(10):
        head = read_ptr(arena + fast_off + i * PTR_SIZE)
        if head:
            res["fastbins"][hex(head)] = {
                "index": i,
                "size_class_hint": hex((i + 2) * (2 * PTR_SIZE)),
                "chunks": safe_walk_singly(head, 64),
            }
    # bin 1 is unsorted; bin headers are fd/bk pairs.
    for idx in range(1, 64):
        hdr = bins_base + (idx - 1) * (2 * PTR_SIZE)
        chunks = safe_walk_doubly(hdr, 96)
        if not chunks:
            continue
        entry = {"index": idx, "bin_header": hex(hdr), "chunks": chunks}
        if idx == 1:
            res["unsorted"].append(entry)
        elif idx < 32:
            res["smallbins"].append(entry)
        else:
            res["largebins"].append(entry)
    return res


def find_chunk_in_bins(addr):
    target = int(addr) & MASK
    bins = dump_bins()
    matches = []
    for head, fb in bins.get("fastbins", {}).items():
        for ch in fb.get("chunks", []):
            if int(ch["chunk_addr"], 16) == target:
                matches.append({"kind": "fastbin", "index": fb.get("index"), "head": head, "chunk": ch})
    for kind in ("unsorted", "smallbins", "largebins"):
        for b in bins.get(kind, []):
            for ch in b.get("chunks", []):
                if int(ch["chunk_addr"], 16) == target:
                    matches.append({"kind": kind, "index": b.get("index"), "bin_header": b.get("bin_header"), "chunk": ch})
    return {"addr": hex(target), "matches": matches, "found": bool(matches), "bins": bins}


def diff_bytes(old, new):
    diffs = []
    n = min(len(old), len(new))
    i = 0
    while i < n:
        if old[i] == new[i]:
            i += 1
            continue
        start = i
        while i < n and old[i] != new[i]:
            i += 1
        diffs.append({
            "offset": start,
            "old_bytes": old[start:i].hex(),
            "new_bytes": new[start:i].hex(),
            "old_ascii": bytes_ascii(old[start:i]),
            "new_ascii": bytes_ascii(new[start:i]),
            "old_u32": int.from_bytes(old[start:start+4].ljust(4, b"\x00"), "little") if start + 4 <= len(old) else None,
            "new_u32": int.from_bytes(new[start:start+4].ljust(4, b"\x00"), "little") if start + 4 <= len(new) else None,
        })
    return diffs

class HeapTracker:
    def __init__(self):
        self.current_action = None
        self.action_events = []
        self.global_allocs = {}  # user_hex -> metadata
        self.total_allocs = 0
        self.total_frees = 0
        self.total_realloc_moves = 0
        self.requests = {}
        self.current_request = None
        self.tracked_chunks = {}
        self.mem_snaps = {}

    def begin_action(self, action_id):
        self.current_action = action_id
        self.action_events = []
        if action_id not in self.requests:
            self.begin_request(action_id)

    def _append_event(self, ev):
        ev["ts_ms"] = now_ms()
        ev["request_label"] = self.current_request or self.current_action or "unknown"
        if self.current_action:
            self.action_events.append(ev)
        if self.current_request:
            rec = self.requests.setdefault(self.current_request, {"label": self.current_request, "events": [], "start_ts_ms": ev["ts_ms"]})
            rec.setdefault("events", []).append(ev)
        self.update_tracked("event", ev)
        text_log(json.dumps(ev, sort_keys=True))

    def begin_request(self, label):
        self.current_request = label
        self.current_action = label
        self.action_events = []
        self.requests[label] = {"label": label, "start_ts_ms": now_ms(), "events": [], "status": "active"}
        self.update_tracked("begin_request", {"type": "request_begin", "action": label, "request_label": label})
        write_json_file(REQUEST_FILE, {"current_request": self.current_request, "requests": self.requests})

    def end_request(self, label=None):
        label = label or self.current_request or self.current_action
        if not label:
            return None
        rec = self.requests.setdefault(label, {"label": label, "events": []})
        rec["end_ts_ms"] = now_ms()
        rec["status"] = "ended"
        rec["event_count"] = len(rec.get("events", []))
        self.update_tracked("end_request", {"type": "request_end", "action": label, "request_label": label})
        write_json_file(REQUEST_FILE, {"current_request": self.current_request, "requests": self.requests})
        if self.current_request == label:
            self.current_request = None
        if self.current_action == label:
            # keep action_events available until heap-end, but stop attribution drift
            pass
        return rec

    def track_chunk(self, addr, size=0x400):
        addr = int(addr) & MASK
        data = read_mem_bytes(addr, int(size))
        st = {
            "addr": hex(addr), "size": int(size), "created_ts_ms": now_ms(),
            "last_bytes_hex": data.hex(), "history": []
        }
        self.tracked_chunks[hex(addr)] = st
        self.update_tracked("track", {"type": "track", "chunk_addr": hex(addr), "request_label": self.current_request or self.current_action or "unknown"})
        self.write_tracked()
        return st

    def untrack_chunk(self, addr):
        return self.tracked_chunks.pop(hex(int(addr) & MASK), None)

    def update_tracked(self, reason, ev=None):
        changed = False
        for key, st in list(self.tracked_chunks.items()):
            addr = int(key, 16)
            size = int(st.get("size", 0x400))
            data = read_mem_bytes(addr, size)
            if not data:
                continue
            old = bytes.fromhex(st.get("last_bytes_hex", "")) if st.get("last_bytes_hex") else b""
            diffs = diff_bytes(old, data) if old else []
            ci = chunk_info(addr, min(size, 0x80))
            bm = find_chunk_in_bins(addr)
            hist = {
                "ts_ms": now_ms(), "reason": reason, "event": ev or {},
                "chunk": ci, "bin_membership": [{k: m.get(k) for k in ("kind", "index", "head", "bin_header") if k in m} for m in bm.get("matches", [])],
                "diffs": diffs[:64], "diff_count": len(diffs),
            }
            st.setdefault("history", []).append(hist)
            st["history"] = st["history"][-200:]
            st["last"] = hist
            st["last_bytes_hex"] = data.hex()
            changed = True
        if changed:
            self.write_tracked()

    def write_tracked(self):
        write_json_file(TRACK_FILE, {"schema_version": 1, "tracked_chunks": self.tracked_chunks})

    def on_alloc(self, typ, user, request_size, caller, extra=None):
        if not user or request_size < MIN_SIZE:
            return
        chunk = user_to_chunk(user)
        chunk_size = read_chunk_size(chunk)
        ev = {
            "type": typ,
            "ptr": hex(user),
            "user": hex(user),
            "chunk_addr": hex(chunk),
            "chunk_size": chunk_size,
            "chunk_size_hex": hex(chunk_size),
            "size": request_size,
            "request_size": request_size,
            "request_size_hex": hex(request_size),
            "caller_addr": hex(caller) if caller else "0x0",
            "caller": resolve_caller(caller),
            "action": self.current_action or "unknown",
        }
        if extra:
            ev.update(extra)
        self.global_allocs[hex(user)] = {
            "ptr": hex(user),
            "user": hex(user),
            "chunk_addr": hex(chunk),
            "chunk_size": chunk_size,
            "size": request_size,
            "type": typ,
            "action": self.current_action or "unknown",
            "caller_addr": ev["caller_addr"],
            "caller": ev["caller"],
        }
        self.total_allocs += 1
        self._append_event(ev)

    def on_realloc(self, old_user, new_user, request_size, old_chunk_size, caller):
        moved = bool(old_user and new_user and old_user != new_user)
        if moved:
            old_hex = hex(old_user)
            old_meta = self.global_allocs.pop(old_hex, {})
            self.total_frees += 1
            self.total_realloc_moves += 1
            self._append_event({
                "type": "free",
                "subtype": "realloc_old",
                "ptr": old_hex,
                "user": old_hex,
                "chunk_addr": hex(user_to_chunk(old_user)),
                "chunk_size": old_chunk_size or old_meta.get("chunk_size", 0),
                "size": old_meta.get("size", 0),
                "caller_addr": hex(caller) if caller else "0x0",
                "caller": resolve_caller(caller),
                "action": self.current_action or "unknown",
            })
        self.on_alloc("realloc", new_user, request_size, caller, {
            "old_ptr": hex(old_user) if old_user else "0x0",
            "old_chunk_size": old_chunk_size,
            "moved": moved,
        })

    def on_free(self, user, caller):
        if not user and not LOG_FREE_NULL:
            return
        chunk = user_to_chunk(user)
        actual_chunk_size = read_chunk_size(chunk) if user else 0
        meta = self.global_allocs.pop(hex(user), {}) if user else {}
        ev = {
            "type": "free",
            "ptr": hex(user),
            "user": hex(user),
            "chunk_addr": hex(chunk),
            "chunk_size": actual_chunk_size or meta.get("chunk_size", 0),
            "chunk_size_hex": hex(actual_chunk_size or meta.get("chunk_size", 0)),
            "size": meta.get("size", 0),
            "request_size": meta.get("size", 0),
            "caller_addr": hex(caller) if caller else "0x0",
            "caller": resolve_caller(caller),
            "action": self.current_action or "unknown",
        }
        self.total_frees += 1
        self._append_event(ev)

    def end_action(self):
        if self.current_action is None:
            return None
        allocs = [e for e in self.action_events if e["type"] in ("malloc", "calloc", "realloc")]
        frees = [e for e in self.action_events if e["type"] == "free"]
        by_type = {}
        for e in allocs:
            by_type[e["type"]] = by_type.get(e["type"], 0) + 1
        active_from_action = [c for c in self.global_allocs.values() if c.get("action") == self.current_action]
        delta = {
            "schema_version": 2,
            "arch": "x86_64" if IS_64 else "i386",
            "ptr_size": PTR_SIZE,
            "action_id": self.current_action,
            "events": self.action_events,
            "delta": {
                "new_allocs": len(allocs),
                "new_frees": len(frees),
                "alloc_by_type": by_type,
                "alloc_details": allocs,
                "free_details": frees,
                "active_from_action": active_from_action,
            },
            "summary": self._summary(allocs, frees, by_type),
            "cumulative": {
                "total_allocs": self.total_allocs,
                "total_frees": self.total_frees,
                "total_realloc_moves": self.total_realloc_moves,
                "active_chunks": len(self.global_allocs),
            },
        }
        with open(DELTA_FILE, "w") as f:
            json.dump(delta, f, indent=2, sort_keys=True)
        if self.current_request == self.current_action:
            self.end_request(self.current_action)
        self.current_action = None
        self.action_events = []
        return delta

    def snapshot(self):
        chunks = sorted(self.global_allocs.values(), key=lambda c: int(c["ptr"], 16))
        by_action = {}
        for c in chunks:
            by_action[c.get("action", "unknown")] = by_action.get(c.get("action", "unknown"), 0) + 1
        snapshot = {
            "schema_version": 2,
            "arch": "x86_64" if IS_64 else "i386",
            "ptr_size": PTR_SIZE,
            "active_chunks": chunks,
            "active_by_action": by_action,
            "total_allocs": self.total_allocs,
            "total_frees": self.total_frees,
            "total_realloc_moves": self.total_realloc_moves,
            "active_count": len(chunks),
        }
        with open(SNAPSHOT_FILE, "w") as f:
            json.dump(snapshot, f, indent=2, sort_keys=True)
        return snapshot

    def _summary(self, allocs, frees, by_type):
        parts = []
        if allocs:
            parts.append("+%d allocs %s" % (len(allocs), by_type))
        if frees:
            parts.append("-%d frees" % len(frees))
        return "%s: %s" % (self.current_action, ", ".join(parts) if parts else "no heap changes")


tracker = HeapTracker()


class RetBP(gdb.FinishBreakpoint):
    def __init__(self, name, info):
        super().__init__(gdb.newest_frame(), internal=True)
        self.silent = True
        self.name = name
        self.info = info

    def stop(self):
        user = ret_value()
        caller = self.info.get("caller", 0)
        if TRACK_ONLY_PROGRAM_CALLERS and not caller:
            return False
        try:
            if self.name == "malloc":
                tracker.on_alloc("malloc", user, self.info["size"], caller)
            elif self.name == "calloc":
                nmemb = self.info["nmemb"]
                size = self.info["size"]
                tracker.on_alloc("calloc", user, nmemb * size, caller, {"nmemb": nmemb, "element_size": size})
            elif self.name == "realloc":
                tracker.on_realloc(self.info["old"], user, self.info["size"], self.info["old_chunk_size"], caller)
        except Exception as e:
            text_log("retbp-error %s: %s" % (self.name, e))
        return False

    def out_of_scope(self):
        pass


class MallocBP(gdb.Breakpoint):
    def __init__(self):
        super().__init__(entry_break_spec("malloc", ("__libc_malloc",)), internal=True)
        self.silent = True

    def stop(self):
        if not in_libc_breakpoint():
            return False
        caller = program_caller()
        if TRACK_ONLY_PROGRAM_CALLERS and not caller:
            return False
        RetBP("malloc", {"size": arg(0), "caller": caller})
        return False


class CallocBP(gdb.Breakpoint):
    def __init__(self):
        super().__init__(entry_break_spec("calloc", ("__libc_calloc",)), internal=True)
        self.silent = True

    def stop(self):
        if not in_libc_breakpoint():
            return False
        caller = program_caller()
        if TRACK_ONLY_PROGRAM_CALLERS and not caller:
            return False
        RetBP("calloc", {"nmemb": arg(0), "size": arg(1), "caller": caller})
        return False


class ReallocBP(gdb.Breakpoint):
    def __init__(self):
        super().__init__(entry_break_spec("realloc", ("__libc_realloc",)), internal=True)
        self.silent = True

    def stop(self):
        if not in_libc_breakpoint():
            return False
        caller = program_caller()
        if TRACK_ONLY_PROGRAM_CALLERS and not caller:
            return False
        old = arg(0)
        RetBP("realloc", {
            "old": old,
            "old_chunk_size": read_chunk_size(user_to_chunk(old)) if old else 0,
            "size": arg(1),
            "caller": caller,
        })
        return False


class FreeBP(gdb.Breakpoint):
    def __init__(self):
        super().__init__(entry_break_spec("free", ("__libc_free",)), internal=True)
        self.silent = True

    def stop(self):
        if not in_libc_breakpoint():
            return False
        caller = program_caller()
        if TRACK_ONLY_PROGRAM_CALLERS and not caller:
            return False
        tracker.on_free(arg(0), caller)
        return False


class HeapBeginCommand(gdb.Command):
    def __init__(self):
        super().__init__("heap-begin", gdb.COMMAND_USER)

    def invoke(self, arg_text, from_tty):
        action_id = arg_text.strip()
        if not action_id:
            gdb.write("[HEAP] Error: action_id required\n")
            return
        tracker.begin_action(action_id)
        gdb.write("[HEAP] Begin action: %s\n" % action_id)


class HeapEndCommand(gdb.Command):
    def __init__(self):
        super().__init__("heap-end", gdb.COMMAND_USER)

    def invoke(self, arg_text, from_tty):
        if tracker.current_action is None:
            gdb.write("[HEAP] Error: no active action\n")
            return
        action_id = tracker.current_action
        delta = tracker.end_action()
        gdb.write("[HEAP] End action: %s, delta written to %s\n" % (action_id, DELTA_FILE))
        if delta:
            gdb.write("[HEAP] %s\n" % delta["summary"])


class HeapSnapshotCommand(gdb.Command):
    def __init__(self):
        super().__init__("heap-snapshot", gdb.COMMAND_USER)

    def invoke(self, arg_text, from_tty):
        snapshot = tracker.snapshot()
        gdb.write("[HEAP] Snapshot written to %s (%d active chunks)\n" % (SNAPSHOT_FILE, snapshot["active_count"]))


class HeapStatusCommand(gdb.Command):
    def __init__(self):
        super().__init__("heap-status", gdb.COMMAND_USER)

    def invoke(self, arg_text, from_tty):
        gdb.write("[HEAP] Active chunks: %d, Total allocs: %d, Total frees: %d, realloc moves: %d\n" % (
            len(tracker.global_allocs), tracker.total_allocs, tracker.total_frees, tracker.total_realloc_moves))
        if tracker.current_action:
            gdb.write("[HEAP] Current action: %s, events so far: %d\n" % (tracker.current_action, len(tracker.action_events)))


class HeapConfigCommand(gdb.Command):
    def __init__(self):
        super().__init__("heap-config", gdb.COMMAND_USER)

    def invoke(self, arg_text, from_tty):
        gdb.write("[HEAP] arch=%s ptr_size=%d min_size=%d track_only_program_callers=%s\n" % (
            "x86_64" if IS_64 else "i386", PTR_SIZE, MIN_SIZE, TRACK_ONLY_PROGRAM_CALLERS))
        gdb.write("[HEAP] delta=%s snapshot=%s text_log=%s\n" % (DELTA_FILE, SNAPSHOT_FILE, TEXT_LOG_FILE))



class HeapBinsCommand(gdb.Command):
    def __init__(self):
        super().__init__("heap-bins-json", gdb.COMMAND_USER)
    def invoke(self, arg_text, from_tty):
        res = dump_bins()
        write_json_file(BINS_FILE, res)
        gdb.write("[HEAP] Bins JSON written to %s\n" % BINS_FILE)


class HeapFindChunkCommand(gdb.Command):
    def __init__(self):
        super().__init__("heap-find-chunk", gdb.COMMAND_USER)
    def invoke(self, arg_text, from_tty):
        if not arg_text.strip():
            gdb.write("[HEAP] Error: addr required\n"); return
        res = find_chunk_in_bins(int(arg_text.strip(), 0))
        write_json_file(BINS_FILE, res)
        gdb.write(json.dumps({"addr": res["addr"], "found": res["found"], "matches": res["matches"]}, indent=2) + "\n")


class TrackChunkCommand(gdb.Command):
    def __init__(self):
        super().__init__("track-chunk", gdb.COMMAND_USER)
    def invoke(self, arg_text, from_tty):
        parts = arg_text.split()
        if not parts:
            gdb.write("[HEAP] Error: addr required\n"); return
        size = int(parts[1], 0) if len(parts) > 1 else 0x400
        tracker.track_chunk(int(parts[0], 0), size)
        gdb.write("[HEAP] Tracking chunk %s size=%#x\n" % (parts[0], size))


class UntrackChunkCommand(gdb.Command):
    def __init__(self):
        super().__init__("untrack-chunk", gdb.COMMAND_USER)
    def invoke(self, arg_text, from_tty):
        if not arg_text.strip():
            gdb.write("[HEAP] Error: addr required\n"); return
        tracker.untrack_chunk(int(arg_text.strip(), 0))
        tracker.write_tracked()
        gdb.write("[HEAP] Untracked %s\n" % arg_text.strip())


class TrackedStatusCommand(gdb.Command):
    def __init__(self):
        super().__init__("tracked-chunks-status", gdb.COMMAND_USER)
    def invoke(self, arg_text, from_tty):
        tracker.update_tracked("manual_status", {"type":"manual_status", "request_label": tracker.current_request or tracker.current_action or "unknown"})
        tracker.write_tracked()
        gdb.write("[HEAP] Tracked status written to %s (%d chunks)\n" % (TRACK_FILE, len(tracker.tracked_chunks)))


class RequestBeginCommand(gdb.Command):
    def __init__(self):
        super().__init__("request-begin", gdb.COMMAND_USER)
    def invoke(self, arg_text, from_tty):
        label = arg_text.strip()
        if not label:
            gdb.write("[HEAP] Error: label required\n"); return
        tracker.begin_request(label)
        gdb.write("[HEAP] Begin request: %s\n" % label)


class RequestEndCommand(gdb.Command):
    def __init__(self):
        super().__init__("request-end", gdb.COMMAND_USER)
    def invoke(self, arg_text, from_tty):
        rec = tracker.end_request(arg_text.strip() or None)
        if rec:
            gdb.write("[HEAP] End request: %s events=%d\n" % (rec.get("label"), rec.get("event_count", len(rec.get("events", [])))))
        else:
            gdb.write("[HEAP] Error: no active request\n")


class RequestTimelineCommand(gdb.Command):
    def __init__(self):
        super().__init__("request-timeline", gdb.COMMAND_USER)
    def invoke(self, arg_text, from_tty):
        label = arg_text.strip()
        write_json_file(REQUEST_FILE, {"current_request": tracker.current_request, "requests": tracker.requests})
        if label:
            rec = tracker.requests.get(label, {"label": label, "events": []})
            gdb.write(json.dumps(rec, indent=2, sort_keys=True) + "\n")
        else:
            gdb.write("[HEAP] Request timeline written to %s\n" % REQUEST_FILE)


class MemSnapshotCommand(gdb.Command):
    def __init__(self):
        super().__init__("mem-snapshot", gdb.COMMAND_USER)
    def invoke(self, arg_text, from_tty):
        parts = arg_text.split()
        if len(parts) < 3:
            gdb.write("[HEAP] Error: mem-snapshot <name> <addr> <size>\n"); return
        name, addr_s, size_s = parts[0], parts[1], parts[2]
        addr, size = int(addr_s, 0), int(size_s, 0)
        data = read_mem_bytes(addr, size)
        tracker.mem_snaps[name] = {"name": name, "addr": hex(addr), "size": size, "ts_ms": now_ms(), "hex": data.hex(), "ascii": bytes_ascii(data, size)}
        write_json_file(MEMSNAP_FILE, {"snapshots": tracker.mem_snaps})
        gdb.write("[HEAP] mem snapshot %s addr=%#x size=%#x written to %s\n" % (name, addr, size, MEMSNAP_FILE))


class MemDiffCommand(gdb.Command):
    def __init__(self):
        super().__init__("mem-diff", gdb.COMMAND_USER)
    def invoke(self, arg_text, from_tty):
        parts = arg_text.split()
        if len(parts) < 2:
            gdb.write("[HEAP] Error: mem-diff <name1> <name2>\n"); return
        a, b = tracker.mem_snaps.get(parts[0]), tracker.mem_snaps.get(parts[1])
        if not a or not b:
            gdb.write("[HEAP] Error: snapshot not found\n"); return
        old, new = bytes.fromhex(a["hex"]), bytes.fromhex(b["hex"])
        res = {"old": parts[0], "new": parts[1], "addr_old": a.get("addr"), "addr_new": b.get("addr"), "diffs": diff_bytes(old, new)}
        write_json_file(MEMSNAP_FILE, {"snapshots": tracker.mem_snaps, "last_diff": res})
        gdb.write(json.dumps(res, indent=2, sort_keys=True) + "\n")


PROBES = {}
PROBE_SEQ = 0

class AutoProbe(gdb.Breakpoint):
    def __init__(self, pid, location, commands, auto_continue=True):
        super().__init__(location, internal=False)
        self.silent = True
        self.pid = pid
        self.commands = commands or []
        self.auto_continue = auto_continue
        self.hits = 0
    def stop(self):
        self.hits += 1
        hit = {"id": self.pid, "location": self.location, "ts_ms": now_ms(), "pc": hex(current_pc()), "hit": self.hits, "outputs": []}
        for cmd in self.commands:
            try:
                out = gdb.execute(cmd, to_string=True)
                hit["outputs"].append({"cmd": cmd, "output": out[-8192:]})
            except Exception as e:
                hit["outputs"].append({"cmd": cmd, "error": str(e)})
        meta = PROBES.get(self.pid, {})
        meta.setdefault("hits", []).append(hit)
        meta["hit_count"] = self.hits
        PROBES[self.pid] = meta
        write_json_file(PROBES_FILE, {"probes": PROBES})
        text_log(json.dumps({"type": "probe", "probe_hit": hit}, sort_keys=True))
        return not self.auto_continue

class AddProbeCommand(gdb.Command):
    def __init__(self):
        super().__init__("add-probe-json", gdb.COMMAND_USER)
    def invoke(self, arg_text, from_tty):
        global PROBE_SEQ
        cfg = json.loads(arg_text)
        PROBE_SEQ += 1
        pid = str(PROBE_SEQ)
        bp = AutoProbe(pid, cfg["location"], cfg.get("commands", []), bool(cfg.get("continue", True)))
        PROBES[pid] = {"id": pid, "location": cfg["location"], "commands": cfg.get("commands", []), "continue": bool(cfg.get("continue", True)), "bpnum": bp.number, "hits": []}
        write_json_file(PROBES_FILE, {"probes": PROBES})
        gdb.write(json.dumps(PROBES[pid], indent=2) + "\n")

class RemoveProbeCommand(gdb.Command):
    def __init__(self):
        super().__init__("remove-probe", gdb.COMMAND_USER)
    def invoke(self, arg_text, from_tty):
        pid = arg_text.strip()
        meta = PROBES.pop(pid, None)
        if meta:
            try:
                gdb.execute("delete %s" % meta.get("bpnum"), to_string=True)
            except Exception:
                pass
        write_json_file(PROBES_FILE, {"probes": PROBES})
        gdb.write("[HEAP] removed probe %s\n" % pid)

class ListProbesCommand(gdb.Command):
    def __init__(self):
        super().__init__("list-probes", gdb.COMMAND_USER)
    def invoke(self, arg_text, from_tty):
        write_json_file(PROBES_FILE, {"probes": PROBES})
        gdb.write(json.dumps({"probes": PROBES}, indent=2, sort_keys=True) + "\n")

def setup():
    try:
        gdb.execute("set breakpoint pending on", to_string=True)
    except Exception:
        pass
    try:
        gdb.execute("set follow-fork-mode parent", to_string=True)
        gdb.execute("set detach-on-fork on", to_string=True)
    except Exception:
        pass
    HeapBeginCommand(); HeapEndCommand(); HeapSnapshotCommand(); HeapStatusCommand(); HeapConfigCommand()
    HeapBinsCommand(); HeapFindChunkCommand(); TrackChunkCommand(); UntrackChunkCommand(); TrackedStatusCommand()
    RequestBeginCommand(); RequestEndCommand(); RequestTimelineCommand(); MemSnapshotCommand(); MemDiffCommand()
    AddProbeCommand(); RemoveProbeCommand(); ListProbesCommand()
    MallocBP(); CallocBP(); ReallocBP(); FreeBP()
    gdb.write("[HEAP] Heap logger plugin loaded (schema v2).\n")
    gdb.write("[HEAP] Commands: heap-begin/end, request-begin/end, heap-bins-json, track-chunk, mem-snapshot/diff, add-probe-json\n")
    text_log("[+] heap_logger loaded arch=%s ptr_size=%d" % ("x86_64" if IS_64 else "i386", PTR_SIZE))


setup()
