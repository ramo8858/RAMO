"""Bounded ARM64 normal-flow and register semantics for private SA-4."""

from collections import deque
from dataclasses import dataclass

from ramo.tests.dart_snapshot_sa3_arm64 import witness


_TRANSFERS = frozenset({"direct-call", "direct-branch", "conditional-branch", "indirect-call",
                        "indirect-branch", "return", "unknown-instruction", "unsupported-control"})
_ORDINARY = frozenset({
    "add", "adds", "and", "ands", "asr", "bic", "bics", "cmp", "cmn", "csel", "cset", "csinc", "eor",
    "fadd", "fcmp", "fcvt", "fdiv", "fmov", "fmul", "fsub", "ldp", "ldr", "ldrb", "ldrh", "ldrsb",
    "ldrsh", "ldrsw", "ldur", "ldurb", "ldurh", "lsl", "lsr", "madd", "mov", "movk", "movn", "movz",
    "mul", "neg", "nop", "orr", "sbfiz", "sdiv", "smull", "stp", "str", "strb", "strh", "stur",
    "sturb", "sturh", "sub", "subs", "sxtb", "sxth", "sxtw", "tst", "ubfiz", "ubfx", "udiv",
})


@dataclass(frozen=True)
class Value:
    kind: str
    number: int | None = None

    def evidence(self):
        return {"kind": self.kind, "value": self.number}


_CONFLICT = Value("conflicting")
_UNKNOWN = Value("unknown")


def _operation(word, info):
    rd, rn, rm = word & 31, (word >> 5) & 31, (word >> 16) & 31
    width = 64 if word >> 31 else 32
    if info["kind"] in ("pc-relative-page", "pc-relative-address"):
        return {"op": "address", "dst": rd, "width": 64, "value": info["target"]}
    if word & 0xFF000000 in (0x18000000, 0x58000000, 0x98000000):
        return {"op": "load-literal", "dst": rd, "address": info["target"]}
    if word & 0x1F800000 == 0x12800000:
        variant, shift = (word >> 29) & 3, ((word >> 21) & 3) * 16
        if variant in (0, 2, 3) and shift < width:
            return {"op": {0: "movn", 2: "movz", 3: "movk"}[variant], "dst": rd, "width": width,
                    "value": (word >> 5) & 0xFFFF, "shift": shift}
    if word & 0x7FE0FFE0 == 0x2A0003E0:
        return {"op": "copy", "dst": rd, "src": rm, "width": width}
    if word & 0x3F800000 == 0x11000000:
        return {"op": "sub" if word & (1 << 30) else "add", "dst": rd, "src": rn, "width": width,
                "value": ((word >> 10) & 0xFFF) << (12 if word & (1 << 22) else 0)}
    if word & 0x3FE0FC00 == 0x0B000000:
        return {"op": "sub-register" if word & (1 << 30) else "add-register", "dst": rd, "src": rn,
                "rhs": rm, "width": width}
    transfer = word & 0xFFC00000
    if transfer in (0xF9400000, 0xF9000000, 0xB9400000, 0xB9000000):
        size = 8 if transfer & (1 << 30) else 4
        return {"op": "load" if transfer & (1 << 22) else "store", "reg": rd, "base": rn,
                "displacement": ((word >> 10) & 0xFFF) * size, "size": size}
    if word == 0xD503201F:
        return {"op": "nop"}
    return {"op": "unsupported"}


def lift(raw, pc, detail):
    """Use exact encodings for modeled operations after Capstone accepts a word."""
    word = int.from_bytes(raw, "little")
    if detail is None:
        return {"bytes": raw.hex(), "decode": "unknown", "flow": {"kind": "unknown-instruction"},
                "ir": {"op": "unsupported"}}
    info = witness(word, pc)
    kind = info["kind"]
    if kind in _TRANSFERS:
        return {"bytes": raw.hex(), "decode": "decoded", "flow": info, "ir": {"op": kind}}
    ir = _operation(word, info)
    flow = "next" if ir["op"] != "unsupported" or detail["mnemonic"] in _ORDINARY else "unsupported-control"
    return {"bytes": raw.hex(), "decode": "decoded", "flow": {"kind": flow}, "ir": ir}


def _cfg(words, start, upper_end, entries):
    sample_end = start + 4 * len(words)

    def successor(pc):
        if not 0 <= pc < 1 << 64 or pc % 4:
            return "invalid-target"
        if start <= pc < sample_end:
            return "sampled"
        if sample_end <= pc < upper_end:
            return "unsampled"
        return "outside-range"

    leaders = {start, *(pc for pc in entries if successor(pc) == "sampled")}
    for index, word in enumerate(words):
        pc = start + index * 4
        info = word["flow"]
        kind = info["kind"]
        if kind in ("direct-branch", "conditional-branch") and successor(info["target"]) == "sampled":
            leaders.add(info["target"])
        if kind in _TRANSFERS and pc + 4 < sample_end:
            leaders.add(pc + 4)

    blocks = {}
    ordered = sorted(leaders) if words else []
    for lo, hi in zip(ordered, [*ordered[1:], sample_end] if ordered else [], strict=True):
        last_pc = hi - 4
        info = words[(last_pc - start) // 4]["flow"]
        kind = info["kind"]
        edges = []
        if kind in ("direct-branch", "conditional-branch"):
            target = info["target"]
            edges.append({"kind": "branch" if kind == "direct-branch" else "taken", "target": target,
                          "status": successor(target)})
        if kind in ("next", "conditional-branch", "direct-call", "indirect-call"):
            edge = {"next": "fallthrough", "conditional-branch": "not-taken", "direct-call": "call-continuation",
                    "indirect-call": "call-continuation"}[kind]
            edges.append({"kind": edge, "target": hi, "status": successor(hi)})
        if kind in ("return", "indirect-branch", "unknown-instruction", "unsupported-control"):
            edges.append({"kind": kind, "target": None, "status": "terminal" if kind == "return" else "unavailable"})
        blocks[lo] = {"start": lo, "end": hi, "successors": edges}
    return blocks


def _reachable(blocks, entries):
    pending = list(set(entries).intersection(blocks))
    seen = set(pending)
    while pending:
        for edge in blocks[pending.pop()]["successors"]:
            target = edge["target"]
            if edge["status"] == "sampled" and target not in seen:
                seen.add(target)
                pending.append(target)
    return seen


def _join(left, right):
    return {reg: value if value == right[reg] else _CONFLICT for reg, value in left.items() if reg in right}


def _write(state, reg, value, width=64):
    if reg == 31:
        return
    if value is None or (width == 32 and value.kind in ("address", "pool-candidate")):
        state.pop(reg, None)
    elif value.kind in ("constant", "address"):
        state[reg] = Value(value.kind, value.number % (1 << width))
    else:
        state[reg] = value


def _arithmetic(left, right, subtract):
    if left is None or right is None:
        return None
    if _CONFLICT in (left, right):
        return _CONFLICT
    if (left.kind not in ("constant", "address") or right.kind != "constant"):
        return None
    result = left.number - right.number if subtract else left.number + right.number
    return Value(left.kind, result)


def _transfer(ir, state):
    op = ir["op"]
    fact = None
    if op in ("movz", "movn", "movk"):
        new_bits = ir["value"] << ir["shift"]
        value = Value("constant", new_bits if op == "movz" else ~new_bits)
        if op == "movk":
            previous = state.get(ir["dst"])
            value = (Value("constant", previous.number & ~(0xFFFF << ir["shift"]) | new_bits)
                     if previous and previous.kind == "constant" else None)
        _write(state, ir["dst"], value, ir["width"])
    elif op == "address":
        _write(state, ir["dst"], Value("address", ir["value"]), ir["width"])
        fact = {"kind": "pc-address", "address": ir["value"]}
    elif op == "copy":
        src = ir["src"]
        _write(state, ir["dst"], Value("constant", 0) if src == 31 else state.get(src), ir["width"])
    elif op in ("add", "sub", "add-register", "sub-register"):
        if "rhs" in ir:
            lhs = Value("constant", 0) if ir["src"] == 31 else state.get(ir["src"])
            rhs = Value("constant", 0) if ir["rhs"] == 31 else state.get(ir["rhs"])
        else:
            lhs, rhs = state.get(ir["src"]), Value("constant", ir["value"])
        _write(state, ir["dst"], _arithmetic(lhs, rhs, op.startswith("sub")), ir["width"])
    elif op == "load-literal":
        _write(state, ir["dst"], None)
        fact = {"kind": "literal-address", "address": ir["address"]}
    elif op in ("load", "store"):
        base = state.get(ir["base"])
        if base and base.kind in ("constant", "address"):
            fact = {"kind": "memory-address", "operation": op,
                    "address": (base.number + ir["displacement"]) % (1 << 64)}
        candidate = None
        if op == "load":
            if (ir["base"] == 27 and base is None and ir["reg"] not in (27, 31)
                    and ir["size"] == 8 and ir["displacement"] >= 16):
                slot = (ir["displacement"] - 16) // 8
                candidate = Value("pool-candidate", slot)
                fact = {"kind": "pool-candidate", "slot": slot, "reason": "pp-binding-unverified"}
            _write(state, ir["reg"], candidate)
    elif op in ("direct-call", "indirect-call", "unsupported"):
        state.clear()
    return fact


def _solve(words, start, blocks, entries, room):
    inputs = {pc: {} for pc in entries if pc in blocks}
    pending = deque(sorted(inputs))
    queued = set(pending)
    steps = 0
    while pending:
        address = pending.popleft()
        queued.remove(address)
        output = inputs[address].copy()
        block = blocks[address]
        count = (block["end"] - address) // 4
        if steps + count > room:
            return None, steps
        steps += count
        index = (address - start) // 4
        for word in words[index:index + count]:
            _transfer(word["ir"], output)
        for edge in block["successors"]:
            if edge["status"] != "sampled":
                continue
            target = edge["target"]
            state = _join(inputs[target], output) if target in inputs else output.copy()
            if target not in inputs or state != inputs[target]:
                inputs[target] = state
                if target not in queued:
                    pending.append(target)
                    queued.add(target)
    return inputs, steps


def analyze(words, start, upper_end, entries, work_room):
    blocks = _cfg(words, start, upper_end, entries)
    reachable = _reachable(blocks, entries)
    inputs, steps = _solve(words, start, blocks, entries, work_room)
    xrefs, register_values = [], {}
    for key, block in blocks.items():
        block["reachable"] = key in reachable
        if inputs is None or key not in inputs:
            continue
        state = inputs[key].copy()
        for pc in range(key, block["end"], 4):
            word = words[(pc - start) // 4]
            if word["flow"]["kind"] in ("direct-call", "indirect-call"):
                register_values[pc] = {f"x{i}": state.get(i, _UNKNOWN).evidence() for i in range(8)}
            fact = _transfer(word["ir"], state)
            if fact:
                xrefs.append({"site": pc, **fact})
    return list(blocks.values()), xrefs, register_values, steps, inputs is not None
