"""Bounded ARM64 instruction witnesses and optional pinned Capstone detail."""

from importlib import metadata


CAPSTONE_VERSION = "5.0.6"


def _signed(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def witness(word: int, address: int) -> dict:
    """Recognize selected fixed encodings independently of a disassembler."""
    if word & 0x7C000000 == 0x14000000:
        kind = "direct-call" if word >> 31 else "direct-branch"
        return {"kind": kind, "target": address + 4 * _signed(word & 0x3FFFFFF, 26)}
    if word & 0xFF000010 == 0x54000000 or word & 0x7E000000 == 0x34000000:
        return {"kind": "conditional-branch", "target": address + 4 * _signed((word >> 5) & 0x7FFFF, 19)}
    if word & 0x7E000000 == 0x36000000:
        return {"kind": "conditional-branch", "target": address + 4 * _signed((word >> 5) & 0x3FFF, 14)}
    kind = {0xD61F0000: "indirect-branch", 0xD63F0000: "indirect-call",
            0xD65F0000: "return"}.get(word & 0xFFFFFC1F)
    if kind:
        return {"kind": kind, "register": (word >> 5) & 31}
    if word & 0x1F000000 == 0x10000000:
        delta = _signed(((word >> 5) & 0x7FFFF) * 4 + ((word >> 29) & 3), 21)
        page = bool(word >> 31)
        return {"kind": "pc-relative-page" if page else "pc-relative-address",
                "target": (address & -4096) + delta * 4096 if page else address + delta}
    if word & 0x3B000000 == 0x18000000:
        return {"kind": "pc-relative-literal", "target": address + 4 * _signed((word >> 5) & 0x7FFFF, 19)}
    # ARM64 Dart uses untagged PP=x27 and 8-byte entries after a 16-byte header.
    if word & 0xFFC003E0 == 0xF9400360:
        displacement = ((word >> 10) & 0xFFF) * 8
        if displacement >= 16:
            return {"kind": "pool-load-candidate", "slot": (displacement - 16) // 8}
    return {"kind": "unclassified"}


def load_capstone():
    if metadata.version("capstone") != CAPSTONE_VERSION:
        raise ValueError("sa3-capstone-version-unsupported")
    import capstone
    from capstone import arm64

    if capstone.cs_version()[:2] != (5, 0) or getattr(capstone, "__version__", None) != CAPSTONE_VERSION:
        raise ValueError("sa3-capstone-version-unsupported")
    try:
        engine = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        engine.detail = True
    except capstone.CsError:
        raise ValueError("sa3-capstone-initialization-failed") from None

    def decode(raw: bytes, address: int) -> dict | None:
        try:
            instruction = next(engine.disasm(raw, address, count=1), None)
            if instruction is None:
                return None
            if instruction.size != 4 or instruction.address != address or bytes(instruction.bytes) != raw:
                raise ValueError("sa3-capstone-instruction-mismatch")
            operands = []
            for operand in instruction.operands:
                if operand.type == arm64.ARM64_OP_REG:
                    detail = {"type": "register", "register": instruction.reg_name(operand.reg)}
                elif operand.type == arm64.ARM64_OP_IMM:
                    detail = {"type": "immediate", "value": operand.imm}
                elif operand.type == arm64.ARM64_OP_MEM:
                    detail = {"type": "memory", "base": instruction.reg_name(operand.mem.base),
                              "index": instruction.reg_name(operand.mem.index), "displacement": operand.mem.disp}
                elif operand.type == arm64.ARM64_OP_FP:
                    detail = {"type": "floating-point", "value": operand.fp}
                else:
                    detail = {"type": "other", "decoder_type": operand.type}
                if operand.shift.type:
                    detail["shift"] = {"type": operand.shift.type, "value": operand.shift.value}
                if operand.ext:
                    detail["extension"] = operand.ext
                operands.append(detail)
            return {"mnemonic": instruction.mnemonic, "operand_text": instruction.op_str, "operands": operands}
        except capstone.CsError:
            raise ValueError("sa3-capstone-decode-failed") from None

    return decode
