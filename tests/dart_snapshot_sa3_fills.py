"""Additional source-pinned fills for the private SA-3 reader."""

from ramo.tests import evaluate_dart_snapshot_sa2 as sa2


_POOL_LIMIT = 131_072
_INSTANCE_FIELD_LIMIT = 524_288
_HASH_FIELDS = ("type_arguments", "hash_mask", "data", "used_data", "deleted_keys")
_FIXED = {
    6: ("PatchClass", ("wrapped_class", "script"), ()),
    8: ("TypeParameters", ("names", "flags", "bounds", "defaults"), ()),
    9: ("ClosureData", ("parent_function", "closure"), (("packed_fields", 32),)),
    10: ("FfiTrampolineData", ("signature_type", "c_signature", "callback_target", "exceptional_return"),
         (("callback_id", -32), ("ffi_kind", 8))),
    12: ("Script", ("url",), (("kernel_script_index", -32),)),
    13: ("Library", ("name", "url", "private_key", "dictionary", "metadata", "toplevel_class",
                     "used_scripts", "loading_unit", "imports", "exports"),
         (("index", -32), ("num_imports", 16), ("load_state", 8), ("flags", 8))),
    14: ("Namespace", ("target",), ()),
    57: ("Closure", ("instantiator_type_arguments", "function_type_arguments", "delayed_type_arguments",
                     "function", "context", "hash"), ()),
    80: ("WeakProperty", ("key", "value"), ()),
    87: ("ConstMap", _HASH_FIELDS, ()),
    89: ("ConstSet", _HASH_FIELDS, ()),
}


def _fixed(cursor: sa2._Cursor, allocation: sa2._Allocation, index: int, state: sa2._Snapshot) -> dict:
    name, fields, scalars = _FIXED[allocation.cid]
    record, _ = sa2._record(cursor, allocation, index, state, name)
    record["references"] = sa2._references(cursor, fields, state, cid=allocation.cid)
    for field, bits in scalars:
        if bits == 8:
            record[field] = cursor.take(1)[0]
        elif bits == 16:
            record[field] = cursor.number(signed=True, bits=16) & 0xFFFF
        else:
            record[field] = cursor.number(signed=bits < 0, bits=abs(bits))
    record["fill_size_bytes"] = cursor.offset - record["fill_offset"]
    return record


def _field(cursor: sa2._Cursor, allocation: sa2._Allocation, index: int, state: sa2._Snapshot) -> dict:
    record, _ = sa2._record(cursor, allocation, index, state, "Field")
    record["references"] = sa2._references(cursor, ("name", "owner", "type", "initializer"), state, cid=allocation.cid)
    record["kind_bits"] = cursor.number(signed=True, bits=16) & 0xFFFF
    record["references"].extend(sa2._references(cursor, ("offset_or_field_id",), state, cid=allocation.cid))
    record["fill_size_bytes"] = cursor.offset - record["fill_offset"]
    return record


def _pool(cursor: sa2._Cursor, allocation: sa2._Allocation, index: int, state: sa2._Snapshot) -> dict:
    record, length = sa2._record(cursor, allocation, index, state, "ObjectPool")
    if cursor.number() != length:
        raise sa2.ObjectRecoveryError("sa3-pool-length-mismatch")
    state.pool_entries += length
    if state.pool_entries > _POOL_LIMIT:
        raise sa2.ObjectRecoveryError("sa3-pool-entry-budget")
    slots = []
    for slot in range(length):
        offset = cursor.offset
        flags = cursor.take(1)[0]
        kind, behavior = flags & 15, flags >> 5
        if kind > 2 or behavior not in (0, 2, 3, 4):
            raise sa2.ObjectRecoveryError("sa3-pool-entry-invalid")
        entry = {"slot": slot, "file_offset": offset, "flags": flags,
                 "kind": ("immediate", "tagged-object", "native-function")[kind],
                 "behavior": {0: "serialized", 2: "bootstrap-native",
                              3: "switchable-call-miss", 4: "zero"}[behavior]}
        if behavior == 0:
            if kind == 0:
                entry["value"] = cursor.number(signed=True, bits=64)
            elif kind == 1:
                record["references"].extend(sa2._references(cursor, (slot,), state, cid=allocation.cid))
            else:
                entry["behavior"] = "lazy-native-link"
        slots.append(entry)
    record["pool_entries"] = slots
    record["fill_size_bytes"] = cursor.offset - record["fill_offset"]
    return record


def _opaque(cursor: sa2._Cursor, allocation: sa2._Allocation, index: int, state: sa2._Snapshot) -> dict:
    name = {24: "PcDescriptors", 25: "CodeSourceMap", 26: "CompressedStackMaps"}[allocation.cid]
    record, length = sa2._record(cursor, allocation, index, state, name)
    size = cursor.number()
    if (size >> 2 if allocation.cid == 26 else size) != length:
        raise sa2.ObjectRecoveryError("sa3-opaque-length-mismatch")
    record.update(payload_offset=cursor.offset, payload_size_bytes=length)
    for start in range(0, length, sa2._READ_CHUNK):
        cursor.take(min(sa2._READ_CHUNK, length - start))
    record["fill_size_bytes"] = cursor.offset - record["fill_offset"]
    return record


def _record_fields(cursor: sa2._Cursor, allocation: sa2._Allocation, index: int, state: sa2._Snapshot) -> dict:
    record, length = sa2._record(cursor, allocation, index, state, "Record")
    shape = cursor.number()
    if shape >= 1 << 30 or (shape & 0xFFFF) != length:
        raise sa2.ObjectRecoveryError("sa3-record-shape-mismatch")
    record["shape"] = shape
    record["references"] = sa2._references(cursor, range(length), state, cid=allocation.cid)
    record["fill_size_bytes"] = cursor.offset - record["fill_offset"]
    return record


def instance_fill(cursor: sa2._Cursor, allocation: sa2._Allocation, index: int, state: sa2._Snapshot) -> dict:
    next_field, size = allocation.instance_layout
    start = cursor.offset
    if index == 0:
        allocation.unboxed_fields = cursor.number(bits=64)
    record, _ = sa2._record(cursor, allocation, index, state, "Instance")
    state.instance_fields += next_field - 2
    if state.instance_fields > _INSTANCE_FIELD_LIMIT:
        raise sa2.ObjectRecoveryError("sa3-instance-field-budget")
    record["object_size_bytes"] = (size * 4 + 15) & -16
    # The cluster-level bitmap precedes the first instance, even for zero-field instances.
    if index == 0:
        record["fill_offset"] = start
        record["unboxed_fields_bitmap"] = allocation.unboxed_fields
    for slot in range(2, next_field):
        if slot < 64 and allocation.unboxed_fields & (1 << slot):
            cursor.number(signed=True)
            if cursor.number(signed=True):
                raise sa2.ObjectRecoveryError("sa3-instance-unboxed-high-word")
        else:
            record["references"].extend(sa2._references(cursor, (slot,), state, cid=allocation.cid))
    record["fill_size_bytes"] = cursor.offset - record["fill_offset"]
    return record


FILLS = {cid: _fixed for cid in _FIXED} | {11: _field, 23: _pool, 24: _opaque, 25: _opaque, 26: _opaque,
                                          67: _record_fields}
