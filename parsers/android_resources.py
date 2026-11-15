"""Bounded Android binary XML and single-reference resource table decoding."""

from __future__ import annotations

import re
import struct
import xml.etree.ElementTree as ET

from ramo.constants import ANDROID_NS


_NONE = 0xFFFFFFFF
_ANDROID = ANDROID_NS[1:-1]
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*\Z")
_INVALID_XML_CHAR = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")
_XML_ENCODING = re.compile(r"""\A<\?xml\s[^?]*?\bencoding\s*=\s*(['"])([^'"]+)\1""")
_XML_BYTES = 512 << 10
_MAX_NODES = 8192
_MAX_ATTRIBUTES = 32768
_DEPTH = 64
_MANIFEST_IDS = {
    "name": 0x01010003, "permission": 0x01010006, "readPermission": 0x01010007,
    "writePermission": 0x01010008, "debuggable": 0x0101000F, "exported": 0x01010010,
    "authorities": 0x01010018, "scheme": 0x01010027, "host": 0x01010028,
    "minSdkVersion": 0x0101020C, "targetSdkVersion": 0x01010270, "testOnly": 0x01010272,
    "allowBackup": 0x01010280, "usesCleartextTraffic": 0x010104EC, "networkSecurityConfig": 0x01010527,
}
_ATTR_IDS = {value: key for key, value in _MANIFEST_IDS.items()}
_BOOLEANS = frozenset({"debuggable", "exported", "testOnly", "allowBackup", "usesCleartextTraffic"})
_NSC_CHILDREN = {
    "network-security-config": {"base-config", "domain-config", "debug-overrides"},
    "base-config": {"trust-anchors"},
    "domain-config": {"domain", "domain-config", "trust-anchors", "pin-set"},
    "debug-overrides": {"trust-anchors"},
    "trust-anchors": {"certificates"},
    "pin-set": {"pin"},
    "domain": set(),
    "certificates": set(),
    "pin": set(),
}


class AndroidResourceError(ValueError):
    """Malformed or unsupported content in a bounded Android resource."""


def _require(valid: bool) -> None:
    if not valid:
        raise AndroidResourceError("android-resource-invalid-or-unsupported")


def _chunk(raw: bytes, start: int, limit: int) -> tuple[int, int, int]:
    _require(0 <= start <= limit - 8)
    kind, header, size = struct.unpack_from("<HHI", raw, start)
    _require(8 <= header <= size <= limit - start and not (header % 4 or size % 4))
    return kind, start + header, start + size


def _chunks(raw: bytes, start: int, limit: int):
    count = 0
    while start < limit:
        count += 1
        _require(count <= 16384)
        kind, payload, end = _chunk(raw, start, limit)
        yield kind, start, payload, end
        start = end


def _u32(raw: bytes, position: int) -> int:
    return struct.unpack_from("<I", raw, position)[0]


class _Strings:
    def __init__(self, raw: bytes, start: int, payload: int, end: int) -> None:
        _require(payload - start >= 28)
        count, styles, flags, offset, style_offset = struct.unpack_from("<5I", raw, start + 8)
        begin = start + offset
        self.end = start + style_offset if style_offset else end
        _require(count <= 131072 and payload + 4 * (count + styles) <= begin <= self.end <= end)
        self.raw, self.count, self.offsets, self.begin = raw, count, payload, begin
        self.utf8 = bool(flags & 0x100)
        self.cache: dict[int, str] = {}
        self.decoded = 0

    def _length(self, offset: int, width: int) -> tuple[int, int]:
        _require(offset + width <= self.end)
        high = int.from_bytes(self.raw[offset:offset + width], "little")
        offset += width
        mask = 1 << (width * 8 - 1)
        if not high & mask:
            return high, offset
        _require(offset + width <= self.end)
        low = int.from_bytes(self.raw[offset:offset + width], "little")
        return ((high & (mask - 1)) << (width * 8)) | low, offset + width

    def get(self, index: int) -> str:
        _require(index < self.count)
        if index in self.cache:
            return self.cache[index]
        position = self.begin + _u32(self.raw, self.offsets + index * 4)
        width = 1 if self.utf8 else 2
        units, position = self._length(position, width)
        octets, position = self._length(position, 1) if self.utf8 else (units * 2, position)
        endpoint = position + octets
        _require(octets <= 65536 and endpoint + width <= self.end
                 and self.raw[endpoint:endpoint + width] == bytes(width))
        try:
            value = self.raw[position:endpoint].decode("utf-8" if self.utf8 else "utf-16-le")
        except UnicodeDecodeError:
            raise AndroidResourceError("android-resource-string-invalid") from None
        _require(_INVALID_XML_CHAR.search(value) is None and len(value.encode("utf-16-le")) == units * 2)
        self.decoded += octets
        _require(self.decoded <= 4 << 20)
        self.cache[index] = value
        return value


def _name(strings: _Strings, namespace: int, name: int) -> str:
    local = strings.get(name)
    _require(_NAME.fullmatch(local) is not None)
    if namespace == _NONE:
        return local
    uri = strings.get(namespace)
    _require(bool(uri) and "}" not in uri)
    return f"{{{uri}}}{local}"


def _xml_value(strings: _Strings, kind: int, value: int) -> str:
    if kind == 3:
        return strings.get(value)
    if kind == 0x12:
        return "true" if value else "false"
    if kind == 0x10:
        return str(value if value < 1 << 31 else value - (1 << 32))
    if kind in (1, 2, 7, 8):
        return f"{'@' if kind in (1, 7) else '?'}0x{value:08x}"
    if kind == 0:
        return "@null" if not value else "@empty"
    return f"0x{value:08x}"


def _binary_xml(raw: bytes, *, manifest: bool) -> ET.Element:
    kind, start, end = _chunk(raw, 0, len(raw))
    _require(kind == 3 and end == len(raw))
    strings = None
    resource_ids: tuple[int, ...] | None = None
    stack: list[ET.Element] = []
    namespaces: list[tuple[int, int]] = []
    text_parts: dict[tuple[ET.Element, str], list[str]] = {}
    root = None
    nodes = attributes = chars = 0
    for kind, position, payload, stop in _chunks(raw, start, end):
        if kind == 1:
            _require(strings is None and root is None)
            strings = _Strings(raw, position, payload, stop)
            continue
        _require(strings is not None)
        if kind == 0x180:
            _require(resource_ids is None and root is None and stop - payload <= 4 * strings.count)
            resource_ids = tuple(value for value, in struct.iter_unpack("<I", raw[payload:stop]))
            continue
        _require(payload - position >= 16)
        if kind in (0x100, 0x101):
            _require(stop - payload == 8)
            pair = struct.unpack_from("<II", raw, payload)
            if pair[0] != _NONE:
                strings.get(pair[0])
            strings.get(pair[1])
            if kind == 0x100:
                _require(len(namespaces) < _DEPTH)
                namespaces.append(pair)
            else:
                _require(bool(namespaces) and namespaces.pop() == pair)
        elif kind == 0x102:
            _require(stop - payload >= 20 and len(stack) < _DEPTH)
            namespace, name, offset, stride, count = struct.unpack_from("<IIHHH", raw, payload)
            _require(offset >= 20 and stride == 20 and payload + offset + count * stride == stop)
            nodes += 1
            attributes += count
            _require(nodes <= _MAX_NODES and attributes <= _MAX_ATTRIBUTES)
            tag = _name(strings, namespace, name)
            element = ET.Element(tag)
            chars += len(tag)
            _require(chars <= 1 << 20)
            for pos in range(payload + offset, stop, stride):
                ns, key, raw_index, size, pad, value_type, data = struct.unpack_from("<IIIHBBI", raw, pos)
                _require(size == 8 and pad == 0)
                if raw_index != _NONE:
                    strings.get(raw_index)
                attr = _name(strings, ns, key)
                _require(attr not in element.attrib)
                if manifest:
                    local = strings.get(key)
                    numeric = resource_ids[key] if resource_ids is not None and key < len(resource_ids) else 0
                    if numeric in _ATTR_IDS or local in _MANIFEST_IDS:
                        _require(attr == ANDROID_NS + local and numeric == _MANIFEST_IDS.get(local))
                        if local in _BOOLEANS:
                            _require(value_type == 0x12 and data in (0, 1, _NONE))
                        elif local in ("minSdkVersion", "targetSdkVersion"):
                            _require(value_type in (3, 0x10))
                        elif local == "networkSecurityConfig":
                            _require(value_type == 1 and data)
                        else:
                            _require(value_type == 3)
                value = _xml_value(strings, value_type, data)
                chars += len(attr) + len(value)
                _require(chars <= 1 << 20)
                element.set(attr, value)
            if not stack:
                _require(root is None)
                root = element
            else:
                stack[-1].append(element)
            stack.append(element)
        elif kind == 0x103:
            _require(bool(stack) and stop - payload == 8)
            _require(stack.pop().tag == _name(strings, *struct.unpack_from("<II", raw, payload)))
        elif kind == 0x104:
            _require(bool(stack) and stop - payload == 12)
            text = strings.get(_u32(raw, payload))
            chars += len(text)
            _require(chars <= 1 << 20)
            parent = stack[-1]
            target, field = (parent[-1], "tail") if len(parent) else (parent, "text")
            text_parts.setdefault((target, field), []).append(text)
        else:
            raise AndroidResourceError("android-resource-chunk-unsupported")
    _require(root is not None and not stack and not namespaces)
    for (element, field), pieces in text_parts.items():
        setattr(element, field, "".join(pieces))
    return root


def decode_xml(raw: bytes, *, expected_root: str | None = None) -> ET.Element:
    _require(0 < len(raw) <= _XML_BYTES)
    if raw.startswith(b"\x03\x00"):
        root = _binary_xml(raw, manifest=expected_root == "manifest")
    else:
        try:
            text = raw.decode("utf-8-sig")
            _require("<!DOCTYPE" not in text and "<!ENTITY" not in text)
            encoding = _XML_ENCODING.match(text)
            _require(encoding is None or encoding[2].lower() == "utf-8")
            root = ET.fromstring(raw)
        except (UnicodeDecodeError, ET.ParseError):
            raise AndroidResourceError("android-resource-text-xml-invalid") from None

    _require(expected_root is None or root.tag == expected_root)
    pending = [(root, 1)]
    nodes = attributes = 0
    while pending:
        item, depth = pending.pop()
        nodes += 1
        attributes += len(item.attrib)
        _require(depth <= _DEPTH and nodes <= _MAX_NODES and attributes <= _MAX_ATTRIBUTES)
        pending.extend((child, depth + 1) for child in item)
        if expected_root == "manifest":
            for attr, value in item.attrib.items():
                local = attr.rpartition("}")[2]
                if local in _MANIFEST_IDS:
                    _require(attr == ANDROID_NS + local)
                    if local in _BOOLEANS:
                        _require(value in ("true", "false"))
                    elif local != "networkSecurityConfig":
                        _require(not value.startswith(("@", "?")))
        if expected_root == "network-security-config":
            allowed_children = _NSC_CHILDREN.get(item.tag)
            _require(allowed_children is not None and all(child.tag in allowed_children for child in item))
            if "cleartextTrafficPermitted" in item.attrib:
                _require(item.tag in ("base-config", "domain-config")
                         and item.attrib["cleartextTrafficPermitted"] in ("true", "false"))
            _require(all(len(item.findall(single)) <= 1 for single in
                         ("base-config", "debug-overrides", "trust-anchors", "pin-set")))
    if expected_root == "manifest":
        _require(len(root.findall("application")) <= 1 and len(root.findall("uses-sdk")) <= 1)
    return root


def _entry_offset(raw: bytes, payload: int, entries: int, count: int, flags: int, index: int) -> int | None:
    width = 2 if flags == 2 else 4
    _require(flags in (0, 1, 2) and count <= 65536 and payload + count * width <= entries)
    if flags == 1:
        last = -1
        found = None
        for idx, value in struct.iter_unpack("<HH", raw[payload:payload + count * 4]):
            _require(idx > last)
            last = idx
            if idx == index:
                found = value * 4
        return found
    if index >= count:
        return None
    value = int.from_bytes(raw[payload + index * width:payload + (index + 1) * width], "little")
    return None if value == (1 << (8 * width)) - 1 else value * (4 if flags == 2 else 1)


def resolve_xml_id(raw: bytes, resource_id: int) -> str:
    """Resolve only a direct app XML path shared by every matching configuration."""
    kind, start, end = _chunk(raw, 0, len(raw))
    _require(kind == 2 and start == 12 and end == len(raw) and 0 < _u32(raw, 8) <= 16)
    package_id, type_id, entry = resource_id >> 24, (resource_id >> 16) & 255, resource_id & 65535
    _require(package_id >= 0x7F and type_id > 0)
    strings = None
    paths: set[str] = set()
    keys: set[str] = set()
    default = False
    packages = matching_packages = variants = 0
    for kind, pos, payload, stop in _chunks(raw, start, end):
        if kind == 1:
            _require(strings is None and packages == 0)
            strings = _Strings(raw, pos, payload, stop)
            continue
        _require(kind == 0x200 and strings is not None and payload - pos >= 284)
        packages += 1
        if _u32(raw, pos + 8) != package_id:
            continue
        matching_packages += 1
        _require(matching_packages == 1)
        type_strings = pos + _u32(raw, pos + 268)
        key_strings = pos + _u32(raw, pos + 276)
        type_offset = _u32(raw, pos + 284) if payload - pos >= 288 else 0
        _require(payload <= type_strings < key_strings < stop and type_offset < type_id)
        pool_kind, pool_start, pool_end = _chunk(raw, type_strings, stop)
        _require(pool_kind == 1 and _Strings(raw, type_strings, pool_start, pool_end).get(type_id - type_offset - 1) == "xml")
        key_kind, key_start, key_end = _chunk(raw, key_strings, stop)
        _require(key_kind == 1)
        key_pool = _Strings(raw, key_strings, key_start, key_end)
        for child, base, offsets, end_type in _chunks(raw, payload, stop):
            if child != 0x201:
                continue
            _require(offsets - base >= 24)
            declared_type, flags, padding, count, entry_start = struct.unpack_from("<BBHII", raw, base + 8)
            if declared_type + type_offset != type_id:
                continue
            variants += 1
            _require(variants <= 256 and padding == 0)
            config_size = _u32(raw, base + 20)
            _require(config_size >= 4 and base + 20 + config_size == offsets)
            entries = base + entry_start
            _require(offsets <= entries <= end_type)
            relative = _entry_offset(raw, offsets, entries, count, flags, entry)
            if relative is None:
                continue
            item = entries + relative
            _require(relative % 4 == 0 and item + 8 <= end_type)
            size, item_flags = struct.unpack_from("<HH", raw, item)
            _require(not item_flags & 1)
            if item_flags & 8:
                value_type, string_id, key = item_flags >> 8, _u32(raw, item + 4), size
            else:
                _require(size == 8 and item + 16 <= end_type)
                value_size, reserved, value_type, string_id = struct.unpack_from("<HBBI", raw, item + 8)
                _require(value_size == 8 and reserved == 0)
                key = _u32(raw, item + 4)
            _require(value_type == 3)
            paths.add(strings.get(string_id))
            keys.add(key_pool.get(key))
            _require(len(paths) == len(keys) == 1)
            default |= not any(raw[base + 24:offsets])
    _require(packages == _u32(raw, 8) and matching_packages == 1 and default and len(paths) == 1)
    return paths.pop()
