"""Pure Flutter packaging identification from authoritative Native inventory."""

from __future__ import annotations

from ramo.native.models import (
    ElfEndianness,
    ElfHeader,
    FlutterAbiPackaging,
    FlutterPackagingMetadata,
    FlutterPackagingState,
    NativeArchiveInventory,
)


LIBFLUTTER_BASENAME = "libflutter.so"
LIBAPP_BASENAME = "libapp.so"
FLUTTER_NATIVE_BASENAMES = frozenset((
    LIBFLUTTER_BASENAME,
    LIBAPP_BASENAME,
))
_ANDROID_ELF_ABIS = {
    "armeabi-v7a": (32, 40),
    "arm64-v8a": (64, 183),
    "x86": (32, 3),
    "x86_64": (64, 62),
}
_ET_DYN = 3


def _matches_android_shared_object(abi: str, header: ElfHeader) -> bool:
    return (
        header.e_type == _ET_DYN
        and header.endianness is ElfEndianness.LITTLE
        and _ANDROID_ELF_ABIS.get(abi) == (header.class_bits, header.e_machine)
    )


def _standard_flutter_location(logical_path: str) -> tuple[str, str] | None:
    parts = logical_path.split("/")
    if (
        len(parts) != 3
        or parts[0] != "lib"
        or not parts[1]
        or parts[2] not in FLUTTER_NATIVE_BASENAMES
    ):
        return None
    return parts[1], parts[2]


def identify_flutter_packaging(
    inventory: NativeArchiveInventory,
) -> FlutterPackagingMetadata:
    """Identify conservative packaging signals without I/O or input mutation."""

    per_abi: dict[str, set[str]] = {}
    saw_flutter_basename = False
    for entry in inventory.retained_entries:
        basename = entry.logical_path.rsplit("/", 1)[-1]
        if basename not in FLUTTER_NATIVE_BASENAMES:
            continue
        saw_flutter_basename = True
        location = _standard_flutter_location(entry.logical_path)
        if location is None:
            continue
        abi, standard_basename = location
        per_abi.setdefault(abi, set()).add(standard_basename)

    abis = tuple(
        FlutterAbiPackaging(
            abi=abi,
            has_libflutter=LIBFLUTTER_BASENAME in basenames,
            has_libapp=LIBAPP_BASENAME in basenames,
        )
        for abi, basenames in sorted(per_abi.items())
    )
    if any(abi.has_complete_pair for abi in abis):
        reason_code = (
            "flutter-packaging-detected"
            if inventory.complete
            else "flutter-packaging-detected-partial-inventory"
        )
        return FlutterPackagingMetadata(
            state=FlutterPackagingState.DETECTED,
            reason_code=reason_code,
            abis=abis,
        )
    if saw_flutter_basename:
        return FlutterPackagingMetadata(
            state=FlutterPackagingState.PARTIAL,
            reason_code="flutter-packaging-partial",
            abis=abis,
        )
    if inventory.complete:
        return FlutterPackagingMetadata(
            state=FlutterPackagingState.ABSENT,
            reason_code="flutter-packaging-absent",
            abis=abis,
        )
    return FlutterPackagingMetadata(
        state=FlutterPackagingState.UNKNOWN,
        reason_code="flutter-packaging-inventory-incomplete",
        abis=abis,
    )
