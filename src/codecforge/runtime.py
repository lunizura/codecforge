from __future__ import annotations

import math
import struct
import zlib
from typing import Any

from codecforge.errors import CodecDecodeError, CodecEncodeError
from codecforge.schema import (
    MAX_SPEC_DEPTH,
    SCALAR_STRUCT_FMT,
    SIGNED_BOUNDS,
    UNSIGNED_MAX,
    CodecSpec,
    FieldSpec,
    min_encoded_size,
    resolve_field_span,
    validate_spec,
)

MAX_INPUT_BYTES = 512 * 1024 * 1024
MAX_ENCODED_BYTES = 512 * 1024 * 1024
MAX_DECODED_ITEMS = 4_000_000  # total array items materialised by one decode


def _decode_field_list(
    fields: list[FieldSpec],
    data: bytes,
    pos: int,
    depth: int = 0,
    item_budget: list[int] | None = None,
) -> tuple[dict[str, Any], int, list[tuple[str, int, int]]]:
    if depth > MAX_SPEC_DEPTH:
        raise CodecDecodeError("Field nesting exceeds the maximum depth")
    if item_budget is None:
        item_budget = [MAX_DECODED_ITEMS]
    out: dict[str, Any] = {}
    spans: list[tuple[str, int, int]] = []

    for f in fields:
        start = pos

        if f.kind == "magic":
            expected = bytes.fromhex(f.magic_hex or "")
            end = pos + len(expected)
            if end > len(data):
                raise CodecDecodeError(
                    f"Truncated magic '{f.name}' at 0x{pos:x}: need {len(expected)} bytes"
                )
            if data[pos:end] != expected:
                raise CodecDecodeError(
                    f"Magic mismatch on '{f.name}' at 0x{pos:x}: "
                    f"expected {expected.hex().upper()}, got {data[pos:end].hex().upper()}"
                )
            out[f.name] = expected.hex().upper()
            pos = end

        elif f.kind == "scalar":
            assert f.scalar_type is not None
            fmt, width, is_integer = SCALAR_STRUCT_FMT[f.scalar_type]
            if pos + width > len(data):
                raise CodecDecodeError(
                    f"Truncated scalar '{f.name}' ({f.scalar_type}) at 0x{pos:x}: need {width} bytes"
                )
            val = struct.unpack_from(fmt, data, pos)[0]
            if not is_integer and math.isnan(val):
                raise CodecDecodeError(f"NaN float encountered in '{f.name}' at 0x{pos:x}")
            out[f.name] = val
            pos += width

        elif f.kind == "fixed_bytes":
            assert f.size is not None
            end = pos + f.size
            if end > len(data):
                raise CodecDecodeError(
                    f"Truncated fixed_bytes '{f.name}' at 0x{pos:x}: need {f.size} bytes"
                )
            out[f.name] = data[pos:end]
            pos = end

        elif f.kind == "fixed_str":
            assert f.size is not None
            end = pos + f.size
            if end > len(data):
                raise CodecDecodeError(
                    f"Truncated fixed_str '{f.name}' at 0x{pos:x}: need {f.size} bytes"
                )
            raw = data[pos:end]
            pad = bytes.fromhex(f.pad_byte_hex)
            idx = raw.find(pad)
            if idx != -1 and any(b != pad[0] for b in raw[idx:]):
                raise CodecDecodeError(
                    f"Non-canonical bytes after pad byte in fixed_str '{f.name}' at 0x{pos:x}"
                )
            content = raw[:idx] if idx != -1 else raw
            try:
                out[f.name] = content.decode(f.encoding, errors="strict")
            except (UnicodeDecodeError, LookupError, ValueError) as exc:
                raise CodecDecodeError(
                    f"Invalid {f.encoding} in fixed_str '{f.name}' at 0x{pos:x}: {exc}"
                ) from exc
            pos = end

        elif f.kind == "cstr":
            nul = data.find(b"\x00", pos)
            if nul == -1:
                raise CodecDecodeError(f"Unterminated cstr '{f.name}' starting at 0x{pos:x}")
            try:
                out[f.name] = data[pos:nul].decode(f.encoding, errors="strict")
            except (UnicodeDecodeError, LookupError, ValueError) as exc:
                raise CodecDecodeError(
                    f"Invalid {f.encoding} in cstr '{f.name}' at 0x{pos:x}: {exc}"
                ) from exc
            pos = nul + 1

        elif f.kind in ("var_str", "var_bytes"):
            assert f.length_field is not None
            n = int(out[f.length_field])
            if n < 0 or pos + n > len(data):
                raise CodecDecodeError(
                    f"Truncated {f.kind} '{f.name}': need {n} bytes at 0x{pos:x}"
                )
            raw = data[pos : pos + n]
            if f.kind == "var_str":
                try:
                    out[f.name] = raw.decode(f.encoding, errors="strict")
                except (UnicodeDecodeError, LookupError, ValueError) as exc:
                    raise CodecDecodeError(
                        f"Invalid {f.encoding} in var_str '{f.name}' at 0x{pos:x}: {exc}"
                    ) from exc
            else:
                out[f.name] = raw
            pos += n

        elif f.kind == "array":
            assert f.count_field is not None
            cnt = int(out[f.count_field])
            # Reject impossible counts up front instead of looping into a
            # truncation error item by item (or materialising millions of
            # dicts from nested zero-ish-width items).
            min_item = max(1, min_encoded_size(f.item_fields))
            if cnt < 0 or cnt > (len(data) - pos) // min_item:
                raise CodecDecodeError(
                    f"Truncated array '{f.name}': count {cnt} needs at least "
                    f"{cnt * min_item} bytes at 0x{pos:x}"
                )
            item_budget[0] -= cnt
            if item_budget[0] < 0:
                raise CodecDecodeError(
                    f"Array '{f.name}' exceeds the decoded-item limit "
                    f"of {MAX_DECODED_ITEMS}"
                )
            items: list[dict[str, Any]] = []
            for _ in range(cnt):
                item_dict, pos, _ = _decode_field_list(
                    f.item_fields, data, pos, depth + 1, item_budget
                )
                items.append(item_dict)
            out[f.name] = items

        elif f.kind == "bytes_rest":
            out[f.name] = data[pos:]
            pos = len(data)

        else:
            raise CodecDecodeError(f"Unsupported field kind '{f.kind}'")

        spans.append((f.name, start, pos))

    span_map = {name: (s, e) for name, s, e in spans}
    for f in fields:
        if f.kind == "scalar" and f.crc32_of is not None:
            targets = resolve_field_span(fields, f.crc32_of)
            crc = 0
            for t in targets:
                crc = zlib.crc32(data[span_map[t][0] : span_map[t][1]], crc)
            expected_crc = crc & 0xFFFFFFFF
            if out[f.name] != expected_crc:
                raise CodecDecodeError(
                    f"CRC32 mismatch on '{f.name}': got 0x{out[f.name]:08x}, "
                    f"expected 0x{expected_crc:08x}"
                )

    return out, pos, spans


def decode_bytes(
    spec: CodecSpec, data: bytes
) -> tuple[dict[str, Any], list[tuple[str, int, int]]]:
    validate_spec(spec)
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise CodecDecodeError("Input data must be bytes-like")
    if len(data) > MAX_INPUT_BYTES:
        raise CodecDecodeError(
            f"Input of {len(data)} bytes exceeds the {MAX_INPUT_BYTES}-byte limit"
        )
    buf = bytes(data)
    out, end_pos, spans = _decode_field_list(spec.fields, buf, 0)
    if end_pos != len(buf):
        raise CodecDecodeError(f"Unconsumed trailing bytes: {len(buf) - end_pos}")
    return out, spans


def _pack_scalar(f: FieldSpec, val: Any) -> bytes:
    assert f.scalar_type is not None
    fmt, _, is_integer = SCALAR_STRUCT_FMT[f.scalar_type]
    if is_integer:
        if isinstance(val, bool) or not isinstance(val, int):
            raise CodecEncodeError(
                f"Scalar '{f.name}' ({f.scalar_type}) requires int, got {type(val).__name__}"
            )
        if f.scalar_type in UNSIGNED_MAX:
            max_v = UNSIGNED_MAX[f.scalar_type]
            if val < 0 or val > max_v:
                raise CodecEncodeError(
                    f"Scalar '{f.name}' ({f.scalar_type}) value {val} out of range [0, {max_v}]"
                )
        else:
            lo, hi = SIGNED_BOUNDS[f.scalar_type]
            if val < lo or val > hi:
                raise CodecEncodeError(
                    f"Scalar '{f.name}' ({f.scalar_type}) value {val} out of range [{lo}, {hi}]"
                )
    else:
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise CodecEncodeError(
                f"Scalar '{f.name}' ({f.scalar_type}) requires float/int, got {type(val).__name__}"
            )
        try:
            fval = float(val)
        except OverflowError as exc:
            raise CodecEncodeError(f"Failed packing scalar '{f.name}': {exc}") from exc
        if not math.isfinite(fval):
            raise CodecEncodeError(f"Scalar '{f.name}' ({f.scalar_type}) must be finite")
        val = fval
    try:
        return struct.pack(fmt, val)
    except (struct.error, OverflowError) as exc:
        raise CodecEncodeError(f"Failed packing scalar '{f.name}': {exc}") from exc


def _encode_field_list(
    fields: list[FieldSpec],
    obj: dict[str, Any],
    depth: int = 0,
) -> bytes:
    if depth > MAX_SPEC_DEPTH:
        raise CodecEncodeError("Field nesting exceeds the maximum depth")
    if not isinstance(obj, dict):
        raise CodecEncodeError("Object to encode must be a dictionary")

    chunks: dict[str, bytes] = {}

    # Pass 1: Leaf content, magic, count_of, and plain scalars
    for f in fields:
        if f.kind == "magic":
            chunks[f.name] = bytes.fromhex(f.magic_hex or "")

        elif f.kind == "scalar":
            assert f.scalar_type is not None
            if f.count_of is not None:
                items = obj.get(f.count_of)
                if not isinstance(items, list):
                    raise CodecEncodeError(
                        f"count_of target '{f.count_of}' for '{f.name}' must be a list"
                    )
                max_c = UNSIGNED_MAX[f.scalar_type]
                if len(items) > max_c:
                    raise CodecEncodeError(
                        f"Array '{f.count_of}' length {len(items)} exceeds {f.scalar_type} max"
                    )
                chunks[f.name] = _pack_scalar(f, len(items))
            elif f.length_of is not None or f.crc32_of is not None:
                chunks[f.name] = b""
            else:
                if f.name not in obj:
                    raise CodecEncodeError(f"Missing required scalar field '{f.name}'")
                chunks[f.name] = _pack_scalar(f, obj[f.name])

        elif f.kind == "fixed_bytes":
            assert f.size is not None
            if f.name not in obj or not isinstance(obj[f.name], (bytes, bytearray)):
                raise CodecEncodeError(f"Field '{f.name}' (fixed_bytes) must be bytes/bytearray")
            b = bytes(obj[f.name])
            if len(b) != f.size:
                raise CodecEncodeError(
                    f"Field '{f.name}' (fixed_bytes) expected {f.size} bytes, got {len(b)}"
                )
            chunks[f.name] = b

        elif f.kind == "fixed_str":
            assert f.size is not None
            if f.name not in obj or not isinstance(obj[f.name], str):
                raise CodecEncodeError(f"Field '{f.name}' (fixed_str) must be str")
            try:
                raw = obj[f.name].encode(f.encoding)
            except (UnicodeEncodeError, LookupError, ValueError) as exc:
                raise CodecEncodeError(f"Failed encoding fixed_str '{f.name}': {exc}") from exc
            pad = bytes.fromhex(f.pad_byte_hex)
            if pad in raw:
                raise CodecEncodeError(
                    f"fixed_str '{f.name}' cannot contain pad byte 0x{f.pad_byte_hex}"
                )
            if len(raw) > f.size:
                raise CodecEncodeError(
                    f"fixed_str '{f.name}' encoded length {len(raw)} exceeds size {f.size}"
                )
            chunks[f.name] = raw.ljust(f.size, pad)

        elif f.kind == "cstr":
            if f.name not in obj or not isinstance(obj[f.name], str):
                raise CodecEncodeError(f"Field '{f.name}' (cstr) must be str")
            try:
                raw = obj[f.name].encode(f.encoding)
            except (UnicodeEncodeError, LookupError, ValueError) as exc:
                raise CodecEncodeError(f"Failed encoding cstr '{f.name}': {exc}") from exc
            if b"\x00" in raw:
                raise CodecEncodeError(f"cstr '{f.name}' cannot contain embedded NUL byte")
            chunks[f.name] = raw + b"\x00"

        elif f.kind == "var_str":
            if f.name not in obj or not isinstance(obj[f.name], str):
                raise CodecEncodeError(f"Field '{f.name}' (var_str) must be str")
            try:
                chunks[f.name] = obj[f.name].encode(f.encoding)
            except (UnicodeEncodeError, LookupError, ValueError) as exc:
                raise CodecEncodeError(f"Failed encoding var_str '{f.name}': {exc}") from exc

        elif f.kind in ("var_bytes", "bytes_rest"):
            if f.name not in obj or not isinstance(obj[f.name], (bytes, bytearray)):
                raise CodecEncodeError(f"Field '{f.name}' ({f.kind}) must be bytes/bytearray")
            chunks[f.name] = bytes(obj[f.name])

        elif f.kind == "array":
            if f.name not in obj or not isinstance(obj[f.name], list):
                raise CodecEncodeError(f"Field '{f.name}' (array) must be a list")
            if len(obj[f.name]) > MAX_DECODED_ITEMS:
                raise CodecEncodeError(
                    f"Array '{f.name}' exceeds the item limit of {MAX_DECODED_ITEMS}"
                )
            chunks[f.name] = b"".join(
                _encode_field_list(f.item_fields, item, depth + 1)
                for item in obj[f.name]
            )

        else:
            raise CodecEncodeError(f"Unsupported field kind '{f.kind}'")

    # Pass 2: length_of backpatch (pre-size all length_of widths, then reverse order)
    for f in fields:
        if f.kind == "scalar" and f.length_of is not None:
            assert f.scalar_type is not None
            width = SCALAR_STRUCT_FMT[f.scalar_type][1]
            chunks[f.name] = b"\x00" * width

    for f in reversed(fields):
        if f.kind == "scalar" and f.length_of is not None:
            assert f.scalar_type is not None
            targets = resolve_field_span(fields, f.length_of)
            total_len = sum(len(chunks[t]) for t in targets)
            max_len = UNSIGNED_MAX[f.scalar_type]
            if total_len < 0 or total_len > max_len:
                raise CodecEncodeError(
                    f"length_of '{f.name}' value {total_len} exceeds {f.scalar_type} max"
                )
            chunks[f.name] = _pack_scalar(f, total_len)

    # Pass 3: crc32_of backpatch
    for f in fields:
        if f.kind == "scalar" and f.crc32_of is not None:
            targets = resolve_field_span(fields, f.crc32_of)
            crc = 0
            for t in targets:
                crc = zlib.crc32(chunks[t], crc)
            chunks[f.name] = _pack_scalar(f, crc & 0xFFFFFFFF)

    total = sum(len(chunks[f.name]) for f in fields)
    if total > MAX_ENCODED_BYTES:
        raise CodecEncodeError(
            f"Encoded output of {total} bytes exceeds the "
            f"{MAX_ENCODED_BYTES}-byte limit"
        )
    return b"".join(chunks[f.name] for f in fields)


def encode_obj(spec: CodecSpec, obj: dict[str, Any]) -> bytes:
    validate_spec(spec)
    return _encode_field_list(spec.fields, obj)


def _is_derived(f: FieldSpec) -> bool:
    return f.kind == "magic" or (
        f.kind == "scalar"
        and (f.length_of is not None or f.count_of is not None or f.crc32_of is not None)
    )


def obj_to_jsonable(spec: CodecSpec, obj: dict[str, Any]) -> dict[str, Any]:
    """Convert a decoded object to a JSON-safe dict.

    Bytes fields (``fixed_bytes``/``var_bytes``/``bytes_rest``) become
    lowercase hex strings; everything else maps naturally. Derived fields
    (magic, length_of/count_of/crc32_of scalars) are included for inspection
    and ignored by :func:`obj_from_jsonable`, which recomputes them.
    """
    validate_spec(spec)
    return _fields_to_jsonable(spec.fields, obj, 0)


def _fields_to_jsonable(
    fields: list[FieldSpec], obj: dict[str, Any], depth: int
) -> dict[str, Any]:
    if depth > MAX_SPEC_DEPTH:
        raise CodecEncodeError("Field nesting exceeds the maximum depth")
    if not isinstance(obj, dict):
        raise CodecEncodeError("Object must be a dictionary")
    out: dict[str, Any] = {}
    for f in fields:
        if f.name not in obj:
            if _is_derived(f):
                continue
            raise CodecEncodeError(f"Missing required field '{f.name}'")
        value = obj[f.name]
        if f.kind in ("fixed_bytes", "var_bytes", "bytes_rest"):
            if not isinstance(value, (bytes, bytearray)):
                raise CodecEncodeError(f"Field '{f.name}' ({f.kind}) must be bytes")
            out[f.name] = bytes(value).hex()
        elif f.kind == "array":
            if not isinstance(value, list):
                raise CodecEncodeError(f"Field '{f.name}' (array) must be a list")
            out[f.name] = [
                _fields_to_jsonable(f.item_fields, item, depth + 1) for item in value
            ]
        else:
            out[f.name] = value
    return out


def obj_from_jsonable(spec: CodecSpec, data: Any) -> dict[str, Any]:
    """Inverse of :func:`obj_to_jsonable`: hex strings back to bytes.

    Derived fields may be present (as produced by ``obj_to_jsonable``) and
    are dropped; unknown keys and wrong types are rejected. The result is
    suitable for :func:`encode_obj`, which recomputes derived values.
    """
    validate_spec(spec)
    return _fields_from_jsonable(spec.fields, data, 0)


def _fields_from_jsonable(
    fields: list[FieldSpec], data: Any, depth: int
) -> dict[str, Any]:
    if depth > MAX_SPEC_DEPTH:
        raise CodecEncodeError("Field nesting exceeds the maximum depth")
    if not isinstance(data, dict):
        raise CodecEncodeError("JSON object must be a mapping")
    known = {f.name for f in fields}
    unknown = set(data) - known
    if unknown:
        raise CodecEncodeError(
            f"Unknown keys in JSON object: {sorted(map(str, unknown))}"
        )
    out: dict[str, Any] = {}
    for f in fields:
        if _is_derived(f):
            continue
        if f.name not in data:
            raise CodecEncodeError(f"Missing required field '{f.name}'")
        value = data[f.name]
        if f.kind in ("fixed_bytes", "var_bytes", "bytes_rest"):
            if not isinstance(value, str):
                raise CodecEncodeError(
                    f"Field '{f.name}' ({f.kind}) must be a hex string"
                )
            if len(value) > 2 * MAX_ENCODED_BYTES:
                raise CodecEncodeError(f"Field '{f.name}' hex string is too large")
            try:
                out[f.name] = bytes.fromhex(value)
            except ValueError as exc:
                raise CodecEncodeError(
                    f"Field '{f.name}' is not valid hex: {exc}"
                ) from exc
        elif f.kind == "array":
            if not isinstance(value, list):
                raise CodecEncodeError(f"Field '{f.name}' (array) must be a list")
            if len(value) > MAX_DECODED_ITEMS:
                raise CodecEncodeError(
                    f"Array '{f.name}' exceeds the item limit of {MAX_DECODED_ITEMS}"
                )
            out[f.name] = [
                _fields_from_jsonable(f.item_fields, item, depth + 1)
                for item in value
            ]
        elif f.kind in ("fixed_str", "cstr", "var_str"):
            if not isinstance(value, str):
                raise CodecEncodeError(f"Field '{f.name}' ({f.kind}) must be a string")
            out[f.name] = value
        elif f.kind == "scalar":
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise CodecEncodeError(f"Field '{f.name}' (scalar) must be a number")
            out[f.name] = value
        else:  # pragma: no cover - validate_spec rejects unknown kinds
            out[f.name] = value
    return out
