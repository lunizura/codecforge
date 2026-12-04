from __future__ import annotations

import difflib
import math
import re
import struct
import zlib
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Literal

from codecforge.errors import CodecForgeError
from codecforge.schema import ScalarType

MAX_PROBE_SAMPLES = 64
MAX_PROBE_SAMPLE_BYTES = 16 * 1024 * 1024
_PRINTABLE_BYTES = bytes(range(0x20, 0x7F))
# Byte-level SequenceMatcher is quadratic on repetitive/random data
# (20 KiB of zeros took ~40 s); above this size alignment switches to
# block-level matching with byte-exact boundary refinement.
_BYTE_MATCH_LIMIT = 8192


def _check_probe_samples(samples: list[bytes]) -> None:
    if len(samples) > MAX_PROBE_SAMPLES:
        raise CodecForgeError(
            f"At most {MAX_PROBE_SAMPLES} samples can be probed at once"
        )
    for sample in samples:
        if not isinstance(sample, (bytes, bytearray, memoryview)):
            raise CodecForgeError("Samples must be bytes-like")
        if len(sample) > MAX_PROBE_SAMPLE_BYTES:
            raise CodecForgeError(
                f"Sample of {len(sample)} bytes exceeds the probe limit of "
                f"{MAX_PROBE_SAMPLE_BYTES} bytes"
            )


@dataclass
class AlignedSegment:
    kind: Literal["const", "fixed_var", "shifted_var"]
    sample_slices: list[tuple[int, int]]
    const_bytes_hex: str | None = None
    fixed_size: int | None = None
    entropy_mean: float = 0.0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "sample_slices": [list(s) for s in self.sample_slices],
            "const_bytes_hex": self.const_bytes_hex,
            "fixed_size": self.fixed_size,
            "entropy_mean": round(self.entropy_mean, 4),
            "notes": list(self.notes),
        }


@dataclass
class LengthRelationCandidate:
    sample0_offset: int
    width: int
    scalar_type: ScalarType
    target_kind: Literal["segment_index", "remaining_body", "total_file"]
    target_segment_index: int | None = None
    has_trailing_cstr: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "sample0_offset": self.sample0_offset,
            "width": self.width,
            "scalar_type": self.scalar_type,
            "target_kind": self.target_kind,
            "target_segment_index": self.target_segment_index,
        }
        if self.has_trailing_cstr:
            out["has_trailing_cstr"] = True
        return out


@dataclass
class ChecksumCandidate:
    position: Literal["trailer_4"]
    sample0_offset: int
    scalar_type: Literal["u32le", "u32be"]
    covered_slice_desc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "position": self.position,
            "sample0_offset": self.sample0_offset,
            "scalar_type": self.scalar_type,
            "covered_slice_desc": self.covered_slice_desc,
        }


@dataclass
class ProbeReport:
    sample_count: int
    sample_sizes: list[int]
    overall_entropy: float
    segments: list[AlignedSegment]
    length_candidates: list[LengthRelationCandidate]
    checksum_candidates: list[ChecksumCandidate]

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_count": self.sample_count,
            "sample_sizes": list(self.sample_sizes),
            "overall_entropy": round(self.overall_entropy, 4),
            "segments": [seg.to_dict() for seg in self.segments],
            "length_candidates": [c.to_dict() for c in self.length_candidates],
            "checksum_candidates": [c.to_dict() for c in self.checksum_candidates],
        }

    def to_prompt_summary(self, samples: list[bytes], max_hex_bytes: int = 128) -> str:
        max_hex_bytes = max(0, min(int(max_hex_bytes), 4096))
        lines: list[str] = [
            f"Samples: {self.sample_count} files, sizes={self.sample_sizes}, "
            f"mean_entropy={self.overall_entropy:.3f} bits/byte",
            "",
            "Checksum Candidates:",
        ]
        if self.checksum_candidates:
            for c in self.checksum_candidates[:64]:
                lines.append(
                    f"  - {c.position} @ sample0+0x{c.sample0_offset:x} "
                    f"({c.scalar_type}, covers {c.covered_slice_desc})"
                )
        else:
            lines.append("  - none detected")

        lines.append("")
        lines.append("Length Prefix Candidates:")
        if self.length_candidates:
            for c in self.length_candidates[:64]:
                target = (
                    f"segment[{c.target_segment_index}]"
                    if c.target_segment_index is not None
                    else c.target_kind
                )
                lines.append(
                    f"  - sample0+0x{c.sample0_offset:x} ({c.scalar_type}, {c.width}B) -> {target}"
                )
        else:
            lines.append("  - none detected")

        lines.append("")
        lines.append("Aligned Segments:")
        for idx, seg in enumerate(self.segments[:256]):
            slices_str = ", ".join(f"[{s}:{e}]({e - s}B)" for s, e in seg.sample_slices)
            if seg.kind == "const" and seg.const_bytes_hex is not None:
                raw = bytes.fromhex(seg.const_bytes_hex[:128])
                ascii_hint = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in raw)
                hex_preview = seg.const_bytes_hex[:128]
                if len(seg.const_bytes_hex) > 128:
                    hex_preview += f"...({len(seg.const_bytes_hex) // 2}B total)"
                lines.append(
                    f"  [{idx}] {seg.kind}: hex={hex_preview} ascii='{ascii_hint}' "
                    f"slices={slices_str}"
                )
            else:
                preview_hex = ""
                if samples and seg.sample_slices:
                    s0, e0 = seg.sample_slices[0]
                    chunk = samples[0][s0 : min(e0, s0 + 32)]
                    preview_hex = chunk.hex()
                lines.append(
                    f"  [{idx}] {seg.kind}: fixed_size={seg.fixed_size} "
                    f"entropy={seg.entropy_mean:.2f} slices={slices_str} sample0_hex={preview_hex}"
                )

        if len(self.segments) > 256:
            lines.append(f"  ... ({len(self.segments) - 256} more segments omitted)")

        lines.append("")
        lines.append("Sample Hex Previews:")
        for idx, sample in enumerate(samples[:16]):
            head = sample[:max_hex_bytes]
            ascii_str = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in head)
            suffix = "..." if len(sample) > max_hex_bytes else ""
            lines.append(f"  sample[{idx}] ({len(sample)}B): {head.hex()}{suffix}")
            lines.append(f"  ascii[{idx}]: {ascii_str}{suffix}")

        return "\n".join(lines)


def shannon_entropy(data: bytes) -> float:
    n = len(data)
    if n == 0:
        return 0.0
    counts = Counter(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values() if c > 0)


def sliding_entropy(
    data: bytes, window: int = 64, step: int = 32
) -> list[tuple[int, float]]:
    if not isinstance(window, int) or window < 1:
        raise CodecForgeError("sliding_entropy window must be a positive integer")
    if not isinstance(step, int) or step < 1:
        raise CodecForgeError("sliding_entropy step must be a positive integer")
    if not data:
        return [(0, 0.0)]
    if len(data) <= window:
        return [(0, shannon_entropy(data))]
    # Cap the number of points so a multi-MB input cannot produce a
    # multi-MB sparkline/report; small inputs keep the exact step.
    max_points = 4096
    span = len(data) - window
    effective_step = max(step, -(-span // max_points))
    out: list[tuple[int, float]] = []
    for offset in range(0, span + 1, effective_step):
        out.append((offset, shannon_entropy(data[offset : offset + window])))
    return out


def detect_checksums(samples: list[bytes]) -> list[ChecksumCandidate]:
    if len(samples) < 2 or not all(len(s) >= 5 for s in samples):
        return []
    candidates: list[ChecksumCandidate] = []
    for st, fmt in (("u32le", "<I"), ("u32be", ">I")):
        matched = True
        for s in samples:
            calc = zlib.crc32(s[:-4]) & 0xFFFFFFFF
            stored = struct.unpack(fmt, s[-4:])[0]
            if calc != stored:
                matched = False
                break
        if matched:
            candidates.append(
                ChecksumCandidate(
                    position="trailer_4",
                    sample0_offset=len(samples[0]) - 4,
                    scalar_type=st,  # type: ignore[arg-type]
                    covered_slice_desc="0..-4",
                )
            )
    return candidates


def _make_var_segment(
    work: list[bytes], slices: list[tuple[int, int]]
) -> AlignedSegment:
    lengths = [e - s for s, e in slices]
    ent = sum(shannon_entropy(work[k][s:e]) for k, (s, e) in enumerate(slices)) / len(work)
    if len(set(lengths)) == 1:
        return AlignedSegment(
            kind="fixed_var",
            sample_slices=slices,
            const_bytes_hex=None,
            fixed_size=lengths[0],
            entropy_mean=ent,
        )
    return AlignedSegment(
        kind="shifted_var",
        sample_slices=slices,
        const_bytes_hex=None,
        fixed_size=None,
        entropy_mean=ent,
    )


def _common_prefix_len_at(a: bytes, a_off: int, b: bytes, b_off: int, limit: int) -> int:
    """Length of the common prefix of a[a_off:] and b[b_off:], capped."""
    limit = min(limit, len(a) - a_off, len(b) - b_off)
    if limit <= 0:
        return 0
    av = memoryview(a)
    bv = memoryview(b)
    lo, hi = 0, limit
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if av[a_off : a_off + mid] == bv[b_off : b_off + mid]:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _common_suffix_len_at(a: bytes, a_end: int, b: bytes, b_end: int, limit: int) -> int:
    """Length of the common suffix ending at a_end/b_end, capped."""
    limit = min(limit, a_end, b_end)
    if limit <= 0:
        return 0
    av = memoryview(a)
    bv = memoryview(b)
    lo, hi = 0, limit
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if av[a_end - mid : a_end] == bv[b_end - mid : b_end]:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _matched_mask(s0: bytes, w: bytes, p_len: int) -> bytearray:
    """Mask of s0 positions (after p_len) matched in w, in order."""
    n0 = len(s0)
    matched = bytearray(n0)
    a = s0[p_len:]
    b = w[p_len:] if len(w) > p_len else b""
    if not a or not b:
        return matched
    if max(len(a), len(b)) <= _BYTE_MATCH_LIMIT:
        # autojunk on larger inputs: popular bytes (zero padding, repeated
        # text) otherwise make SequenceMatcher quadratic.
        sm = difflib.SequenceMatcher(None, a, b, autojunk=len(a) > 1024)
        for blk in sm.get_matching_blocks():
            if blk.size:
                start = p_len + blk.a
                matched[start : start + blk.size] = b"\x01" * blk.size
        return matched
    # Block-level matching for large samples, then byte-exact refinement of
    # each match boundary so anchors keep precise offsets.
    block = 8
    while max(len(a), len(b)) // block > 65536:
        block *= 2
    blocks_a = [a[i : i + block] for i in range(0, len(a), block)]
    blocks_b = [b[i : i + block] for i in range(0, len(b), block)]
    sm = difflib.SequenceMatcher(None, blocks_a, blocks_b, autojunk=True)
    matches = [blk for blk in sm.get_matching_blocks() if blk.size]
    for idx, blk in enumerate(matches):
        a_start = blk.a * block
        b_start = blk.b * block
        a_end = min(len(a), (blk.a + blk.size) * block)
        b_end = min(len(b), (blk.b + blk.size) * block)
        prev_a_end = (matches[idx - 1].a + matches[idx - 1].size) * block if idx else 0
        prev_b_end = (matches[idx - 1].b + matches[idx - 1].size) * block if idx else 0
        left = _common_suffix_len_at(
            a, a_start, b, b_start,
            min(a_start - prev_a_end, b_start - prev_b_end),
        )
        next_a = matches[idx + 1].a * block if idx + 1 < len(matches) else len(a)
        next_b = matches[idx + 1].b * block if idx + 1 < len(matches) else len(b)
        right = _common_prefix_len_at(
            a, a_end, b, b_end, min(next_a - a_end, next_b - b_end)
        )
        start = p_len + a_start - left
        end = p_len + a_end + right
        matched[start:end] = b"\x01" * (end - start)
    return matched


def align_samples(
    samples: list[bytes], strip_trailer_bytes: int = 0
) -> list[AlignedSegment]:
    if not samples:
        return []
    _check_probe_samples(samples)
    if not isinstance(strip_trailer_bytes, int) or strip_trailer_bytes < 0:
        raise CodecForgeError("strip_trailer_bytes must be a non-negative integer")
    samples = [bytes(s) for s in samples]
    work = [
        s[: len(s) - strip_trailer_bytes] if strip_trailer_bytes else s
        for s in samples
    ]
    s0 = work[0]
    n0 = len(s0)
    if n0 == 0 and all(len(w) == 0 for w in work):
        return []

    # Step A: Leading Magic Prefix at offset 0
    min_len = min(len(w) for w in work)
    p_len = min_len
    for w in work[1:]:
        p_len = min(p_len, _common_prefix_len_at(s0, 0, w, 0, min_len))

    if p_len >= 2:
        if all(0x20 <= b <= 0x7E for b in s0[0:2]):
            while p_len > 2 and not (0x20 <= s0[p_len - 1] <= 0x7E):
                p_len -= 1
    else:
        p_len = 0

    # Step B: Interior Synchronization Anchors
    inv = bytearray(b"\x01" * n0)
    inv[:p_len] = b"\x00" * p_len
    for w in work[1:]:
        matched = _matched_mask(s0, w, p_len)
        inv = bytearray(
            (
                int.from_bytes(inv, "little") & int.from_bytes(matched, "little")
            ).to_bytes(n0, "little")
        )

    if n0 > _BYTE_MATCH_LIMIT and len(work) > 1:
        # Block matching can miss a short trailer/interior magic whose block
        # alignment shifts with variable-length fields. Rescue a common
        # suffix and short printable anchors present in every sample.
        suffix = n0 - p_len
        for w in work[1:]:
            suffix = min(suffix, _common_suffix_len_at(s0, n0, w, len(w), suffix))
        if suffix >= 3:
            inv[n0 - suffix :] = b"\x01" * suffix
        checked = 0
        for m in re.finditer(rb"[\x20-\x7e]{4,}", s0):
            if checked >= 128:
                break
            start, end = m.start(), m.end()
            if start < p_len or end - start > 64 or inv[start]:
                continue
            needle = s0[start:end]
            if len(set(needle)) < 2:
                continue
            checked += 1
            if all(1 <= w.count(needle) <= 4 for w in work[1:]):
                inv[start:end] = b"\x01" * (end - start)

    interior_runs: list[tuple[int, int]] = []
    for m in re.finditer(rb"\x01+", bytes(inv)):
        i, j = m.start(), m.end()
        if i < p_len:
            continue
        needle = s0[i:j]
        length = j - i
        is_nonuniform_4 = length >= 4 and len(set(needle)) >= 2
        is_ascii_3 = length >= 3 and all(0x20 <= x <= 0x7E for x in needle)
        if is_nonuniform_4 or is_ascii_3:
            interior_runs.append((i, j))

    # Step C: Monotonic Multi-Sample Anchor Resolution
    candidates: list[tuple[int, int]] = ([(0, p_len)] if p_len >= 2 else []) + interior_runs
    cursors = [0] * len(work)
    segments: list[AlignedSegment] = []

    for a, b in candidates:
        needle = s0[a:b]
        width = b - a
        positions: list[int] = []
        valid = True
        for k, w in enumerate(work):
            if k == 0:
                pos_k = a
            else:
                pos_k = w.find(needle, cursors[k])
            if pos_k == -1 or pos_k < cursors[k]:
                valid = False
                break
            if a == 0 and pos_k != 0:
                valid = False
                break
            positions.append(pos_k)

        if not valid:
            continue

        gap_slices = [(cursors[k], positions[k]) for k in range(len(work))]
        if any(e > s for s, e in gap_slices):
            segments.append(_make_var_segment(work, gap_slices))

        anchor_slices = [(positions[k], positions[k] + width) for k in range(len(work))]
        segments.append(
            AlignedSegment(
                kind="const",
                sample_slices=anchor_slices,
                const_bytes_hex=needle.hex().upper(),
                fixed_size=width,
                entropy_mean=shannon_entropy(needle),
            )
        )
        cursors = [positions[k] + width for k in range(len(work))]

    tail_slices = [(cursors[k], len(work[k])) for k in range(len(work))]
    if any(e > s for s, e in tail_slices):
        segments.append(_make_var_segment(work, tail_slices))

    return segments


def detect_lengths(
    samples: list[bytes],
    segments: list[AlignedSegment],
    strip_trailer_bytes: int = 0,
) -> list[LengthRelationCandidate]:
    if len(samples) < 2:
        return []
    work = [
        s[: len(s) - strip_trailer_bytes] if strip_trailer_bytes else s
        for s in samples
    ]
    candidates: list[LengthRelationCandidate] = []
    rule1_byte_offsets: set[int] = set()

    # Rule 1a: Adjacent preceding length prefix before a shifted_var segment
    for j in range(1, len(segments)):
        seg = segments[j]
        if seg.kind != "shifted_var":
            continue
        target_lens = [e - s for s, e in seg.sample_slices]
        if len(set(target_lens)) < 2:
            continue
        prev = segments[j - 1]
        if prev.kind != "fixed_var" or prev.fixed_size is None or prev.fixed_size < 1:
            continue

        for width, st, fmt in (
            (2, "u16le", "<H"),
            (2, "u16be", ">H"),
            (4, "u32le", "<I"),
            (4, "u32be", ">I"),
            (1, "u8", "<B"),
        ):
            if prev.fixed_size < width:
                continue
            matched = True
            for k, w in enumerate(work):
                _, pe = prev.sample_slices[k]
                val = struct.unpack_from(fmt, w, pe - width)[0]
                if val != target_lens[k]:
                    matched = False
                    break
            if matched:
                s0_off = prev.sample_slices[0][1] - width
                rule1_byte_offsets.update(range(s0_off, s0_off + width))
                candidates.append(
                    LengthRelationCandidate(
                        sample0_offset=s0_off,
                        width=width,
                        scalar_type=st,  # type: ignore[arg-type]
                        target_kind="segment_index",
                        target_segment_index=j,
                    )
                )
                break

    # Rule 1b: Embedded length prefix inside the fixed-offset head of a shifted_var segment
    # Prefer the innermost (largest rel) match so outer remaining-body frame lengths stay for Rule 2.
    for j, seg in enumerate(segments):
        if seg.kind != "shifted_var":
            continue
        if any(c.target_kind == "segment_index" and c.target_segment_index == j for c in candidates):
            continue
        seg_lens = [e - s for s, e in seg.sample_slices]
        if len(set(seg_lens)) < 2:
            continue
        min_seg_len = min(seg_lens)
        all_end_nul = all(
            ek > sk and work[k][ek - 1] == 0
            for k, (sk, ek) in enumerate(seg.sample_slices)
        )
        # Last non-printable byte before the final NUL, per sample: a cstr
        # tail starting after it is all-printable. Precomputing this makes
        # the per-offset check O(1) instead of rescanning the segment tail
        # for every candidate offset (quadratic on large segments).
        last_bad_rel: list[int] = []
        if all_end_nul:
            for k, (sk, ek) in enumerate(seg.sample_slices):
                chunk = work[k][sk : ek - 1]
                last_bad_rel.append(len(chunk.rstrip(_PRINTABLE_BYTES)) - 1)
        best_embedded: LengthRelationCandidate | None = None
        best_rel = 0
        best_end = 0
        # An embedded length prefix lives in the fixed head of the segment;
        # scanning megabytes of payload for one is never useful.
        for rel in range(min(min_seg_len, 4096)):
            if rel < best_end:
                continue
            s0_off = seg.sample_slices[0][0] + rel
            if s0_off in rule1_byte_offsets:
                continue
            for width, st, fmt in (
                (2, "u16le", "<H"),
                (2, "u16be", ">H"),
                (4, "u32le", "<I"),
                (4, "u32be", ">I"),
                (1, "u8", "<B"),
            ):
                if rel + width > min_seg_len:
                    continue
                if any(b in rule1_byte_offsets for b in range(s0_off, s0_off + width)):
                    continue
                vals: list[int] = []
                exact_matched = True
                cstr_tail_matched = all_end_nul
                for k, w in enumerate(work):
                    sk, ek = seg.sample_slices[k]
                    val = struct.unpack_from(fmt, w, sk + rel)[0]
                    rem_after = ek - (sk + rel + width)
                    if val != rem_after:
                        exact_matched = False
                    if cstr_tail_matched:
                        cstr_start = sk + rel + width + val
                        # Need at least 1 printable ASCII char + terminating
                        # NUL, with no non-printable byte in the cstr body.
                        if cstr_start + 2 > ek or last_bad_rel[k] >= cstr_start - sk:
                            cstr_tail_matched = False
                    if not exact_matched and not cstr_tail_matched:
                        break
                    vals.append(val)
                if (exact_matched or cstr_tail_matched) and len(set(vals)) >= 2:
                    best_embedded = LengthRelationCandidate(
                        sample0_offset=s0_off,
                        width=width,
                        scalar_type=st,  # type: ignore[arg-type]
                        target_kind="segment_index",
                        target_segment_index=j,
                        has_trailing_cstr=not exact_matched and cstr_tail_matched,
                    )
                    best_rel = rel
                    best_end = rel + width
                    break
        if best_embedded is not None:
            if best_rel > 0:
                rule1_byte_offsets.update(
                    range(
                        best_embedded.sample0_offset,
                        best_embedded.sample0_offset + best_embedded.width,
                    )
                )
            candidates.append(best_embedded)

    # Rule 2: Header remaining-body / total-file length field
    if len(set(len(s) for s in samples)) >= 2:
        rule2_claimed_bytes: set[int] = set()
        for seg in segments:
            if seg.kind not in ("fixed_var", "shifted_var"):
                continue
            s0_start = seg.sample_slices[0][0]
            if s0_start >= 16:
                continue
            min_seg_len = min(e - s for s, e in seg.sample_slices)
            scan_limit = min(min_seg_len, 16 - s0_start)
            for rel in range(scan_limit):
                s0_off = s0_start + rel
                if s0_off in rule1_byte_offsets or s0_off in rule2_claimed_bytes:
                    continue
                for width, st, fmt in (
                    (2, "u16le", "<H"),
                    (2, "u16be", ">H"),
                    (4, "u32le", "<I"),
                    (4, "u32be", ">I"),
                ):
                    if rel + width > min_seg_len:
                        continue
                    if any(
                        b in rule1_byte_offsets or b in rule2_claimed_bytes
                        for b in range(s0_off, s0_off + width)
                    ):
                        continue
                    rem_match = True
                    tot_match = True
                    for k, w in enumerate(work):
                        seg_start_k = seg.sample_slices[k][0]
                        val = struct.unpack_from(fmt, w, seg_start_k + rel)[0]
                        if val != len(w) - (seg_start_k + rel + width):
                            rem_match = False
                        if val != len(samples[k]):
                            tot_match = False
                    if rem_match:
                        rule2_claimed_bytes.update(range(s0_off, s0_off + width))
                        candidates.append(
                            LengthRelationCandidate(
                                sample0_offset=s0_off,
                                width=width,
                                scalar_type=st,  # type: ignore[arg-type]
                                target_kind="remaining_body",
                                target_segment_index=None,
                            )
                        )
                        break
                    if tot_match:
                        rule2_claimed_bytes.update(range(s0_off, s0_off + width))
                        candidates.append(
                            LengthRelationCandidate(
                                sample0_offset=s0_off,
                                width=width,
                                scalar_type=st,  # type: ignore[arg-type]
                                target_kind="total_file",
                                target_segment_index=None,
                            )
                        )
                        break

    return candidates


def probe_samples(samples: list[bytes]) -> ProbeReport:
    if len(samples) < 2:
        raise CodecForgeError("probe_samples requires at least 2 binary samples")
    _check_probe_samples(samples)
    samples = [bytes(s) for s in samples]
    checksum_candidates = detect_checksums(samples)
    strip_n = 4 if checksum_candidates else 0
    segments = align_samples(samples, strip_trailer_bytes=strip_n)
    length_candidates = detect_lengths(samples, segments, strip_trailer_bytes=strip_n)
    overall_entropy = sum(shannon_entropy(s) for s in samples) / len(samples)
    return ProbeReport(
        sample_count=len(samples),
        sample_sizes=[len(s) for s in samples],
        overall_entropy=overall_entropy,
        segments=segments,
        length_candidates=length_candidates,
        checksum_candidates=checksum_candidates,
    )
