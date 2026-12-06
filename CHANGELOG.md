# Changelog

## 0.2.0 — 2026-12-12

Audit + overkill pass. Local only, not yet pushed.

### Added
- `codecforge decode <spec.yaml> <sample.bin> [-o obj.json]` and
  `codecforge encode <spec.yaml> <obj.json> [-o out.bin]`: round-trip a
  sample through editable JSON (bytes fields as hex strings; derived
  length/count/CRC fields recomputed on encode). Library helpers
  `obj_to_jsonable` / `obj_from_jsonable`.

### Security / robustness
- Spec recursion bounded (depth 32) across parse/validate/encode/decode/
  oracle/codegen; previously a deeply nested `item_fields` spec raised an
  uncaught `RecursionError` (including via YAML).
- Resource caps: 16,384 total fields, 64 MiB fixed fields (a 200 MB
  `fixed_str` previously allocated 200 MB from a 1-char value), 64 KiB
  magic, name/description length limits, 8 MiB spec YAML with
  alias-expansion (billion-laughs) and duplicate-key checks.
- Arbitrary text codecs rejected: `cstr`/`var_str` encodings are now an
  allowlist (`utf-8`, `ascii`, `latin-1`, aliases normalised). Previously
  `zip`/`base64`/`rot13` raised uncaught `LookupError` and
  `punycode`/`idna`/`unicode_escape` silently broke round-tripping.
  Note: `fixed_str` now also accepts `latin-1`.
- Strict typed spec parsing: unhashable/wrong-typed values (e.g.
  `scalar_type: [u8]`) and unknown keys raise `SchemaValidationError`
  instead of `TypeError` or silent acceptance.
- Identifier validation uses `fullmatch`: a trailing newline in a field
  name previously passed (`$` semantics) and leaked into generated C++.
- Runtime: 512 MiB input/output caps, array count pre-checked against
  remaining bytes using minimum item size, 4M decoded-item cap; generated
  Python/C++ codecs enforce the same count/depth bounds (C++ `reserve()`
  is now bounded by remaining bytes / minimum item size).
- Oracle: `max_opaque_ratio` must be finite in [0, 1] (NaN previously
  passed Gate 2); failure messages truncate huge values.
- LLM client: 4 MiB bounded response reads (was unbounded), http(s)-only
  endpoints, timeout bounds, deep-JSON `RecursionError` caught;
  `max_rounds` bounded to 1..16, hint/prompt sizes capped.
- HTML report: hex dump capped at 16 samples x 16 KiB (a 1 MiB sample
  previously produced a ~178 MB report; a long `var_str` value was repeated
  in every byte pill's title), Content-Security-Policy meta added.
- CLI: bounded sample/spec/JSON file reads, sample count cap, terminal
  escape sequences stripped from error output.

### Performance
- Alignment no longer hangs on repetitive/large samples: byte-level
  `SequenceMatcher(autojunk=False)` was quadratic (20 KiB of zeros ~40 s,
  100 KiB random ~37 s). Large samples use block matching with byte-exact
  boundary refinement plus suffix/printable-anchor rescue; 1 MiB repetitive
  or random samples now align in ~0.3 s, and 200 KiB structured synthesis
  (magic + length + var_str + trailer magic + CRC) passes the oracle in
  ~0.1 s.
- `detect_lengths` embedded-prefix scan capped and cstr-tail check made
  O(1) (was quadratic in segment size); probe summary truncated.
- Synthesizer fixed-block NUL-padded-string detection is O(log n) per
  offset instead of rescanning the remaining block (quadratic).
- CRC32 spans computed incrementally without copying the covered bytes;
  sliding entropy point count capped.

### Tests
- 51 -> 85 tests (34 new hardening/feature tests); ~10.6k mutated
  spec/sample/YAML/JSON/LLM fuzz cases with zero uncaught exceptions.
