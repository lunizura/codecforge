from __future__ import annotations

import json
import struct
import zlib
from pathlib import Path

import pytest

from codecforge import runtime as runtime_mod
from codecforge.cli import main
from codecforge.codegen_cpp import generate_cpp_header
from codecforge.codegen_ksy import generate_kaitai_ksy
from codecforge.codegen_py import generate_python_module
from codecforge.errors import CodecForgeError
from codecforge.llm_client import (
    MAX_LLM_RESPONSE_BYTES,
    GeminiInteractionsProvider,
    OpenAICompatibleProvider,
    extract_json_object,
)
from codecforge.oracle import verify_codec
from codecforge.probe import probe_samples, sliding_entropy
from codecforge.report_html import generate_html_report
from codecforge.runtime import (
    decode_bytes,
    encode_obj,
    obj_from_jsonable,
    obj_to_jsonable,
)
from codecforge.schema import CodecSpec, FieldSpec, validate_spec
from codecforge.synthesizer import synthesize_codec, synthesize_with_llm
from tests.fixtures import make_rpg_save_samples


def _deep_dict(depth: int) -> dict:
    fields: list[dict] = [{"name": "v", "kind": "scalar", "scalar_type": "u8"}]
    for i in range(depth):
        fields = [
            {"name": f"cnt{i}", "kind": "scalar", "scalar_type": "u8"},
            {
                "name": f"arr{i}",
                "kind": "array",
                "count_field": f"cnt{i}",
                "item_fields": fields,
            },
        ]
    return {"name": "deep", "fields": fields}


def test_deeply_nested_spec_rejected_not_recursion_error() -> None:
    with pytest.raises(CodecForgeError):
        CodecSpec.from_dict(_deep_dict(500))
    spec = CodecSpec.from_dict(_deep_dict(10))
    validate_spec(spec)  # sane depth still works


def test_deeply_nested_yaml_rejected() -> None:
    text = "name: x\nfields:\n" + "".join(
        "  " * i + f"- name: a{i}\n" + "  " * i + "  kind: array\n"
        + "  " * i + "  item_fields:\n"
        for i in range(300)
    )
    with pytest.raises(CodecForgeError):
        CodecSpec.from_yaml(text)


@pytest.mark.parametrize(
    "encoding",
    ["zip", "base64", "rot13", "hex", "punycode", "idna", "unicode_escape",
     "utf-7", "utf-16le", "cp1252"],
)
def test_arbitrary_codecs_rejected(encoding: str) -> None:
    spec = CodecSpec(
        name="t", fields=[FieldSpec(name="s", kind="cstr", encoding=encoding)]
    )
    with pytest.raises(CodecForgeError):
        decode_bytes(spec, b"hello\x00")
    with pytest.raises(CodecForgeError):
        encode_obj(spec, {"s": "hello"})


def test_latin1_and_alias_encodings_still_work() -> None:
    spec = CodecSpec(
        name="t", fields=[FieldSpec(name="s", kind="cstr", encoding="ISO8859-1")]
    )
    obj, _ = decode_bytes(spec, b"caf\xe9\x00")
    assert obj == {"s": "café"}
    assert spec.fields[0].encoding == "latin-1"  # normalised
    assert encode_obj(spec, obj) == b"caf\xe9\x00"


def test_fixed_size_and_magic_caps() -> None:
    huge = CodecSpec(
        name="t", fields=[FieldSpec(name="s", kind="fixed_str", size=200_000_000)]
    )
    with pytest.raises(CodecForgeError):
        encode_obj(huge, {"s": "a"})
    magic = CodecSpec(
        name="t",
        fields=[FieldSpec(name="m", kind="magic", magic_hex="AB" * 100_000)],
    )
    with pytest.raises(CodecForgeError):
        validate_spec(magic)


def test_identifier_trailing_newline_and_length() -> None:
    spec = CodecSpec(
        name="t",
        fields=[FieldSpec(name="abc\n", kind="scalar", scalar_type="u8")],
    )
    with pytest.raises(CodecForgeError):
        validate_spec(spec)
    long_name = CodecSpec(
        name="t",
        fields=[FieldSpec(name="a" * 500, kind="scalar", scalar_type="u8")],
    )
    with pytest.raises(CodecForgeError):
        validate_spec(long_name)


def test_description_and_total_field_caps() -> None:
    spec = CodecSpec(
        name="t",
        description="x" * 100_000,
        fields=[FieldSpec(name="a", kind="scalar", scalar_type="u8")],
    )
    with pytest.raises(CodecForgeError):
        validate_spec(spec)
    many = CodecSpec(
        name="t",
        fields=[
            FieldSpec(name=f"f{i}", kind="scalar", scalar_type="u8")
            for i in range(20_000)
        ],
    )
    with pytest.raises(CodecForgeError):
        validate_spec(many)


@pytest.mark.parametrize(
    "data",
    [
        {"name": "t", "fields": [{"name": "a", "kind": "scalar", "scalar_type": ["u8"]}]},
        {"name": "t", "fields": [{"name": "a", "kind": "scalar", "scalar_type": "u8", "count_of": ["x"]}]},
        {"name": "t", "fields": [{"name": "a", "kind": "fixed_bytes", "size": "4"}]},
        {"name": "t", "fields": [{"name": "a", "kind": "scalar", "scalar_typ": "u8"}]},
        {"name": "t", "bogus": 1, "fields": [{"name": "a", "kind": "scalar", "scalar_type": "u8"}]},
    ],
)
def test_from_dict_strict_types_and_unknown_keys(data: dict) -> None:
    with pytest.raises(CodecForgeError):
        validate_spec(CodecSpec.from_dict(data))


def test_yaml_alias_expansion_and_duplicate_keys() -> None:
    alias_bomb = (
        "x: &a [" + ",".join('"' + "y" * 100 + '"' for _ in range(100)) + "]\n"
        + "".join(f"k{i}: *a\n" for i in range(3000))
    )
    with pytest.raises(CodecForgeError):
        CodecSpec.from_yaml(alias_bomb)
    dup = "name: t\nname: u\nfields:\n  - {name: a, kind: scalar, scalar_type: u8}\n"
    with pytest.raises(CodecForgeError):
        CodecSpec.from_yaml(dup)


def test_array_count_precheck_and_item_budget(monkeypatch) -> None:
    spec = CodecSpec(
        name="t",
        fields=[
            FieldSpec(name="cnt", kind="scalar", scalar_type="u32le"),
            FieldSpec(
                name="arr",
                kind="array",
                count_field="cnt",
                item_fields=[FieldSpec(name="v", kind="scalar", scalar_type="u32le")],
            ),
        ],
    )
    with pytest.raises(CodecForgeError):
        decode_bytes(spec, struct.pack("<I", 0xFFFFFFFF) + b"\x00" * 16)
    monkeypatch.setattr(runtime_mod, "MAX_DECODED_ITEMS", 10)
    with pytest.raises(CodecForgeError):
        decode_bytes(spec, struct.pack("<I", 100) + b"\x00" * 400)


def test_oracle_ratio_validation() -> None:
    spec = CodecSpec(
        name="t", fields=[FieldSpec(name="a", kind="scalar", scalar_type="u8")]
    )
    for bad in (float("nan"), float("inf"), -0.1, 1.5, "0.5"):
        with pytest.raises(CodecForgeError):
            verify_codec(spec, [b"\x01"], max_opaque_ratio=bad)  # type: ignore[arg-type]


def test_llm_response_bounds_and_endpoint_scheme() -> None:
    with pytest.raises(CodecForgeError):
        extract_json_object("x" * (MAX_LLM_RESPONSE_BYTES + 1))
    with pytest.raises(CodecForgeError):
        GeminiInteractionsProvider(api_key="k", endpoint="file:///etc/passwd")
    with pytest.raises(CodecForgeError):
        OpenAICompatibleProvider(api_key="k", base_url="file:///etc")
    with pytest.raises(CodecForgeError):
        GeminiInteractionsProvider(api_key="k", timeout=0)


def test_max_rounds_validation() -> None:
    samples, _ = make_rpg_save_samples()
    for bad in (0, -1, 100):
        with pytest.raises(CodecForgeError):
            synthesize_with_llm(samples, provider=None, max_rounds=bad)  # type: ignore[arg-type]


def test_probe_repetitive_and_large_structured() -> None:
    a = b"\x00" * 100_000
    b = b"\x00" * 50_000 + b"\x01" + b"\x00" * 50_000
    report = probe_samples([a, b])  # was ~1000s before block matching
    assert report.sample_sizes == [100_000, 100_001]

    def mk(n: int, ch: bytes) -> bytes:
        body = b"SAV1" + struct.pack("<I", n) + ch * n + b"END!"
        return body + struct.pack("<I", zlib.crc32(body) & 0xFFFFFFFF)

    spec, oracle = synthesize_codec([mk(50_000, b"a"), mk(50_010, b"b")])
    assert oracle.passed
    assert [f.kind for f in spec.fields] == [
        "magic", "scalar", "var_str", "magic", "scalar",
    ]


def test_probe_sample_caps_and_sliding_entropy_bounds() -> None:
    with pytest.raises(CodecForgeError):
        probe_samples([b"a"] * 100)
    with pytest.raises(CodecForgeError):
        sliding_entropy(b"abcd", window=0)
    with pytest.raises(CodecForgeError):
        sliding_entropy(b"abcd", step=0)
    assert len(sliding_entropy(b"A" * 1_000_000, window=16, step=8)) <= 4097


def test_html_report_truncation_csp_and_value_cap() -> None:
    spec = CodecSpec(name="t", fields=[FieldSpec(name="data", kind="bytes_rest")])
    report = generate_html_report(spec, [b"A" * 1_000_000])
    assert len(report) < 4_000_000  # was ~178 MB
    assert "Content-Security-Policy" in report
    assert "truncated" in report

    str_spec = CodecSpec(
        name="t",
        fields=[
            FieldSpec(name="n", kind="scalar", scalar_type="u32le", length_of="s"),
            FieldSpec(name="s", kind="var_str", length_field="n"),
        ],
    )
    payload = encode_obj(str_spec, {"s": "x" * 50_000})
    report2 = generate_html_report(str_spec, [payload])
    assert len(report2) < 4_000_000


def test_generated_python_array_guard_and_cpp_min_item() -> None:
    samples, spec = make_rpg_save_samples()
    ns: dict = {}
    exec(generate_python_module(spec), ns)
    assert ns["encode"](ns["decode"](samples[0])) == samples[0]
    bad = bytearray(samples[0])
    # item_count is u16le after DATA magic; blow it up
    idx = samples[0].index(b"DATA") + 4
    bad[idx : idx + 2] = b"\xff\xff"
    with pytest.raises(ValueError):
        ns["decode"](bytes(bad))
    header = generate_cpp_header(spec)
    assert "/ 6u" in header  # items are u32+u16 = 6 bytes minimum


def test_ksy_latin1_encoding_name() -> None:
    spec = CodecSpec(
        name="t", fields=[FieldSpec(name="s", kind="cstr", encoding="latin-1")]
    )
    assert "ISO-8859-1" in generate_kaitai_ksy(spec)


def test_jsonable_roundtrip_and_errors() -> None:
    samples, spec = make_rpg_save_samples()
    obj, _ = decode_bytes(spec, samples[1])
    jsonable = obj_to_jsonable(spec, obj)
    json.dumps(jsonable)  # must be JSON-safe
    restored = obj_from_jsonable(spec, jsonable)
    assert encode_obj(spec, restored) == samples[1]

    edited = json.loads(json.dumps(jsonable))
    edited["player_name"] = "NewHero"
    edited["items"].append({"item_id": 777, "qty": 3})
    reparsed, _ = decode_bytes(spec, encode_obj(spec, obj_from_jsonable(spec, edited)))
    assert reparsed["player_name"] == "NewHero"
    assert reparsed["items"][-1] == {"item_id": 777, "qty": 3}

    with pytest.raises(CodecForgeError):
        obj_from_jsonable(spec, {**jsonable, "bogus": 1})
    with pytest.raises(CodecForgeError):
        obj_from_jsonable(spec, {"gold": 1})


def test_cli_decode_encode_roundtrip(tmp_path: Path) -> None:
    samples, spec = make_rpg_save_samples()
    spec_path = tmp_path / "rpg.yaml"
    spec_path.write_text(spec.to_yaml(), encoding="utf-8")
    sample_path = tmp_path / "save.bin"
    sample_path.write_bytes(samples[0])
    json_path = tmp_path / "save.json"
    out_path = tmp_path / "save2.bin"

    assert main(["decode", str(spec_path), str(sample_path), "-o", str(json_path)]) == 0
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["player_name"] == "Aria"
    data["gold"] = 99999
    json_path.write_text(json.dumps(data), encoding="utf-8")

    assert main(["encode", str(spec_path), str(json_path), "-o", str(out_path)]) == 0
    reparsed, _ = decode_bytes(spec, out_path.read_bytes())
    assert reparsed["gold"] == 99999
    assert reparsed["player_name"] == "Aria"


def test_cli_terminal_escape_sanitized(tmp_path: Path, capsys) -> None:
    rc = main(["verify", str(tmp_path / "nope\x1b[31m.yaml"), "x.bin"])
    assert rc == 1
    assert "\x1b" not in capsys.readouterr().err
