#!/usr/bin/env python3
"""Independent pure-Python stdlib verifier for r5e.args-decode/v1.

Verifies every case in test/fixtures/tool-args-decode-v1.json using a
single-pass strict RFC 8259 JSON parser with pure digit arithmetic (zero
IEEE-754 float conversion) and SETTLED 5.18 canonical JSON encoding.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

PROFILE = "r5e.args-decode/v1"
MAX_SAFE_INT = (1 << 53) - 1  # 9_007_199_254_740_991
DEFAULT_MAX_RAW_BYTES = 1_048_576
DEFAULT_MAX_DEPTH = 128
DEFAULT_MAX_NUMBER_CHARS = 128
DEFAULT_MAX_SIGNIFICANT_DIGITS = 64
MIN_EXPONENT = -1000
MAX_EXPONENT = 1000


class DecodeError(Exception):
    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def _escape_json_pointer(segment: str) -> str:
    return segment.replace("~", "~0").replace("/", "~1")


def _has_astral(s: str) -> bool:
    return any(ord(ch) > 0xFFFF for ch in s)


def _canonical_escape_string(s: str) -> str:
    out: list[str] = ['"']
    for ch in s:
        cp = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif cp == 0x08:
            out.append("\\b")
        elif cp == 0x09:
            out.append("\\t")
        elif cp == 0x0A:
            out.append("\\n")
        elif cp == 0x0C:
            out.append("\\f")
        elif cp == 0x0D:
            out.append("\\r")
        elif cp < 0x20:
            out.append(f"\\u00{cp:02x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def canonical_encode(value: Any) -> bytes:
    """Encode a SETTLED 5.18 JSON value identically to RecurseVerify.Canonical.encode/1."""
    if value is None:
        return b"null"
    if isinstance(value, bool):
        return b"true" if value else b"false"
    if isinstance(value, int):
        if -MAX_SAFE_INT <= value <= MAX_SAFE_INT:
            return str(value).encode("utf-8")
        raise ValueError(f"integer outside safe range: {value}")
    if isinstance(value, str):
        return _canonical_escape_string(value).encode("utf-8")
    if isinstance(value, list):
        inner = b",".join(canonical_encode(item) for item in value)
        return b"[" + inner + b"]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-8"))
        parts: list[bytes] = []
        for k, v in items:
            if _has_astral(k):
                raise ValueError(f"key outside BMP: {k!r}")
            parts.append(_canonical_escape_string(k).encode("utf-8") + b":" + canonical_encode(v))
        return b"{" + b",".join(parts) + b"}"
    raise TypeError(f"unsupported canonical type: {type(value)!r}")


class _Parser:
    def __init__(
        self,
        text: str,
        max_depth: int = DEFAULT_MAX_DEPTH,
        max_number_chars: int = DEFAULT_MAX_NUMBER_CHARS,
        max_significant_digits: int = DEFAULT_MAX_SIGNIFICANT_DIGITS,
    ) -> None:
        self.s = text
        self.n = len(text)
        self.i = 0
        self.max_depth = max_depth
        self.max_number_chars = max_number_chars
        self.max_significant_digits = max_significant_digits
        self.number_paths: list[str] = []

    def skip_ws(self) -> None:
        s = self.s
        n = self.n
        i = self.i
        while i < n and s[i] in " \t\n\r":
            i += 1
        self.i = i

    def parse_root(self) -> tuple[dict[str, Any], list[str]]:
        self.skip_ws()
        if self.i >= self.n:
            raise DecodeError("malformed_json", "empty or whitespace-only JSON")
        val = self.parse_value(0, "")
        self.skip_ws()
        if self.i != self.n:
            raise DecodeError("malformed_json", "trailing content after JSON value")
        if not isinstance(val, dict):
            raise DecodeError("not_object", "top-level JSON value must be an object")
        self.number_paths.sort(key=lambda p: p.encode("utf-8"))
        return val, self.number_paths

    def parse_value(self, depth: int, pointer: str) -> Any:
        self.skip_ws()
        if self.i >= self.n:
            raise DecodeError("malformed_json", "unexpected end of input")
        ch = self.s[self.i]
        if ch == "{":
            return self.parse_object(depth + 1, pointer)
        if ch == "[":
            return self.parse_array(depth + 1, pointer)
        if ch == '"':
            return self.parse_string()
        if ch == "t":
            return self.expect_literal("true", True)
        if ch == "f":
            return self.expect_literal("false", False)
        if ch == "n":
            return self.expect_literal("null", None)
        if ch == "-" or ("0" <= ch <= "9"):
            return self.parse_number(pointer)
        raise DecodeError("malformed_json", f"unexpected character {ch!r}")

    def expect_literal(self, lit: str, result: Any) -> Any:
        if self.s.startswith(lit, self.i):
            self.i += len(lit)
            return result
        raise DecodeError("malformed_json", f"expected {lit}")

    def parse_object(self, depth: int, pointer: str) -> dict[str, Any]:
        if depth > self.max_depth:
            raise DecodeError("max_depth_exceeded", f"nesting depth exceeded {self.max_depth}")
        self.i += 1  # consume '{'
        self.skip_ws()
        obj: dict[str, Any] = {}
        if self.i < self.n and self.s[self.i] == "}":
            self.i += 1
            return obj
        while True:
            self.skip_ws()
            if self.i >= self.n or self.s[self.i] != '"':
                raise DecodeError("malformed_json", "expected object key string")
            key = self.parse_string()
            if _has_astral(key):
                raise DecodeError("key_outside_bmp", f"object key outside BMP: {key!r}")
            if key in obj:
                raise DecodeError("duplicate_key", f"duplicate key {key!r}")
            self.skip_ws()
            if self.i >= self.n or self.s[self.i] != ":":
                raise DecodeError("malformed_json", "expected ':' after object key")
            self.i += 1
            child_ptr = f"{pointer}/{_escape_json_pointer(key)}"
            obj[key] = self.parse_value(depth, child_ptr)
            self.skip_ws()
            if self.i >= self.n:
                raise DecodeError("malformed_json", "unterminated object")
            if self.s[self.i] == ",":
                self.i += 1
                continue
            if self.s[self.i] == "}":
                self.i += 1
                return obj
            raise DecodeError("malformed_json", "expected ',' or '}' in object")

    def parse_array(self, depth: int, pointer: str) -> list[Any]:
        if depth > self.max_depth:
            raise DecodeError("max_depth_exceeded", f"nesting depth exceeded {self.max_depth}")
        self.i += 1  # consume '['
        self.skip_ws()
        arr: list[Any] = []
        if self.i < self.n and self.s[self.i] == "]":
            self.i += 1
            return arr
        idx = 0
        while True:
            child_ptr = f"{pointer}/{idx}"
            arr.append(self.parse_value(depth, child_ptr))
            idx += 1
            self.skip_ws()
            if self.i >= self.n:
                raise DecodeError("malformed_json", "unterminated array")
            if self.s[self.i] == ",":
                self.i += 1
                continue
            if self.s[self.i] == "]":
                self.i += 1
                return arr
            raise DecodeError("malformed_json", "expected ',' or ']' in array")

    def _read_hex4(self) -> int:
        if self.i + 4 > self.n:
            raise DecodeError("malformed_json", "truncated \\u escape")
        chunk = self.s[self.i : self.i + 4]
        for ch in chunk:
            if ch not in "0123456789abcdefABCDEF":
                raise DecodeError("malformed_json", f"invalid hex escape \\u{chunk}")
        self.i += 4
        return int(chunk, 16)

    def parse_string(self) -> str:
        self.i += 1  # consume '"'
        out: list[str] = []
        s = self.s
        n = self.n
        while self.i < n:
            ch = s[self.i]
            cp = ord(ch)
            if ch == '"':
                self.i += 1
                return "".join(out)
            if ch == "\\":
                self.i += 1
                if self.i >= n:
                    raise DecodeError("malformed_json", "unterminated escape sequence")
                esc = s[self.i]
                self.i += 1
                if esc == '"':
                    out.append('"')
                elif esc == "\\":
                    out.append("\\")
                elif esc == "/":
                    out.append("/")
                elif esc == "b":
                    out.append("\b")
                elif esc == "f":
                    out.append("\f")
                elif esc == "n":
                    out.append("\n")
                elif esc == "r":
                    out.append("\r")
                elif esc == "t":
                    out.append("\t")
                elif esc == "u":
                    code = self._read_hex4()
                    if 0xD800 <= code <= 0xDBFF:
                        if self.i + 2 > n or s[self.i : self.i + 2] != "\\u":
                            raise DecodeError(
                                "invalid_utf8_or_surrogate", "unpaired high surrogate"
                            )
                        self.i += 2
                        low = self._read_hex4()
                        if not (0xDC00 <= low <= 0xDFFF):
                            raise DecodeError(
                                "invalid_utf8_or_surrogate",
                                "high surrogate not followed by low surrogate",
                            )
                        combined = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                        out.append(chr(combined))
                    elif 0xDC00 <= code <= 0xDFFF:
                        raise DecodeError("invalid_utf8_or_surrogate", "unpaired low surrogate")
                    else:
                        out.append(chr(code))
                else:
                    raise DecodeError("malformed_json", f"invalid escape \\{esc}")
            elif cp < 0x20:
                raise DecodeError("malformed_json", f"unescaped control character 0x{cp:02x}")
            else:
                out.append(ch)
                self.i += 1
        raise DecodeError("malformed_json", "unterminated string")

    def parse_number(self, pointer: str) -> int | str:
        start = self.i
        s = self.s
        n = self.n
        neg = False
        if s[self.i] == "-":
            neg = True
            self.i += 1
            if self.i >= n:
                raise DecodeError("malformed_json", "trailing minus sign")

        # Integer part
        int_start = self.i
        if s[self.i] == "0":
            self.i += 1
            if self.i < n and "0" <= s[self.i] <= "9":
                raise DecodeError("malformed_json", "leading zero in number")
        elif "1" <= s[self.i] <= "9":
            while self.i < n and "0" <= s[self.i] <= "9":
                self.i += 1
        else:
            raise DecodeError("malformed_json", "expected digit in number")
        int_digits = s[int_start : self.i]

        # Fraction part
        frac_digits = ""
        if self.i < n and s[self.i] == ".":
            self.i += 1
            frac_start = self.i
            while self.i < n and "0" <= s[self.i] <= "9":
                self.i += 1
            if self.i == frac_start:
                raise DecodeError("malformed_json", "expected digit after decimal point")
            frac_digits = s[frac_start : self.i]

        # Exponent part
        raw_exp = 0
        has_exp = False
        exp_neg = False
        exp_digits = ""
        if self.i < n and s[self.i] in ("e", "E"):
            has_exp = True
            self.i += 1
            if self.i < n and s[self.i] in ("+", "-"):
                exp_neg = s[self.i] == "-"
                self.i += 1
            exp_start = self.i
            while self.i < n and "0" <= s[self.i] <= "9":
                self.i += 1
            if self.i == exp_start:
                raise DecodeError("malformed_json", "expected digit in exponent")
            exp_digits = s[exp_start : self.i]

        lexeme_len = self.i - start
        if lexeme_len > self.max_number_chars:
            raise DecodeError("number_out_of_bounds", "number exceeds max_number_chars")

        if has_exp:
            exp_trimmed = exp_digits.lstrip("0") or "0"
            if len(exp_trimmed) > 5:
                raise DecodeError("number_out_of_bounds", "exponent out of bounds")
            raw_exp = int(exp_trimmed)
            if exp_neg:
                raw_exp = -raw_exp
            if raw_exp < MIN_EXPONENT or raw_exp > MAX_EXPONENT:
                raise DecodeError("number_out_of_bounds", "exponent out of bounds")

        all_digits = int_digits + frac_digits
        stripped_leading = all_digits.lstrip("0")
        if not stripped_leading:
            return 0

        sig_digits = stripped_leading.rstrip("0")
        trailing_zeros = len(stripped_leading) - len(sig_digits)
        if len(sig_digits) > self.max_significant_digits:
            raise DecodeError("number_out_of_bounds", "significant digits exceed limit")

        norm_exp = raw_exp - len(frac_digits) + trailing_zeros
        if norm_exp < MIN_EXPONENT or norm_exp > MAX_EXPONENT:
            raise DecodeError("number_out_of_bounds", "normalized exponent out of bounds")

        if norm_exp >= 0 and len(sig_digits) + norm_exp <= 16:
            int_val = int(sig_digits) * (10**norm_exp)
            if neg:
                int_val = -int_val
            if -MAX_SAFE_INT <= int_val <= MAX_SAFE_INT:
                return int_val

        sign_prefix = "-" if neg else ""
        normal_str = f"{sign_prefix}{sig_digits}e{norm_exp}"
        self.number_paths.append(pointer)
        return normal_str


def decode_args(
    raw: bytes,
    *,
    max_raw_bytes: int = DEFAULT_MAX_RAW_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> dict[str, Any]:
    if not raw:
        raise DecodeError("missing_bytes", "missing raw bytes")
    if len(raw) > max_raw_bytes:
        raise DecodeError("size_limit_exceeded", "raw bytes exceed limit")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DecodeError("invalid_utf8_or_surrogate", f"invalid utf-8: {exc}") from exc

    parser = _Parser(text, max_depth=max_depth)
    value, number_paths = parser.parse_root()
    envelope = {
        "numberPaths": number_paths,
        "profile": PROFILE,
        "value": value,
    }
    canonical = canonical_encode(envelope)
    return {
        "envelope": envelope,
        "canonical_bytes": canonical,
        "sha256": hashlib.sha256(canonical).hexdigest(),
        "sha384": hashlib.sha384(canonical).hexdigest(),
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "raw_sha384": hashlib.sha384(raw).hexdigest(),
    }


def verify_fixture(fixture_path: Path) -> int:
    data = json.loads(fixture_path.read_text(encoding="utf-8"))
    assert data["profile"] == PROFILE
    cases = data["cases"]
    groups: dict[str, tuple[str, str, str]] = {}

    for case in cases:
        cid = case["id"]
        if "raw_base64" in case:
            raw = base64.b64decode(case["raw_base64"])
        else:
            raw = case["raw_utf8"].encode("utf-8")

        max_raw_bytes = case.get("max_raw_bytes", DEFAULT_MAX_RAW_BYTES)
        max_depth = case.get("max_depth", DEFAULT_MAX_DEPTH)

        if case["expect_readable"]:
            res = decode_args(raw, max_raw_bytes=max_raw_bytes, max_depth=max_depth)
            got_json = res["canonical_bytes"].decode("utf-8")
            assert got_json == case["expected_canonical_json"], (
                f"{cid}: canonical JSON mismatch:\n  got:  {got_json}\n  want: {case['expected_canonical_json']}"
            )
            assert res["sha256"] == case["expected_sha256"], f"{cid}: sha256 mismatch"
            assert res["sha384"] == case["expected_sha384"], f"{cid}: sha384 mismatch"
            grp = case.get("equivalence_group")
            if grp:
                sig = (got_json, res["sha256"], res["sha384"])
                if grp in groups:
                    assert groups[grp] == sig, f"{cid}: equivalence group {grp} mismatch"
                else:
                    groups[grp] = sig
        else:
            try:
                decode_args(raw, max_raw_bytes=max_raw_bytes, max_depth=max_depth)
            except DecodeError as err:
                assert err.reason == case["expected_reason"], (
                    f"{cid}: expected reason {case['expected_reason']!r}, got {err.reason!r}"
                )
            else:
                raise AssertionError(
                    f"{cid}: expected unreadable {case['expected_reason']!r}, but decoded"
                )

    # Also test real >1 MiB default cap
    oversized = b'{"x":"' + (b"a" * DEFAULT_MAX_RAW_BYTES) + b'"}'
    try:
        decode_args(oversized)
    except DecodeError as err:
        assert err.reason == "size_limit_exceeded"
    else:
        raise AssertionError("expected size_limit_exceeded on >1 MiB payload")

    print(
        f"PYTHON_TOOL_ARGS_DECODE_V1_OK cases={len(cases)} groups={len(groups)} fixture={fixture_path}"
    )
    return 0


def main() -> int:
    default_fixture = Path(__file__).resolve().parent.parent / "test" / "fixtures" / "tool-args-decode-v1.json"
    fixture_path = Path(sys.argv[1]) if len(sys.argv) > 1 else default_fixture
    return verify_fixture(fixture_path)


if __name__ == "__main__":
    raise SystemExit(main())
