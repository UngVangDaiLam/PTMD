"""Unit test đầu vào hợp lệ cho `tools/decode_string.py` (base32, base85, gzip, bz2, lzma)."""

from __future__ import annotations

import base64
import bz2
import gzip
import lzma

import pytest

from tools import decode_string

PAYLOAD = "print('hello')"


@pytest.mark.parametrize("method,encoder", [
    ("base32", base64.b32encode),
    ("base85", base64.b85encode),
])
def test_decode_base32_and_base85_explicit(method, encoder):
    blob = encoder(PAYLOAD.encode("utf-8")).decode("ascii")
    out = decode_string.run({"data": blob, "methods": [method]})
    assert out["applied"] == [method]
    assert out["result"]["kind"] == "text"
    assert out["result"]["text"] == PAYLOAD


@pytest.mark.parametrize("kind,compressor", [
    ("gzip", gzip.compress),
    ("bz2", bz2.compress),
    ("lzma", lzma.compress),
])
def test_decode_auto_base64_compressed(kind, compressor):
    blob = base64.b64encode(compressor(PAYLOAD.encode("utf-8"))).decode("ascii")
    out = decode_string.run({"data": blob})
    assert out["applied"] == ["base64", kind]
    assert out["result"]["kind"] == "text"
    assert out["result"]["text"] == PAYLOAD
