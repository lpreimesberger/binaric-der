#!/usr/bin/env python3
"""Differential oracle for binaric-der.

Runs each public root from a temporary copy of the project store (deleted on
exit) and cross-checks the results against Python reference implementations and
the ``cryptography`` library. ``binaric`` is always invoked from PATH.
"""

import base64
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

REPO = Path(__file__).resolve().parent.parent
BINARIC = shutil.which("binaric")
if not BINARIC:
    print("error: binaric not found on PATH", file=sys.stderr)
    sys.exit(2)


# ------------------------------ parsing ------------------------------------

def parse_rust_string(s, i):
    assert s[i] == '"'
    i += 1
    out = []
    while True:
        c = s[i]
        if c == '"':
            return "".join(out), i + 1
        if c == "\\":
            nxt = s[i + 1]
            if nxt == "\\":
                out.append("\\"); i += 2
            elif nxt == '"':
                out.append('"'); i += 2
            elif nxt == "'":
                out.append("'"); i += 2
            elif nxt == "n":
                out.append("\n"); i += 2
            elif nxt == "r":
                out.append("\r"); i += 2
            elif nxt == "t":
                out.append("\t"); i += 2
            elif nxt == "0":
                out.append("\0"); i += 2
            elif nxt == "u":
                k = s.index("}", i + 2)
                out.append(chr(int(s[i + 3:k], 16)))
                i = k + 1
            else:
                raise AssertionError(f"unknown rust escape \\{nxt}")
        else:
            out.append(c)
            i += 1


def parse_results(text):
    m = re.search(r"results=\[(.*)\]\s*$", text, re.S)
    if not m:
        raise AssertionError(f"unrecognized results line: {text[:300]!r}")
    body = m.group(1)
    items = []
    i, n = 0, len(body)
    while i < n:
        while i < n and body[i] in " \t\r\n":
            i += 1
        if i >= n:
            break
        if body.startswith("Bool(true)", i):
            items.append(True); i += len("Bool(true)")
        elif body.startswith("Bool(false)", i):
            items.append(False); i += len("Bool(false)")
        elif body.startswith("I64(", i):
            j = body.index(")", i)
            items.append(int(body[i + 4:j])); i = j + 1
        elif body.startswith("Str(", i):
            val, i = parse_rust_string(body, i + 4)
            assert body[i] == ")", body[i:i + 10]
            i += 1
            items.append(val)
        elif body.startswith("Bytes([", i):
            j = body.index("])", i)
            inner = body[i + 7:j].strip()
            if inner:
                items.append(bytes(int(x.strip()) for x in inner.split(",")))
            else:
                items.append(b"")
            i = j + 2
        else:
            raise AssertionError(f"unrecognized value at {i}: {body[i:i+60]!r}")
        while i < n and body[i] in " \t\r\n":
            i += 1
        if i >= n:
            break
        if body[i] == ",":
            i += 1
        elif body[i] == "]":
            break
        else:
            raise AssertionError(f"expected ',' or ']' at {i}")
    return items


class Runner:
    def __init__(self, store, workdir):
        self.store = store
        self.workdir = Path(workdir)
        self.seq = 0

    def _exec(self, path, root, args):
        argv = [
            BINARIC, "run", str(path),
            "--store", str(self.store), "--fuel", "unlimited",
        ]
        for a in args:
            if isinstance(a, bytes):
                argv.append("0x" + a.hex() if a else '#x""')
            elif isinstance(a, bool):
                argv.append("true" if a else "false")
            else:
                argv.append(str(a))
        proc = subprocess.run(argv, capture_output=True, text=True)
        if proc.returncode != 0:
            raise AssertionError(
                f"binaric run {root} failed rc={proc.returncode}: {proc.stderr[:500]!r}"
            )
        return parse_results(proc.stderr)

    def run(self, root, *args):
        return self._exec(REPO / "lib" / (root + ".sexpr"), root, args)

    def run_source(self, source, name="wrapper"):
        self.seq += 1
        path = self.workdir / f"oracle_{name}_{self.seq}.sexpr"
        path.write_text(source)
        return self._exec(path, name, ())


# ---------------------------- references -----------------------------------

def ref_len(n):
    if n < 0 or n > 0xFFFFFFFF:
        return False, b""
    if n < 0x80:
        return True, bytes([n])
    ln = max(1, (n.bit_length() + 7) // 8)
    return True, bytes([0x80 | ln]) + n.to_bytes(ln, "big")


def ref_integer_u(mag):
    if not mag:
        return False, b""
    m = mag.lstrip(b"\x00") or b"\x00"
    if m[0] & 0x80:
        m = b"\x00" + m
    return True, b"\x02" + ref_len(len(m))[1] + m


def ref_oid(dotted):
    parts = dotted.split(".")
    if len(parts) < 2:
        return False, b""
    arcs = []
    for p in parts:
        if not p or (len(p) > 1 and p[0] == "0"):
            return False, b""
        if not all("0" <= c <= "9" for c in p):
            return False, b""
        arcs.append(int(p))
    if arcs[0] > 2:
        return False, b""
    if arcs[0] < 2 and arcs[1] > 39:
        return False, b""
    body = bytearray()
    def vlq(v):
        out = [v & 0x7F]
        v >>= 7
        while v:
            out.append((v & 0x7F) | 0x80)
            v >>= 7
        return bytes(reversed(out))
    body += vlq(arcs[0] * 40 + arcs[1])
    for a in arcs[2:]:
        body += vlq(a)
    return True, b"\x06" + ref_len(len(body))[1] + bytes(body)


def ref_pem(label, der):
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    body = "".join(line + "\n" for line in lines)
    return f"-----BEGIN {label}-----\n{body}-----END {label}-----\n"


# ------------------------------ test harness -------------------------------

fails = []
cases = 0


def check(name, got, want):
    global cases
    cases += 1
    if got != want:
        fails.append((name, f"got={got!r} want={want!r}"))


def expect(name, cond, detail=""):
    global cases
    cases += 1
    if not cond:
        fails.append((name, detail))


def main():
    tmp = tempfile.mkdtemp(prefix="binaric-der-oracle-")
    try:
        store = Path(tmp) / "store"
        shutil.copytree(REPO / ".binaric", store)
        r = Runner(store, tmp)

        # ---- der_len_encode boundaries ----
        for n in [0, 1, 127, 128, 129, 255, 256, 65535, 65536, 0xFFFFFF, 0x1000000, 0xFFFFFFFF, -1]:
            got = r.run("der_len_encode", n)
            check(f"len_encode({n})", got, list(ref_len(n)))
        expect("len_encode(-2)", r.run("der_len_encode", -2)[0] is False)
        expect("len_encode(2^32)", r.run("der_len_encode", 0x100000000)[0] is False)

        # ---- der_integer_u_encode ----
        p384_vals = [
            bytes(48),
            (1).to_bytes(48, "big"),
            bytes([0x80]) + bytes(47),
            bytes([0xFF]) * 48,
            b"\x00\x00" + bytes(range(1, 47)),
        ]
        for mag in [b"\x00", b"\x00\x00\x01", b"\x7f", b"\x80", b"\xff", b"", *p384_vals]:
            got = r.run("der_integer_u_encode", mag)
            check(f"integer_u({mag[:6].hex()}...)len{len(mag)}", got, list(ref_integer_u(mag)))

        # ---- der_bit_string_encode ----
        for data, unused, want_ok in [
            (b"\xff", 0, True),
            (b"", 0, True),
            (b"", 1, False),
            (b"abc", 7, True),
            (b"abc", 8, False),
            (b"abc", -1, False),
        ]:
            ok, out = r.run("der_bit_string_encode", data, unused)
            check(f"bit_string({data!r},{unused}) ok", ok, want_ok)
            if want_ok:
                content = bytes([unused]) + data
                want = b"\x03" + ref_len(len(content))[1] + content
                check(f"bit_string({data!r},{unused}) out", out, want)
            else:
                check(f"bit_string({data!r},{unused}) out", out, b"")

        # ---- der_oid_encode ----
        oids = [
            "1.2.840.10045.2.1",
            "1.3.132.0.34",
            "1.2.840.10045.4.3.3",
            "2.5.4.3",
            "2.5.29.17",
            "1.2.840.113549.1.9.14",
            "0.0",
            "2.999.1",
        ]
        for oid in oids:
            check(f"oid({oid})", r.run("der_oid_encode", oid), list(ref_oid(oid)))
        for bad in ["1.40", "0", "1.01", "", "1.", ".1", "1.2.", "1..2", "a.b", "3.1", "1.2.-3"]:
            ok, out = r.run("der_oid_encode", bad)
            check(f"oid_invalid({bad!r})", (ok, out), (False, b""))

        # ---- der_tlv_encode / der_read_tlv / der_unwrap_tag ----
        for tag, content in [(0x30, b""), (0x02, b"\x01"), (0x04, b"x" * 130), (0x16, b"hello")]:
            ok, enc = r.run("der_tlv_encode", tag, content)
            want = bytes([tag]) + ref_len(len(content))[1] + content
            check(f"tlv_encode({tag},{len(content)})", (ok, enc), (True, want))
            read = r.run("der_read_tlv", enc, 0)
            check(f"read_tlv({tag},{len(content)})", read, [True, tag, len(ref_len(len(content))[1]) + 1, len(content), len(enc)])
            unwrap = r.run("der_unwrap_tag", enc, 0, tag)
            check(f"unwrap({tag},{len(content)})", unwrap, [True, content, len(enc)])
            wrong = r.run("der_unwrap_tag", enc, 0, tag ^ 1)
            check(f"unwrap_wrong({tag})", wrong[0], False)
        for bad in [b"", b"\x04", b"\x04\x80\x00", b"\x04\x81\x01\xff", b"\x04\x82\x00\x80" + bytes(128),
                    b"\x04\x82\x01\x00" + bytes(10), b"\x04\x05\x01\x02", b"\x1f\x01\x00",
                    b"\x04\x85\x01\x00\x00\x00\x00"]:
            got = r.run("der_read_tlv", bad, 0)
            check(f"read_tlv_negative({bad[:6].hex()})", got[0], False)
        # truncated header: length bytes missing
        check("read_tlv_trunc_header", r.run("der_read_tlv", b"\x04\x82\x01", 0)[0], False)
        # out-of-bounds offsets
        check("read_tlv_neg_off", r.run("der_read_tlv", b"\x04\x00", -1)[0], False)
        check("read_tlv_oob_off", r.run("der_read_tlv", b"\x04\x00", 2)[0], False)
        # non-minimal long lengths
        check("tlv_bad_tag", r.run("der_tlv_encode", 256, b"")[0], False)
        check("tlv_bad_tag_neg", r.run("der_tlv_encode", -1, b"")[0], False)

        # ---- ECDSA raw <-> DER ----
        rng = random.Random(2026)
        vectors = [
            (0, 0),
            (1, 1),
            (0x80, 0x80),
            ((1 << (48 * 8 - 1)), (1 << (48 * 8 - 1)) | 1),
            ((1 << 383) + 12345, (1 << 382) + 999),
        ]
        for _ in range(12):
            vectors.append((rng.randrange(1 << 384), rng.randrange(1 << 384)))
        for idx, (ri, si) in enumerate(vectors):
            raw = ri.to_bytes(48, "big") + si.to_bytes(48, "big")
            der_py = encode_dss_signature(ri, si)
            ok, der_bin = r.run("der_ecdsa_sig_from_raw", raw)
            check(f"ecdsa_from_raw[{idx}] ok", ok, True)
            check(f"ecdsa_from_raw[{idx}] der", der_bin, der_py)
            ok2, raw2 = r.run("der_ecdsa_sig_to_raw", der_py, 48)
            check(f"ecdsa_to_raw[{idx}]", (ok2, raw2), (True, raw))
            check(f"ecdsa_decode_dss[{idx}]", decode_dss_signature(der_bin), (ri, si))
        # invalid raw/signature shapes
        check("ecdsa_from_raw_empty", r.run("der_ecdsa_sig_from_raw", b"")[0], False)
        check("ecdsa_from_raw_odd", r.run("der_ecdsa_sig_from_raw", b"\x01")[0], False)
        # trailing byte after SEQUENCE
        good_der = encode_dss_signature(1, 2)
        check("ecdsa_to_raw_trailing", r.run("der_ecdsa_sig_to_raw", good_der + b"\x00", 48)[0], False)
        # non-canonical leading zero on small integer
        bad_der = b"\x30\x07\x02\x02\x00\x01\x02\x01\x02"
        check("ecdsa_to_raw_nonminimal", r.run("der_ecdsa_sig_to_raw", bad_der, 48)[0], False)
        # negative integer
        neg_der = b"\x30\x06\x02\x01\x80\x02\x01\x02"
        check("ecdsa_to_raw_negative", r.run("der_ecdsa_sig_to_raw", neg_der, 48)[0], False)
        # integer too large for coord_len
        big_der = b"\x30\x07\x02\x02\x01\x00\x02\x01\x02"
        check("ecdsa_to_raw_too_big", r.run("der_ecdsa_sig_to_raw", big_der, 1)[0], False)

        # ---- PEM encode/decode ----
        for label, der in [
            ("CERTIFICATE", b"\x30\x82\x01\x00" + bytes(range(256))),
            ("PRIVATE KEY", b""),
            ("EC PARAMETERS", b"\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07"),
        ]:
            ok, pem = r.run("pem_encode", label, der)
            check(f"pem_encode({label})", (ok, pem), (True, ref_pem(label, der)))
            ok2, out, nxt = r.run("pem_decode", pem.encode(), label)
            check(f"pem_decode({label})", (ok2, out, nxt), (True, der, len(pem)))
        for bad_label in ["", "A\nB", "A\rB", "A-B"]:
            ok, pem = r.run("pem_encode", bad_label, b"abc")
            check(f"pem_encode_bad_label({bad_label!r})", (ok, pem), (False, ""))

        # strict padding / invalid base64 rejection
        for body in ["3q2+7w", "3q2+7w=", "3q2-7w==", "3q2+7x==", "====", "3q2+7w==AAAA"]:
            pem = f"-----BEGIN CERT-----\n{body}\n-----END CERT-----\n".encode()
            ok, out, nxt = r.run("pem_decode", pem, "CERT")
            check(f"pem_decode_bad_b64({body!r})", ok, False)

        # CRLF input
        der = b"hello der payload \x00\xff"
        pem_lf = ref_pem("CERTIFICATE", der)
        pem_crlf = pem_lf.replace("\n", "\r\n")
        ok, out, nxt = r.run("pem_decode", pem_crlf.encode(), "CERTIFICATE")
        check("pem_decode_crlf", (ok, out, nxt), (True, der, len(pem_crlf)))
        # whitespace inside body (spaces/tabs) is ignored
        b64 = base64.b64encode(der).decode()
        messy = f"-----BEGIN CERTIFICATE-----\r\n {b64[:4]}\t{b64[4:9]} \r\n{b64[9:]}\r\n-----END CERTIFICATE-----\r\n"
        ok, out, nxt = r.run("pem_decode", messy.encode(), "CERTIFICATE")
        check("pem_decode_whitespace", (ok, out), (True, der))

        # multi-cert chain iteration using next_off
        d1 = b"\x30\x03\x02\x01\x01"
        d2 = b"\x30\x03\x02\x01\x02"
        p1 = ref_pem("CERTIFICATE", d1)
        p2 = ref_pem("CERTIFICATE", d2)
        chain = (p1 + p2).encode()
        ok, out1, off1 = r.run("pem_decode", chain, "CERTIFICATE")
        check("pem_chain_first", (ok, out1, off1), (True, d1, len(p1)))
        rest = chain[off1:]
        ok2, out2, off2 = r.run("pem_decode", rest, "CERTIFICATE")
        check("pem_chain_second", (ok2, out2, off2), (True, d2, len(p2)))
        # preamble before the first block is allowed
        okp, outp, offp = r.run("pem_decode", b"junk text\r\n" + ref_pem("CERTIFICATE", d1).encode(), "CERTIFICATE")
        check("pem_decode_preamble", (okp, outp), (True, d1))

        # >70 KiB payload round-trip (exercises chunked >65535 builder).
        # The payload is embedded in a temporary wrapper source because a single
        # 150 KiB command-line argument exceeds Linux MAX_ARG_STRLEN.
        big = bytes((i * 37 + 11) & 0xFF for i in range(75000))
        src = f"""(program [] () -> (bool str)
  (%big (const bytes #x"{big.hex()}"))
  (%label (const str "DATA"))
  ((%ok %pemv) (call @pem_encode [] (str bytes) -> (bool str) %label %big))
  (%pb (prim str_as_bytes %pemv))
  (%plen (prim bytes_len %pb))
  ((%dok %out %next) (call @pem_decode [] (bytes str) -> (bool bytes i64) %pb %label))
  (%eq (prim bytes_eq %out %big))
  (%nextok (prim eq %next %plen))
  (%a0 (prim and %ok %dok))
  (%a1 (prim and %a0 %eq))
  (%res (prim and %a1 %nextok))
  (results %res %pemv))
"""
        res_big = r.run_source(src, "bigpem")
        check("pem_big_roundtrip", res_big[0], True)
        pem_big = res_big[1]
        check("pem_big_matches_reference", pem_big, ref_pem("DATA", big))
        max_line = max(len(line) for line in pem_big.splitlines()[1:-1])
        check("pem_big_line_wrap", max_line, 64)

        print(f"oracle: {cases} cases, {len(fails)} failures")
        if fails:
            for name, detail in fails[:60]:
                print(f"  FAIL {name}: {detail}")
            if len(fails) > 60:
                print(f"  ... and {len(fails) - 60} more")
            return 1
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
