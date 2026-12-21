# binaric-der

A small, dependency-free Binaric library implementing the ASN.1 DER and PEM
primitives needed by X.509 and ACME tooling. All code is pure Binaric RVSDG
(`[]` effects) and builds to a single bundle at `dist/binaric-der.bnr`.

## Public API

| Root | Signature | Purpose |
| --- | --- | --- |
| `der_len_encode` | `(i64) -> (bool bytes)` | Canonical DER definite length encoding (short form, or `0x80|n` + minimal big-endian bytes for lengths up to `0xffffffff`). |
| `der_tlv_encode` | `(i64 bytes) -> (bool bytes)` | Encode a single-octet tag TLV. |
| `der_integer_u_encode` | `(bytes) -> (bool bytes)` | Encode an unsigned big-endian magnitude as a DER INTEGER, trimming leading zero bytes and adding a sign byte when the high bit is set. |
| `der_bit_string_encode` | `(bytes i64) -> (bool bytes)` | Encode a DER BIT STRING with `unused_bits` in `0..=7`. |
| `der_oid_encode` | `(str) -> (bool bytes)` | Encode a dotted-decimal OBJECT IDENTIFIER as `0x06` with base-128 VLQ subidentifiers. |
| `der_read_tlv` | `(bytes i64) -> (bool i64 i64 i64 i64)` | Read one strict DER TLV at `offset`: `(ok, tag, content_off, content_len, next_off)`. Rejects indefinite, non-minimal, over-4-byte, truncated, and out-of-bounds lengths. |
| `der_unwrap_tag` | `(bytes i64 i64) -> (bool bytes i64)` | Read a TLV and require `tag == expected_tag`, returning its content slice and `next_off`. |
| `der_ecdsa_sig_from_raw` | `(bytes) -> (bool bytes)` | Convert raw `r || s` (even non-empty length, e.g. 96 bytes for P-384) into DER `SEQUENCE { INTEGER r, INTEGER s }`. |
| `der_ecdsa_sig_to_raw` | `(bytes i64) -> (bool bytes)` | Parse strict DER ECDSA signature with no trailing bytes, validate canonical non-negative integers, and left-pad each to `coord_len` bytes. |
| `pem_encode` | `(str bytes) -> (bool str)` | RFC 7468 PEM armor: Base64 (standard alphabet, `=` padding) wrapped at 64 columns, labeled BEGIN/END lines. |
| `pem_decode` | `(bytes str) -> (bool bytes i64)` | Find the first matching PEM block (LF or CRLF), ignore ASCII whitespace inside the body, decode strict padded standard Base64, and return `next_off` past the END line for chain iteration. |

All outputs are chunked through `<= 32 KiB` mutable buffers and joined with
`bytes_concat`, so payloads larger than 65,535 bytes work without hitting the
`buf_new` size cap. Internal helpers live in `lib/_*.sexpr` and are not public
roots.

## Published package

The library ships as one signed package in the catalog published at
<https://lpreimesberger.github.io/binaric-der>. Trust keys are committed in
[`keys/`](keys/).

| package | effects | bundle id |
| --- | --- | --- |
| `binaric-der` | none (pure) | `9ba4440831051581117968a11ddd4c000178b237cfabffad7f87fc8265d22109` |

Record `seq` 1, license `MIT`, author fingerprint
`d330227ca04ca3303d74d0ba31b67f207725f0b8c671b6077db85fb6a218e023`.

```sh
binaric pkg search --index https://lpreimesberger.github.io/binaric-der \
  --trust keys/catalog.bpub.json
```

## Build and test

```sh
binaric project check
binaric project test
binaric project build --all
binaric bundle inspect dist/binaric-der.bnr
python3 test/oracle.py
```

`test/oracle.py` copies `.binaric/` into a temporary directory (deleted on exit)
and cross-checks the library against Python references and the `cryptography`
package (ECDSA raw/DER conversion, strict TLV rejection, OID encoding, base64/PEM
line wrapping, CRLF input, multi-certificate chain iteration, and a >70 KiB
payload round-trip).

## License

MIT — see `LICENSE`.
