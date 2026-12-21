# Authoring feedback

Notes from implementing `binaric-der` in pure Binaric `.sexpr` RVSDG, kept
separate from the library deliverables.

## Language / compiler friction

- **Bare operands only.** Every operand position in `prim`, `select`, `call`,
  and `theta` initializers requires a bound `%var`; inline `(const ...)` or
  nested `(prim ...)` is rejected. This is clear once learned, but writing
  arithmetic-heavy helpers (base64 packing, length encoding, OID VLQ) requires
  a long sequence of single-use bindings.
- **Multi-output branch arity.** `if` branches must return the same number of
  values, and the statement binding around an `if` must match that arity. A
  single `%res` wrapper around a 2- or 5-output `if` fails with a useful error,
  though it is easy to hit when nesting conditionals. Using `select` for plain
  value logic and reserving `if` for linear `buf` threading avoided most of
  these failures.
- **`theta` always runs at least once.** Zero-trip loops need an explicit
  outer `if` guard (or a loop body that tolerates one extra iteration). This
  showed up in the OID continuation loop and the base64 full-quartet loop.
- **No nested call in operand position** also applies to `call` arguments and
  `theta` results; separating helper calls into named bindings made graphs
  verbose but predictable.
- **Import diagnostics.** `binaric project import-dir` reports
  `pending import '...'` for callers whose callee failed to parse, which can
  initially hide the underlying error in the callee. Running the import again
  after fixing the reported syntax error in the leaf file quickly surfaced the
  next one.

## Performance / testing notes

- A naive byte-by-byte `_find_bytes` calling a matcher helper at every candidate
  position made the >70 KiB PEM oracle test take minutes in the interpreter.
  Scanning for the needle's first byte before calling the matcher, and replacing
  `_b64_val` calls with an inline 128-byte lookup table, reduced the full oracle
  run to about a minute.
- Linux `MAX_ARG_STRLEN` (~128 KiB per argv string) prevents passing a 70 KiB
  payload as a hex CLI argument to `binaric run`; the oracle embeds the large
  payload in a temporary wrapper `.sexpr` source inside its temp directory
  instead, keeping the repository store untouched.
- `buf_new`'s 65,535-byte cap is well known, but every large-output path in the
  library needed explicit chunk state (`buf`, `used`, accumulator `bytes`)
  threaded through `theta` and calls; the `binaric-auth` flush pattern was a
  useful reference.
