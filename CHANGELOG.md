# Changelog

All notable changes to `audit-trail` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Fixed

- **A last record torn after its length no longer stops the file from
  opening.** When the last append reached the disk only in part (the
  file's new length and the record's length did, some of its other bytes
  did not: a power cut in the middle of the write), `Chain::open_file`
  refused with `Error::HashMismatch` or `Error::InvalidFormat`, the errors
  of a tampered record, and `Chain::open_file_repairing_tail` refused the
  same way, so the log could not be opened at all. A last record that
  fits the file but does not decode or verify, with nothing after it, is
  now an incomplete last record: `open_file` returns `Error::Truncated`
  and changes nothing, and `open_file_repairing_tail` keeps its bytes in
  `<path>.cut-<offset>` and cuts it, as for a record cut short. A changed
  last record leaves the same bytes and is treated the same way; a
  changed record that others follow is still `Error::HashMismatch`. A
  tear that reaches the length itself (the block holding all or part of
  it lost) is still refused.

---

## [1.2.0] - 2026-11-04

A security and edge-case review of the whole crate before the suites
that use it reach 1.0. No public API change; the wire format and every
existing hash are unchanged (pinned by a test). A minor release rather
than a patch: appends and opens that 1.1.0 accepted are now refused (a
field containing `0x1f`, a symbolic link, a file others can write, a
second writer), and `libc` is a new dependency on Unix.

### Security

- **Field boundaries in the hash.** The hashed bytes separate fields
  with `0x1f` but do not length-prefix them, so text containing `0x1f`
  could be moved from one field to the next (actor `"eve\x1fadmin"`,
  action `"x"` versus actor `"eve"`, action `"admin\x1fx"`) without
  changing the hash. `Chain::append` now refuses a field containing
  `0x1f` and `Verifier::verify` refuses such a record, both with
  `Error::InvalidFormat`. A chain written before this change verifies
  unless one of its fields holds that byte.
- **`FileReader` allocation.** A 4-byte length prefix claiming 4 GiB
  made the reader allocate and zero 4 GiB before reading (about 9 s on
  the dev host). The frame buffer now grows with the bytes actually
  read. On a 32-bit target the same prefix overflowed `4 + len` and
  panicked.
- **One writer per file.** Built with Rust 1.89 or later (detected by a
  build script; the MSRV stays 1.85), `Chain::open_file` holds an
  exclusive lock on `<path>.lock` for the chain's lifetime, so a second
  open of the same file, in any process, fails with `Error::Io` instead
  of interleaving two chains. In every build, a file that grows while it
  is being verified is refused.
- **Symbolic links and permissions.** `Chain::open_file` and
  `FileSink::open_or_create_private` no longer follow a symbolic link at
  the path (`O_NOFOLLOW` on Unix, so a planted link cannot make them
  create or write another file; checked right after the open on
  Windows), and `open_file` refuses anything but a regular file. On Unix
  `open_file` makes an existing file that others can read owner-only,
  and refuses one that others can write (`fchmod`/`fstat` on the open
  handle).
- **Writes after a torn record.** After an I/O error, `FileSink` may
  have left part of a record in the file; a retried append landed behind
  it, mid-file, where no repair could reach. `FileSink` now refuses
  every write, flush and sync after its first I/O error
  (`SinkError::Closed`); reopening with `open_file_repairing_tail` cuts
  the torn record.

### Fixed

- `FileReader` ended cleanly on a file cut inside a record's 4-byte
  length prefix; it now yields `Error::Truncated`, as `open_file` does.
- A crash on a file system that allocates lazily can leave the end of
  the file as zeros. `open_file` reported that as `InvalidFormat`
  (tampering); it is now `Error::Truncated`, and
  `open_file_repairing_tail` cuts it. Zeros followed by anything else are
  still refused.
- A file cut inside its 16-byte header could never be opened again; it
  is now `Error::Truncated`, and the repairing open cuts it and writes a
  fresh header. A short file that is not the start of a header is
  `InvalidFormat`.
- A second cut at the same offset failed with `Error::Io` because
  `<path>.cut-<offset>` existed; it now goes to `<path>.cut-<offset>.<n>`.
- The repairing open read the whole tail into memory (up to 4 GiB); it
  now streams it to the cut file.

### Changed

- Durability: a created chain file's header is synced together with its
  directory entry (Unix), by `open_file` and by both `FileSink`
  constructors; a cut file's directory entry is synced too.
- `open_file` decodes records in place: no allocation per record
  (3 per record before), about 37% faster on a 10 000-record chain
  (2.6 ms to 1.6 ms on the dev host).
- Documentation: a "What a chain proves" section (crate docs, README,
  `docs/API.md`) states what verification cannot see on its own (records
  removed from the end; a rewrite by someone who can recompute unkeyed
  hashes) and the defences (an external copy of the tail, a keyed
  `Hasher`). `MonotonicClock` documents that it carries a clock stepped
  far forward. The README file example uses `Chain::open_file`. The crate
  docs no longer point at a private roadmap file.
- `cargo clippy --all-targets --no-default-features` and `cargo test
  --no-default-features` failed to compile the `append` and `verify`
  benches and `tests/codec.rs`; those now require `alloc`.
- New `benches/file.rs` (file append with and without sync, open and
  replay of a 10 000-record chain) and `tests/alloc.rs` (allocations
  counted per record).

### Dependencies

- `libc` 0.2 (Unix only, with `std`, no default features) for the
  `O_NOFOLLOW` constant. No `unsafe` is added; the crate stays
  `forbid(unsafe_code)`.

---

## [1.1.0] - 2026-10-28

Additive: opening a chain file in one verified call, owner-only files,
durability, and a clock that never goes back. No breaking change; the
wire format is unchanged.

### Added

- `Chain::open_file` and `Chain::open_file_repairing_tail`, with
  `OpenReport`: create or open a chain file, verify every record, and
  resume at the tail. A file that ends inside a record is
  `Error::Truncated`, distinct from tampering; the repairing variant
  keeps the incomplete bytes in `<path>.cut-<offset>` before cutting them.
- `FileSink::open_or_create_private`: a created file is owner-only on
  Unix (`0o600`).
- `FileSink::sync`: flush and `sync_data`.
- `Sink::flush` (provided method, default no-op) and `Chain::flush`.
- `Chain::clock`.
- `MonotonicClock<C>`: timestamps that never go back, with
  `advance_past` for resumed chains.

### Security

- `#![forbid(unsafe_code)]` at the crate root (the crate already had no
  `unsafe`).
- `open_file` checks a record's length against the file's size before
  allocating, so a corrupt length cannot exhaust memory.

---

## [1.0.1] - 2026-05-20

**Docs / examples patch.** No code changes; no public API changes.

### Added

- `examples/` directory with three runnable demonstrations:
  - `examples/in_memory.rs` — build a SHA-256 chain with `MemorySink`
    + `SystemClock`, print the records, verify.
  - `examples/file_log.rs` — write a chain to a temp file via
    `FileSink`, reopen with `FileReader`, replay through `Verifier`.
  - `examples/tamper_detection.rs` — mutate one record and watch
    `Verifier` reject it with the exact failing `RecordId`.
  - Each example gated on `required-features = ["sha2"]` via three
    new `[[example]]` entries in `Cargo.toml`.
- `docs/API.md` — comprehensive public API reference covering every
  type, trait, function, and constant in the crate. Includes:
  - Quick navigation pointing at the new examples.
  - Per-item signatures, descriptions, error contracts, and 1–2 code
    examples.
  - Grouping: core types → pluggable traits → `Chain`/`Verifier` →
    `codec` → reference implementations → errors → patterns.
  - Cross-references via anchor links.
- README **Examples** section listing the three runnable examples.
- README **Documentation** section linking `docs/API.md` and
  `docs.rs/audit-trail`.

### Changed

- Crate version bumped to `1.0.1`.
- Repository restructure: release notes moved to `docs/releases/`
  and benchmark baselines to `docs/benchmarks/` via `git mv` (history
  preserved). Cross-references in `docs/API.md` updated accordingly.

[Unreleased]: https://github.com/jamesgober/audit-trail/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/jamesgober/audit-trail/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/jamesgober/audit-trail/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/jamesgober/audit-trail/releases/tag/v1.0.1

---

## [1.0.0] - 2026-05-20

**Stable release.** Public API and on-disk codec format are
semver-frozen for the `1.x` line. No code changes since `v0.9.0` —
this release is the audit-closing milestone declaration.

### Changed

- Crate version bumped to `1.0.0`.
- README **Status** section now declares `1.x` API stability, wire
  stability (`FORMAT_VERSION = 0x01`), and MSRV stability (Rust 1.85).
- README quick-start snippet uses the `"1"` major-version constraint:
  `audit-trail = { version = "1", features = ["sha2"] }`.

### Stability promises

- **API:** every public item in the `1.0.0` rustdoc is stable for
  `1.x`. Additions are allowed; renames, removals, and signature
  changes are reserved for `2.0`.
- **Wire format:** any `1.x` reader decodes any `1.x` writer's
  output. The 16-byte file header's `FORMAT_VERSION = 0x01` is
  reserved for the current encoding; a future incompatible format
  would bump it.
- **MSRV:** Rust 1.85, fixed for `1.x`.

[1.0.0]: https://github.com/jamesgober/audit-trail/releases/tag/v1.0.0

---

## [0.9.0] - 2026-05-20

**Feature freeze.** Pre-1.0 audit pass. No new public features; no
existing public item changed signature, was renamed, or was removed.

### Added

- `src/error.rs` lib unit tests: `Display` coverage for every `Error`
  variant (including previously-unexercised `ChainBroken`, `Capacity`,
  `Io`) and every `SinkError` variant (`Io`, `Capacity`, `Closed`,
  `Other`); `Error::source` chain test; `From<SinkError> for Error`
  test. 4 new tests.
- `src/record.rs` lib unit tests: `RecordId::GENESIS`,
  `Outcome::as_u8` stable encoding, `Record` accessor round-trip,
  `Record::with_hash` field-swap invariant. 4 new tests.
- `docs/benchmarks/v0.9.0-baseline.md` — captured `append` and
  `verify` numbers across all three reference hashers (XOR baseline,
  Sha256, Blake3) on the dev host. Future releases compare against
  this baseline for regression detection.

### Changed

- `src/sink.rs` — `Sink::write` now documents its `# Errors` contract:
  `SinkError` propagates via `Chain::append` as `Error::Sink` without
  advancing chain state, leaving callers free to retry.
- `src/codec.rs` — `encode_record` now has a proper `# Errors` section
  listing `Error::InvalidFormat` as the only failure mode (string
  field longer than `u32::MAX`).
- `src/record.rs` — the lone `#[allow(clippy::too_many_arguments)]` on
  `Record::new` now carries a justification comment explaining why
  the eight-argument constructor is the right shape.
- README gained a **Status** section announcing feature freeze and
  linking to the audit summary and benchmark baseline.
- README quick-start version bumped to `"0.9"`.
- Crate version bumped to `0.9.0`.

### Fixed

- Nothing user-visible. The audit pass tightened internal
  documentation and tests without changing any public behaviour.

[0.9.0]: https://github.com/jamesgober/audit-trail/releases/tag/v0.9.0

---

## [0.7.0] - 2026-05-20

### Added

- `SystemClock` (feature `std`) — wall-clock `Clock` impl backed by
  `std::time::SystemTime`. Returns nanoseconds since the Unix epoch.
  Saturates at `u64::MAX` for far-future timestamps; returns
  `Timestamp::EPOCH` if the system clock is pre-epoch.
  - `SystemClock::new()` (const), `impl Default`, `impl Clone`,
    `impl Copy`, `impl Debug`.

### Changed

- `FileReader` now reuses a single internal scratch buffer instead of
  allocating a fresh `Vec<u8>` for every record. Removes one allocation
  per `next()` call; behaviour and public API are unchanged.
- README quick-start examples simplified — both the in-memory and
  file-persistence examples now use `SystemClock` instead of an
  inline `Clock` impl.
- README quick-start version bumped from `"0.6"` to `"0.7"`.
- Crate version bumped to `0.7.0`.

[0.7.0]: https://github.com/jamesgober/audit-trail/releases/tag/v0.7.0

---

## [0.6.0] - 2026-05-20

### Added

- `Blake3Hasher` (feature `blake3`) — reference BLAKE3 hasher backed by
  the `blake3` crate. Same `Hasher` interface as `Sha256Hasher`.
- `tests/codec_proptest.rs` — 4 property tests (256 random cases each):
  encode/decode round-trip, multi-record round-trip, single-byte
  mutation never panics, arbitrary truncation never panics. New
  `proptest` dev-dependency.
- `benches/append.rs` — criterion benchmark of `Chain::append`
  throughput across XOR, SHA-256, BLAKE3 hashers.
- `benches/verify.rs` — criterion benchmark of `Verifier::verify`
  replaying a 1 000-record chain across the same three hashers.
- New `criterion` dev-dependency.

### Changed

- Crate version bumped to `0.6.0`.
- README quick-start version bumped from `"0.5"` to `"0.6"`.
- README feature matrix gained a `blake3` row; new "Benchmarks"
  subsection with `cargo bench` invocation.
- `src/hashers/mod.rs` cfg-gates: `mod` declaration is now
  `cfg(any(feature = "sha2", feature = "blake3"))`.

### Fixed

- `cargo doc` (without `--all-features`) no longer emits an
  unresolved-link warning for `Sha256Hasher` in the crate-level
  rustdoc. Feature-gated re-exports are now referenced as plain code
  in cross-feature prose.

[0.6.0]: https://github.com/jamesgober/audit-trail/releases/tag/v0.6.0

---

## [0.5.0] - 2026-05-20

### Added

- `codec` module (feature `alloc`) — stable binary record encoding.
  - `FORMAT_MAGIC` (`b"AUDTRAIL"`), `FORMAT_VERSION` (`0x01`),
    `FILE_HEADER_LEN` constants.
  - `write_file_header`, `verify_file_header` for the 16-byte file
    header.
  - `encode_record`, `decode_record` for length-prefixed record frames.
- `FileSink` (feature `std`) — append-only file-backed `Sink`.
  - `FileSink::open_or_create` writes the header on a fresh file,
    validates it on an existing file, and positions at end-of-file for
    appends.
  - `FileSink::new`, `FileSink::flush`, `FileSink::into_writer` for
    manual writer management.
- `FileReader` (feature `std`) — `Iterator<Item = Result<OwnedRecord>>`
  over a chain file. Validates the header lazily on the first call to
  `next()`, terminates cleanly on EOF, terminates on the first decode
  error.
- `Error::Truncated`, `Error::InvalidFormat`, `Error::Io` — new
  `#[non_exhaustive]`-safe variants for codec and I/O failures.
- `tests/codec.rs` — 11 round-trip and error-path tests covering record
  encode/decode, file header, truncated input, bad magic, bad version,
  bad UTF-8, invalid outcome byte, multi-record streams, empty fields.
- `tests/file_sink.rs` — 4 end-to-end tests: round-trip with verifier,
  reopen + resume across restart, bad-header rejection, mid-record
  truncation detection.
- README quick-start updated with a file-persistence example and a
  feature-matrix update.

### Changed

- `src/sinks.rs` restructured into `src/sinks/{mod, memory, file}.rs`
  to make room for `FileSink` alongside `MemorySink`. The `MemorySink`
  public API is unchanged.
- New `src/readers/{mod, file}.rs` module for streaming readers.
- README quick-start version bumped from `"0.4"` to `"0.5"`.
- Crate version bumped to `0.5.0`.

[0.5.0]: https://github.com/jamesgober/audit-trail/releases/tag/v0.5.0

---

## [0.4.0] - 2026-05-20

### Added

- New `alloc` feature flag. `std` now implies `alloc`. `OwnedRecord` and
  `MemorySink` are available with either `alloc` or `std`.
- New `sha2` feature flag. Adds `Sha256Hasher`, a reference SHA-256
  implementation backed by the `sha2` crate (`default-features = false`).
- `OwnedRecord` — owned counterpart to `Record<'a>` with `String`-backed
  fields. `OwnedRecord::from_record`, `OwnedRecord::as_record`, and
  `From<&Record<'_>>` for ergonomic round-tripping.
- `MemorySink` — in-memory reference `Sink` backed by `Vec<OwnedRecord>`.
  Exposes `new`, `with_capacity`, `len`, `is_empty`, `records`,
  `into_records`, `clear`.
- `Sha256Hasher` — reference `Hasher` for the most common compliance
  primitive (FIPS 180-4 SHA-256). 32-byte output, allocation-free, reuses
  internal state across records via `finalize_reset`.
- `tests/integration.rs` — end-to-end real-SHA-256 chain + verifier
  roundtrip (4 tests) covering clean verification, mutation detection,
  link tampering, and `OwnedRecord` round-trip.
- README quick-start now shows a real end-to-end usage example with
  `Sha256Hasher` + `MemorySink` + `Verifier`, plus a feature matrix.

### Changed

- README quick-start version bumped from `"0.2"` to
  `{ version = "0.4", features = ["sha2"] }`.
- `[features]` table: `default = ["std"]`, `std = ["alloc"]`,
  new `alloc = []`, new `sha2 = ["dep:sha2"]`.
- `docs.rs` metadata already builds with `all-features = true` — the new
  feature-gated items render under their feature labels via
  `#[cfg_attr(docsrs, doc(cfg(feature = "...")))]`.

[0.4.0]: https://github.com/jamesgober/audit-trail/releases/tag/v0.4.0

---

## [0.3.0] - 2026-05-20

### Added

- `Verifier<H>` — replays a chain of records and proves the chain is
  untampered. Detects mutated fields, broken hash links, skipped or
  reordered ids, and (optionally) non-monotonic timestamps. Exposes
  `Verifier::new`, `Verifier::resume`, `Verifier::with_strict_timestamps`,
  `Verifier::next_id`, `Verifier::last_hash`, `Verifier::last_timestamp`,
  `Verifier::verify`, and `Verifier::into_hasher`.
- `Record::with_hash(self, Digest) -> Self` — return a copy of a record
  with the hash field swapped. Supports the draft-then-hash construction
  pattern that the chain and external storage layers use.
- `Error::HashMismatch(RecordId)` — record's stored hash does not match
  the digest recomputed from its fields.
- `Error::LinkMismatch(RecordId)` — record's `prev_hash` does not equal
  the previous record's hash.
- `Error::IdMismatch(RecordId)` — record's id is not the expected next id
  in the chain.
- `tests/verify.rs` — 7 integration tests covering the verifier across
  the clean-chain path, each mutation class (field, link, id skip,
  timestamp regression), checkpoint resume, and relaxed-timestamp mode.

### Changed

- Internalised the canonical record encoding (`id || ts || actor ||
  action || target || outcome || prev_hash`, `0x1f`-separated) in a new
  crate-private `canonical` module. `Chain::append` and `Verifier::verify`
  now both call into the same encoder, so the producer and consumer of
  the hash cannot drift apart.
- CI workflow: bumped `actions/cache@v4` → `@v5` to clear the GitHub
  Node 20 deprecation annotation. `actions/checkout@v5` and
  `actions/setup-node@v5` were already on Node 24.

[0.3.0]: https://github.com/jamesgober/audit-trail/releases/tag/v0.3.0

---

## [0.2.1] - 2026-05-20

### Fixed

- CI fmt step failed on GitHub's Windows runner because its default
  `core.autocrlf=true` rewrote LF-committed sources to CRLF on checkout,
  which `rustfmt`'s `newline_style = "Unix"` then rejected. Added a
  `.gitattributes` enforcing LF on checkout for every text source
  (`*.rs`, `*.toml`, `*.md`, `*.yml`, `*.yaml`, `*.json`, `*.sh`) and
  explicitly marking common binary types, so the Windows job formats
  cleanly without changing committed bytes.

---

## [0.2.0] - 2026-05-20

### Added

- Public API surface for the Foundation milestone.
- `Record` type with the 5W tuple (`Actor`, `Action`, `Target`, `Outcome`,
  `Timestamp`) plus chain links (`prev_hash`, `hash`).
- `RecordId` newtype with `GENESIS` constant.
- `Digest` fixed-size hash output (`HASH_LEN = 32`) with `ZERO`,
  `from_bytes`, `as_bytes`, `into_bytes`, and `LowerHex` rendering.
- `Hasher` trait — pluggable, allocation-free hash function.
- `Sink` trait — pluggable persistence backend.
- `Clock` trait + `Timestamp` newtype (nanoseconds since Unix epoch).
- `Chain<H, S, C>` — append-only, hash-linked log generic over its three
  pluggable components, with `new`, `resume`, `append`, `next_id`,
  `last_hash`, `last_timestamp`, `sink`, `sink_mut`, and `into_parts`.
- `Error` enum (`Sink`, `ChainBroken`, `Capacity`, `NonMonotonicClock`)
  and `SinkError` enum (`Io`, `Capacity`, `Closed`, `Other`); both
  `#[non_exhaustive]`. `std::error::Error` impls under the `std` feature.
- Smoke tests covering genesis, chain linkage, clock monotonicity, sink
  failure propagation, and chain resume.
- Doc-tested rustdoc examples on every public item.

### Changed

- Bumped MSRV to 1.85 (required by `edition = "2024"`).
- CI matrix updated to `1.85.0` alongside `stable`.
- README MSRV badge and `Quick start` version updated.

---

## [0.1.0] - 2026-05-18

### Added

- Initial scaffold and repository bootstrap.
- REPS compliance baseline.
- CI for Linux/macOS/Windows on stable and MSRV.

[1.1.0]: https://github.com/jamesgober/audit-trail/compare/v1.0.1...v1.1.0
[0.2.1]: https://github.com/jamesgober/audit-trail/releases/tag/v0.2.1
[0.2.0]: https://github.com/jamesgober/audit-trail/releases/tag/v0.2.0
