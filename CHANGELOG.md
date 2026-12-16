# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Save and replay of decoded sessions: `--save FILE` tees every decoded record
  to versioned JSONL while capture continues, and `--replay FILE` reopens a
  saved session without live capture. In the TUI, `:save` (`:w`) and `:open`
  (`:o`) do the same from the command bar. The on-disk schema (version 1) is
  documented in [`docs/session-format.md`](docs/session-format.md).

### Changed

- The TLS stack (rustls, tokio-rustls and rcgen) now runs on the `aws-lc-rs`
  crypto provider, and the `ring` crate is no longer compiled or linked into
  tapgres. The provider is also selected explicitly in the MITM proxy instead
  of being inferred from crate features. Building from source now requires
  CMake, which `aws-lc-sys` uses to compile the AWS-LC C library; the Nix
  shell/package and the AUR `tapgres` package provide it, as do CI runners.
- Timestamps are now produced by [`jiff`](https://docs.rs/jiff) instead of
  `chrono`, which is no longer a dependency. Output is unchanged: log lines
  still carry a local `HH:MM:SS.mmm` prefix and saved sessions still store
  RFC 3339 timestamps with millisecond precision in the local offset (`Z`
  when it is UTC). Reading a session is slightly more lenient: a trailing
  RFC 9557 `[zone]` annotation and a `+HHMM` offset without a colon are now
  accepted, while fractional seconds longer than nine digits (never written
  by tapgres) are rejected.

### Security

- Dropped the unmaintained `rustls-pemfile` crate (RUSTSEC-2025-0134) in
  favour of the `PemObject` API built into `rustls-pki-types`, which rustls
  re-exports. `--tls-cert`/`--tls-key` behave as before, including acceptance
  of PKCS#8, PKCS#1 and SEC1 private keys.

## [0.3.0]

## [0.2.0]

## [0.1.0]

Release notes for 0.3.0 and earlier are on the project's
[GitHub releases](https://github.com/sunng87/tapgres/releases) page; this file
tracks changes going forward.
