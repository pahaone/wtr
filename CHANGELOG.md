# Changelog

All notable changes to wtr are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] - 2026-12-30

### Fixed

- Ctrl+C in the interactive mode no longer closes ICMP handles while a worker may still
  be blocked inside `IcmpSendEcho2`; the engine now owns handle cleanup and releases
  handles only after its workers have returned.
- A closed key-input channel no longer spins the TUI loop at 100% CPU; the program now
  shuts down cleanly when stdin reaches EOF or fails.
- Reverse DNS and ASN lookups are no longer repeated for every reply: final results,
  including negative answers, are cached per address, while transient DNS failures are
  retried on a later cycle.
- `-B/--bind` now rejects an address from the wrong family for the target instead of
  being silently ignored.
- `-I/--interface` now reports an error for IPv4 targets and for unknown numeric
  interface indexes instead of silently probing through a different interface.
- Writing the report now returns a non-zero exit code when stdout fails, matching JSON
  mode, instead of silently reporting success.
- JSON output now always emits `hops` and each hop's `names` as arrays (`[]`) instead of
  `null` when empty.

### Changed

- `q` and Ctrl+C in the interactive mode now exit immediately instead of waiting up to
  the probe timeout (`-t`) for an in-flight `IcmpSendEcho2` call.
- `-n/--no-dns` now disables only reverse-name lookups: with `-a` (or the TUI `a` key
  when `-a` is enabled) ASN values are still collected without PTR queries.
- The report header now includes the target (original input and resolved address), the
  interface and the number of completed cycles.
- The documented and module-required Go version is now synchronized at 1.24+.

## [1.0.5] - 2026-12-16

### Fixed

- Data race on the ASN toggle: pressing `a` changed the flag while resolver workers and
  renderers read it without synchronization. The flag is now atomic.
- `Resolver.Wait()` is idempotent and late `Enqueue`/`SetASN` calls after shutdown are
  no-ops instead of panicking on a closed channel.
- The exit drain delay was paid twice on normal quits and on startup errors where no
  probe had been sent. It now happens once and only if probes actually reached iphlpapi.

### Changed

- Long-lived worker goroutines replace the goroutine-per-probe dispatch. On the 480-probe
  benchmark (`-m 30 -q 16`), a cycle went from 50.3 ms to 30.4 ms, with allocations down
  from 450 to 45 per cycle.
- The per-handle reply buffer is sized from the payload (`-p`) instead of a fixed 64 KiB:
  `-z 24` no longer allocates 1.5 MB for reply buffers.
- TUI truncation no longer allocates when nothing is cut, JSON mode writes bytes directly,
  `errnoCode` unwraps via `errors.As`, and the interval timer is reused.

Behavior of every flag and the JSON schema (`wtr/1`) is unchanged.

## [1.0.4] - 2026-12-07

### Added

- Pressing `a` in the interactive mode now starts collecting ASN values on the fly for
  hops that are already visible, instead of only toggling an empty column.

### Fixed

- The console no longer leaves `ENABLE_VIRTUAL_TERMINAL_INPUT` enabled, which broke
  command history in `cmd.exe` after exiting wtr.
- The reported version was corrected from `0.1.0` to `1.0.4`.

### Changed

- The keys hint always shows `a — ASN`.
- Documentation clarifies that `-i` is a minimum interval and that a cycle is dominated
  by `-t` when hops stay silent.

## [1.0.3] - 2026-12-01

### Fixed

- `q` now exits the interactive mode cleanly.

### Changed

- Host cells show the IP address before the resolved name.
- User-facing messages, help and errors are in English.

## [1.0.0] - 2026-11-27

### Added

- Initial release: an `mtr`-style traceroute for Windows that works without administrator
  rights via `iphlpapi` (`IcmpSendEcho2` / `Icmp6SendEcho2`).
- Interactive table, report (`-r`) and JSON (`--json`) modes, with automatic fallback
  to report mode when output is not a console.
- IPv4/IPv6 selection, reverse DNS, Team Cymru ASN lookup, jitter columns, source and
  interface binding, configurable interval, timeout, payload size and parallel handles.
- Encoding fixes for non-ASCII output.

[Unreleased]: https://github.com/pahaone/wtr/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/pahaone/wtr/compare/v1.0.5...v1.1.0
[1.0.5]: https://github.com/pahaone/wtr/compare/v1.0.4...v1.0.5
[1.0.4]: https://github.com/pahaone/wtr/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/pahaone/wtr/releases/tag/v1.0.3
[1.0.0]: https://github.com/pahaone/wtr/releases/tag/v1.0.0
