## wtr v1.1.0 — faster DNS, safer TUI exit, truthful reports

This release fixes several long-standing rough edges: interactive quitting is immediate
and safe, DNS lookups are cached instead of re-run on every cycle, invalid `-B`/`-I`
combinations are rejected, and reports/JSON are easier to consume.

**Fixed**

- Ctrl+C in the interactive mode no longer closes ICMP handles while a worker may still
  be blocked inside `IcmpSendEcho2`; the engine owns handle cleanup and releases handles
  only after its workers have returned.
- A closed key-input channel no longer spins the TUI loop at 100% CPU; the program shuts
  down cleanly when stdin reaches EOF or fails.
- Reverse DNS and ASN lookups are no longer repeated for every reply: final results,
  including negative answers, are cached per address, while transient DNS failures are
  retried on a later cycle.
- `-B/--bind` now rejects an address from the wrong family for the target instead of
  being silently ignored.
- `-I/--interface` now reports an error for IPv4 targets and for unknown numeric
  interface indexes instead of silently probing through a different interface.
- Writing the report now returns a non-zero exit code when stdout fails, matching JSON
  mode, instead of silently reporting success.
- JSON output always emits `hops` and each hop's `names` as arrays (`[]`) instead of
  `null` when empty.

**Changed**

- `q` and Ctrl+C in the interactive mode now exit immediately instead of waiting up to
  the probe timeout (`-t`) for an in-flight `IcmpSendEcho2` call.
- `-n/--no-dns` now disables only reverse-name lookups: with `-a` (or the TUI `a` key
  when `-a` is enabled) ASN values are still collected without PTR queries.
- The report header now includes the target (original input and resolved address), the
  interface and the number of completed cycles.
- The documented and module-required Go version is now synchronized at 1.24+.

**Asset:** `wtr.exe` — windows/amd64, built with Go 1.27.4 (CGO off, `-trimpath -ldflags "-s -w"`).
