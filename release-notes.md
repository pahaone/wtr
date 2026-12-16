## wtr v1.0.5 — correctness and engine performance

This release is mostly plumbing: two concurrency bugs fixed, and the probing loop
reworked so a cycle costs a third less and allocates ten times less.

**Fixed**

- A data race on the ASN flag: pressing `a` in the interactive mode toggled a plain
  bool that resolver workers and renderers read without the lock (`-race` would
  catch it). The flag is now atomic.
- `Wait()` closed the DNS queue unconditionally: a second call (or any `Enqueue`
  racing with the shutdown) panicked on the closed channel. Closing is now
  idempotent and queued work after shutdown is a no-op.
- The exit drain delay was paid twice on every normal quit (~300 ms of dead time,
  and even on startup errors where no probe had been sent). Now: once per engine,
  and only if probes actually reached iphlpapi.

**Performance**

- Long-lived worker goroutines replaced the goroutine-per-probe dispatch. Measured
  on a benchmark cycle of 480 probes (`-m 30 -q 16`): 50.3 ms → 30.4 ms,
  450 → 45 allocations, 45 KiB → 7 KiB.
- The reply buffer is sized from `-p` (payload + margin, minimum 512 B) instead of
  a fixed 64 KiB per ICMP handle: `-z 24` used to cost 1.5 MB for nothing.
- Micro: allocation-free truncate fast path in the TUI renderer, JSON mode writes
  raw bytes, the interval timer is reused.

Behaviour of every flag and the JSON schema (`wtr/1`) is unchanged.

**Asset:** `wtr.exe` — windows/amd64, built with Go 1.27.4 (CGO off, `-trimpath -ldflags "-s -w"`).
