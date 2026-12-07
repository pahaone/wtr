## wtr v1.0.4 — the "a" key collects ASN on the fly

Pressing `a` in the interactive mode used to only toggle the display of the `AS` column: ASN values were collected exclusively when the run started with `-a`, so without the flag the column stayed `?` forever. Now `a` starts (or stops) ASN collection on the fly — every already-seen hop is re-queued for the Team Cymru lookup, and names that are already resolved are not looked up a second time.

- `-a`/`--aslookup` keeps working exactly as before.
- With `-n` (DNS disabled entirely) the column still shows `?` — there is no resolver to query.
- Home routers often refuse TXT queries to `origin.asn.cymru.com`; if the column stays empty, use a public resolver: `wtr -S 8.8.8.8 <target>`.

Also: `wtr --version` now reports the real program version (`1.0.4`) instead of the stale `0.1.0`.

**Asset:** `wtr.exe` — windows/amd64, built with Go 1.27.4 (CGO off, `-trimpath -ldflags "-s -w"`).
