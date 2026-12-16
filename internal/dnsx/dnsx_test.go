package dnsx

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestASNQueryNames(t *testing.T) {
	cases := []struct {
		addr string
		want string
	}{
		// IPv4: octets in reverse order (Team Cymru format).
		{"8.8.8.8", "8.8.8.8.origin.asn.cymru.com"},
		{"1.2.3.4", "4.3.2.1.origin.asn.cymru.com"},
		{"208.69.34.220", "220.34.69.208.origin.asn.cymru.com"},
		// 4-in-6 must expand into the IPv4 form, not into half-nibbles.
		{"::ffff:1.2.3.4", "4.3.2.1.origin.asn.cymru.com"},
		// IPv6: 12 half-nibbles of the /48 prefix in reverse order.
		{"2001:df5:c00::1", "0.0.c.0.5.f.d.0.1.0.0.2.origin.asn.cymru.com"},
		{"2001:4860::1", "0.0.0.0.0.6.8.4.1.0.0.2.origin.asn.cymru.com"},
	}
	for _, c := range cases {
		got := asnQuery(netip.MustParseAddr(c.addr))
		if got != c.want {
			t.Errorf("asnQuery(%s):\n  got  %s\n  want %s", c.addr, got, c.want)
		}
	}
}

func TestASNQueryIPv6NibbleCount(t *testing.T) {
	// /48 = 12 half-nibbles, plus 4 suffix labels = 16 labels, i.e. 15 dots.
	q := asnQuery(netip.MustParseAddr("2a02:6b8::1:1"))
	n := 1
	for _, r := range q {
		if r == '.' {
			n++
		}
	}
	if n != 16 {
		t.Errorf("labels in %q: %d, want 16", q, n)
	}
}

func TestSetASNRequeuesSeenAddresses(t *testing.T) {
	// No workers are started: the queue is only inspected, nothing hits the network.
	r := &Resolver{
		names:  map[netip.Addr]*entry{},
		asns:   map[netip.Addr]*entry{},
		queued: map[netip.Addr]bool{},
		queue:  make(chan netip.Addr, 16),
	}
	a1 := netip.MustParseAddr("8.8.8.8")
	a2 := netip.MustParseAddr("1.1.1.1")

	// Both addresses were enqueued and resolved while ASN lookup was off (asnOn=false):
	// the names are cached, the addresses are no longer queued — the state right after
	// resolveOne has finished them.
	for _, a := range []netip.Addr{a1, a2} {
		r.names[a] = &entry{value: "example.", done: true}
	}

	r.SetASN(true)

	// Every known address must now have an ASN entry...
	if len(r.asns) != 2 {
		t.Fatalf("asns entries: %d, want 2", len(r.asns))
	}
	// ...and both must be back in the queue for the Cymru lookup.
	got := map[netip.Addr]bool{}
	for len(r.queue) > 0 {
		got[<-r.queue] = true
	}
	if !got[a1] || !got[a2] {
		t.Errorf("re-queued: %v, want both %s and %s", got, a1, a2)
	}

	// A second SetASN(true) must not duplicate the queueing.
	r.SetASN(true)
	if len(r.queue) != 0 {
		t.Errorf("queue after the second SetASN: %d, want 0", len(r.queue))
	}

	// Switching off stops ASN lookups.
	r.SetASN(false)
	if r.Asn(a1) != "" {
		t.Errorf("Asn(%s) with ASN off: %q, want \"\"", a1, r.Asn(a1))
	}
}

// TestWaitIdempotent guards the shutdown contract: Wait closes the worker queue, and a
// repeated Wait (flushDNS plus any future caller) must not panic on double close, while
// Enqueue/SetASN after Wait must be no-ops instead of panicking on a send to a closed
// channel. No workers are started, so Wait returns immediately after the close.
func TestWaitIdempotent(t *testing.T) {
	r := &Resolver{
		names:  map[netip.Addr]*entry{},
		asns:   map[netip.Addr]*entry{},
		queued: map[netip.Addr]bool{},
		queue:  make(chan netip.Addr, 1),
	}
	r.Wait()
	r.Wait() // the second call used to panic: close of closed channel

	r.Enqueue(netip.MustParseAddr("8.8.8.8")) // used to panic: send on closed channel
	r.SetASN(true)                            // used to panic on the requeue send
	if len(r.names) != 0 {
		t.Errorf("Enqueue after Wait created %d cache entries, want 0 (no-op)", len(r.names))
	}
}

// TestConcurrentSetASNWithReaders is the regression test for the asnOn data race: key
// "a" in the TUI toggles the flag from the UI goroutine while the engine goroutine calls
// Enqueue/Name and the render loop calls Asn. Workers here resolve against a dead local
// port (connection refused, no external DNS), so resolveOne reads asnOn at full speed in
// parallel with the toggling. Run with -race to detect the race itself.
func TestConcurrentSetASNWithReaders(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := New(ctx, Config{
		Workers:       2,
		ASNLookup:     false,
		LookupTimeout: 50 * time.Millisecond,
		Server:        "127.0.0.1:9", // discard: nothing listens, lookups fail fast
	})

	addrs := make([]netip.Addr, 4)
	for i := range addrs {
		addrs[i] = netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
	}

	var wg sync.WaitGroup
	// Producers: the engine's pattern — enqueue, then read for rendering.
	for p := 0; p < 3; p++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 40; j++ {
				a := addrs[j%len(addrs)]
				r.Enqueue(a)
				_ = r.Name(a)
				_ = r.Asn(a)
			}
		}()
	}
	// The UI goroutine: toggling the ASN column with key "a".
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 80; j++ {
			r.SetASN(j%2 == 0)
		}
	}()
	wg.Wait()
}
