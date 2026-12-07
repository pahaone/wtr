package dnsx

import (
	"net/netip"
	"testing"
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
