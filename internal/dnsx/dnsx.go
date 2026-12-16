// Package dnsx caches reverse DNS names and ASNs with background lookups.
//
// Resolution is deliberately asynchronous: the probing cycle must not wait for DNS,
// otherwise the interval between cycles drifts and the names of intermediate routers
// turn the traceroute into waiting for resolver timeouts.
package dnsx

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type entry struct {
	value string
	done  bool
}

// Resolver caches names and ASNs. Implements trace.Resolver.
type Resolver struct {
	ctx     context.Context
	res     *net.Resolver
	workers int
	lookupT time.Duration

	// asnOn is written by SetASN (key "a" in the TUI) and read without the lock by
	// workers (resolveOne) and renderers (Asn) — hence an atomic rather than a plain bool.
	asnOn atomic.Bool

	mu     sync.Mutex
	names  map[netip.Addr]*entry
	asns   map[netip.Addr]*entry
	queued map[netip.Addr]bool
	// closed is set by Wait under mu. close(queue) and every send to the queue happen
	// under the same lock and the sends are non-blocking, so a send can never race with
	// the close (which would panic) and Enqueue after Wait is simply a no-op.
	closed bool

	queue chan netip.Addr
	wg    sync.WaitGroup
}

// Config holds the resolver parameters.
type Config struct {
	Workers       int
	ASNLookup     bool
	LookupTimeout time.Duration
	Server        string // optional DNS server, e.g. "8.8.8.8:53"
}

// New creates the resolver and starts the workers (they stop when ctx is cancelled).
func New(ctx context.Context, cfg Config) *Resolver {
	if cfg.Workers <= 0 {
		cfg.Workers = 4
	}
	if cfg.LookupTimeout <= 0 {
		cfg.LookupTimeout = 3 * time.Second
	}
	res := net.DefaultResolver
	if cfg.Server != "" {
		d := &net.Dialer{Timeout: cfg.LookupTimeout}
		res = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return d.DialContext(ctx, network, cfg.Server)
		}}
	}
	r := &Resolver{
		ctx:     ctx,
		res:     res,
		workers: cfg.Workers,
		lookupT: cfg.LookupTimeout,
		names:   map[netip.Addr]*entry{},
		asns:    map[netip.Addr]*entry{},
		queued:  map[netip.Addr]bool{},
		queue:   make(chan netip.Addr, 1024),
	}
	r.asnOn.Store(cfg.ASNLookup)
	for i := 0; i < cfg.Workers; i++ {
		r.wg.Add(1)
		go r.worker()
	}
	return r
}

// Enqueue puts an address in the resolution queue (never blocks; on overflow it is dropped).
func (r *Resolver) Enqueue(a netip.Addr) {
	if !a.IsValid() {
		return
	}
	a = a.WithZone("")
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return // Wait() has been called: no worker will ever pick the address up
	}
	if _, ok := r.names[a]; !ok {
		r.names[a] = &entry{}
	}
	if r.asnOn.Load() {
		if _, ok := r.asns[a]; !ok {
			r.asns[a] = &entry{}
		}
	}
	if r.queued[a] {
		return
	}
	r.queued[a] = true
	select {
	case r.queue <- a:
	default:
		delete(r.queued, a) // the queue is jammed — try again later
	}
}

// SetASN switches ASN collection on or off at runtime (the "a" key in the TUI).
// Turning it on queues every already-seen address that has no ASN entry yet, so the
// AS column starts filling immediately instead of only for hops that appear later.
// Addresses already in the queue are not duplicated; resolveOne skips the PTR lookup
// for names that are already resolved, so the re-queue costs only the Cymru query.
func (r *Resolver) SetASN(on bool) {
	r.asnOn.Store(on)
	r.mu.Lock()
	defer r.mu.Unlock()
	if !on {
		return
	}
	for a := range r.names {
		if _, ok := r.asns[a]; ok {
			continue
		}
		r.asns[a] = &entry{}
		if r.queued[a] || r.closed {
			continue
		}
		select {
		case r.queue <- a:
			r.queued[a] = true
		default:
			// the queue is jammed — the next Enqueue of this address will retry
		}
	}
}

// Name returns the reverse name of an address or "" (still resolving / not found).
func (r *Resolver) Name(a netip.Addr) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e, ok := r.names[a.WithZone("")]; ok && e.done {
		return e.value
	}
	return ""
}

// Asn returns a string like "AS12345" or "".
func (r *Resolver) Asn(a netip.Addr) string {
	if !r.asnOn.Load() {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if e, ok := r.asns[a.WithZone("")]; ok && e.done {
		return e.value
	}
	return ""
}

// Wait finishes processing the queue (after ctx has been cancelled). Idempotent: a
// repeated call must not panic on closing an already-closed channel.
func (r *Resolver) Wait() {
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		close(r.queue)
	}
	r.mu.Unlock()
	r.wg.Wait()
}

func (r *Resolver) worker() {
	defer r.wg.Done()
	for a := range r.queue {
		r.resolveOne(a)
	}
}

func (r *Resolver) resolveOne(a netip.Addr) {
	ctx, cancel := context.WithTimeout(r.ctx, r.lookupT)
	defer cancel()

	// A re-queued address (SetASN) whose name is already resolved only needs the Cymru
	// query — repeating the PTR lookup would double the DNS traffic for nothing.
	r.mu.Lock()
	needPTR := true
	if e := r.names[a]; e != nil && e.done {
		needPTR = false
	}
	r.mu.Unlock()

	if needPTR {
		names, err := r.res.LookupAddr(ctx, a.String())
		name := ""
		if err == nil && len(names) > 0 {
			name = strings.TrimSuffix(names[0], ".")
		}
		r.mu.Lock()
		if e := r.names[a]; e != nil {
			e.value, e.done = name, true
		}
		r.mu.Unlock()
	}

	if r.asnOn.Load() {
		asn := lookupASN(ctx, r.res, a)
		r.mu.Lock()
		ae := r.asns[a]
		if ae != nil {
			ae.value, ae.done = asn, true
		}
		r.mu.Unlock()
	}

	r.mu.Lock()
	delete(r.queued, a)
	r.mu.Unlock()
}

// lookupASN performs a Team Cymru query (origin.asn.cymru.com), the standard for mtr --aslookup.
func lookupASN(ctx context.Context, res *net.Resolver, a netip.Addr) string {
	q := asnQuery(a)
	txts, err := res.LookupTXT(ctx, q)
	if err != nil || len(txts) == 0 {
		return ""
	}
	f := strings.Fields(txts[0])
	if len(f) == 0 {
		return ""
	}
	if !strings.HasPrefix(f[0], "AS") {
		return "AS" + f[0]
	}
	return f[0]
}

// asnQuery builds the Team Cymru query name: reversed octets for IPv4, reversed
// half-nibbles of the /48 prefix for IPv6.
func asnQuery(a netip.Addr) string {
	if a.Is4() || a.Is4In6() {
		b := a.AsSlice()
		if len(b) == 16 { // 4-in-6
			b = b[12:]
		}
		return fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", b[3], b[2], b[1], b[0])
	}
	b := a.AsSlice()[:6]
	var sb strings.Builder
	for i := len(b) - 1; i >= 0; i-- {
		fmt.Fprintf(&sb, "%x.%x.", b[i]&0xf, b[i]>>4)
	}
	return sb.String() + "origin.asn.cymru.com"
}
