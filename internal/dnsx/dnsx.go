// Package dnsx caches reverse DNS names and ASNs with background lookups.
//
// Resolution is deliberately asynchronous: the probing cycle must not wait for DNS,
// otherwise the interval between cycles drifts and the names of intermediate routers
// turn the traceroute into waiting for resolver timeouts.
package dnsx

import (
	"context"
	"errors"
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
	// done means the lookup produced a final answer, including a negative one
	// (NXDOMAIN, an empty TXT answer or an empty PTR answer). Transient failures
	// (timeouts, refused queries) leave done=false so a later Enqueue retries them.
	done bool
}

func entryDone(e *entry) bool { return e != nil && e.done }

// dnsQuerier is the subset of net.Resolver used by the workers. It is an interface so
// the caching and retry logic can be tested without touching the network.
type dnsQuerier interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// Resolver caches names and ASNs. Implements trace.Resolver.
type Resolver struct {
	ctx         context.Context
	res         dnsQuerier
	workers     int
	lookupT     time.Duration
	lookupNames bool

	// asnOn is written by SetASN (key "a" in the TUI) and read without the lock by
	// workers (resolveOne) and renderers (Asn) — hence an atomic rather than a plain bool.
	asnOn atomic.Bool

	mu     sync.Mutex
	names  map[netip.Addr]*entry
	asns   map[netip.Addr]*entry
	seen   map[netip.Addr]struct{} // every address ever passed to Enqueue, for SetASN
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
	LookupNames   bool // resolve PTR records; false means no reverse DNS at all
	LookupTimeout time.Duration
	Server        string // optional DNS server, e.g. "8.8.8.8:53"
}

// New creates the resolver and starts the workers (they stop when ctx is cancelled).
func New(ctx context.Context, cfg Config) *Resolver {
	if cfg.LookupTimeout <= 0 {
		cfg.LookupTimeout = 3 * time.Second
	}
	var q dnsQuerier = net.DefaultResolver
	if cfg.Server != "" {
		d := &net.Dialer{Timeout: cfg.LookupTimeout}
		q = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return d.DialContext(ctx, network, cfg.Server)
		}}
	}
	return newResolver(ctx, cfg, q)
}

// newResolver builds a Resolver around an arbitrary querier and starts its workers.
func newResolver(ctx context.Context, cfg Config, q dnsQuerier) *Resolver {
	if cfg.Workers <= 0 {
		cfg.Workers = 4
	}
	if cfg.LookupTimeout <= 0 {
		cfg.LookupTimeout = 3 * time.Second
	}
	r := &Resolver{
		ctx:         ctx,
		res:         q,
		workers:     cfg.Workers,
		lookupT:     cfg.LookupTimeout,
		lookupNames: cfg.LookupNames,
		names:       map[netip.Addr]*entry{},
		asns:        map[netip.Addr]*entry{},
		seen:        map[netip.Addr]struct{}{},
		queued:      map[netip.Addr]bool{},
		queue:       make(chan netip.Addr, 1024),
	}
	r.asnOn.Store(cfg.ASNLookup)
	for i := 0; i < cfg.Workers; i++ {
		r.wg.Add(1)
		go r.worker()
	}
	return r
}

// Enqueue puts an address in the resolution queue (never blocks; on overflow it is dropped).
// Addresses whose lookups are already final are not queued again.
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
	r.seen[a] = struct{}{}

	needName := r.lookupNames && !entryDone(r.names[a])
	needASN := r.asnOn.Load() && !entryDone(r.asns[a])
	if !needName && !needASN {
		return
	}
	if needName {
		if _, ok := r.names[a]; !ok {
			r.names[a] = &entry{}
		}
	}
	if needASN {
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
// Turning it on queues every already-seen address that has no final ASN entry yet, so the
// AS column starts filling immediately instead of only for hops that appear later.
// Addresses already in the queue are not duplicated; resolveOne skips lookups that are
// already done.
func (r *Resolver) SetASN(on bool) {
	r.asnOn.Store(on)
	if !on {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	for a := range r.seen {
		if entryDone(r.asns[a]) {
			continue
		}
		if _, ok := r.asns[a]; !ok {
			r.asns[a] = &entry{}
		}
		if r.queued[a] {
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

	r.mu.Lock()
	needPTR := r.lookupNames && !entryDone(r.names[a])
	r.mu.Unlock()

	if needPTR {
		names, err := r.res.LookupAddr(ctx, a.String())
		switch {
		case err == nil:
			name := ""
			if len(names) > 0 {
				name = strings.TrimSuffix(names[0], ".")
			}
			r.storeDone(r.names, a, name)
		case isNotFound(err):
			// NXDOMAIN is a final answer; cache it so the address is not queried again.
			r.storeDone(r.names, a, "")
		}
		// Any other error is transient: leave the entry undone so a later Enqueue retries.
	}

	r.mu.Lock()
	needASN := r.asnOn.Load() && !entryDone(r.asns[a])
	if needASN {
		if _, ok := r.asns[a]; !ok {
			r.asns[a] = &entry{}
		}
	}
	r.mu.Unlock()

	if needASN {
		asn, final := lookupASN(ctx, r.res, a)
		if final {
			r.storeDone(r.asns, a, asn)
		}
	}

	r.mu.Lock()
	delete(r.queued, a)
	r.mu.Unlock()
}

// storeDone writes a final lookup result under the mutex.
func (r *Resolver) storeDone(m map[netip.Addr]*entry, a netip.Addr, value string) {
	r.mu.Lock()
	e := m[a]
	if e == nil {
		e = &entry{}
		m[a] = e
	}
	e.value, e.done = value, true
	r.mu.Unlock()
}

func isNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// lookupASN performs a Team Cymru query (origin.asn.cymru.com), the standard for mtr --aslookup.
// The second result reports whether the answer is final (including a negative one); a
// transient DNS error returns false so the lookup can be retried later.
func lookupASN(ctx context.Context, q dnsQuerier, a netip.Addr) (string, bool) {
	txts, err := q.LookupTXT(ctx, asnQuery(a))
	if err != nil {
		return "", isNotFound(err)
	}
	if len(txts) == 0 {
		return "", true
	}
	f := strings.Fields(txts[0])
	if len(f) == 0 {
		return "", true
	}
	if !strings.HasPrefix(f[0], "AS") {
		return "AS" + f[0], true
	}
	return f[0], true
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
