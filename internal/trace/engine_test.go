package trace

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"wtr/internal/probe"
)

// Raw iphlpapi codes: we check the "numeric code -> Kind" contract, not just the internals.
const (
	statusSuccess    uint32 = 0     // IP_SUCCESS
	statusTTLExpired uint32 = 11013 // IP_TTL_EXPIRED_TRANSIT
	statusTimeout    uint32 = 11010 // IP_REQ_TIMED_OUT
)

var fakeStaleOnce atomic.Bool

// fakeBackend imitates a traceroute: TTL 1-2 are routers, TTL 3 is the target, TTL 4 is
// silence. The first probe of the second hop is marked "late" to verify stale rejection.
type fakeBackend struct{}

var errNoMarker = errors.New("probe: no probe marker in the payload")

func (fakeBackend) Probe(_ context.Context, ttl int, payload []byte, _ time.Duration) (probe.Reply, error) {
	// The marker must be present: without it the rejection of "late" replies does not work.
	if len(payload) < 14 || string(payload[:4]) != "WTR1" {
		return probe.Reply{}, errNoMarker
	}
	switch ttl {
	case 1:
		return probe.Reply{From: netip.MustParseAddr("10.0.0.1"), Status: statusTTLExpired, RTT: 900 * time.Microsecond}, nil
	case 2:
		if fakeStaleOnce.CompareAndSwap(false, true) {
			return probe.Reply{From: netip.MustParseAddr("10.0.0.2"), Status: statusTTLExpired, RTT: 5 * time.Millisecond, Stale: true}, nil
		}
		return probe.Reply{From: netip.MustParseAddr("10.0.0.2"), Status: statusTTLExpired, RTT: 4 * time.Millisecond}, nil
	case 3:
		return probe.Reply{From: netip.MustParseAddr("192.0.2.1"), Status: statusSuccess, RTT: 20 * time.Millisecond}, nil
	default:
		return probe.Reply{Status: statusTimeout}, nil
	}
}

func (fakeBackend) Close() error { return nil }

func TestNewRejectsInvalidBindAndInterface(t *testing.T) {
	ctx := context.Background()

	bindCases := []Options{
		{Target: "192.0.2.1", Family: probe.Family4, Src: netip.MustParseAddr("2001:db8::1")},
		{Target: "::1", Family: probe.Family6, Src: netip.MustParseAddr("192.0.2.1")},
		// The family is inferred from the resolved target when -4/-6 is not given.
		{Target: "192.0.2.1", Src: netip.MustParseAddr("2001:db8::1")},
	}
	for _, opt := range bindCases {
		if _, err := New(ctx, opt, nil); err == nil {
			t.Errorf("New(%+v): a bind from the wrong family must be rejected", opt)
		}
	}
	if _, err := New(ctx, Options{
		Target: "192.0.2.1", Family: probe.Family4, IfIndex: 17,
	}, nil); err == nil {
		t.Error("New: -I/--interface must be rejected for IPv4")
	}

	oldNew, oldRoute := newBackend, routeTo
	t.Cleanup(func() { newBackend, routeTo = oldNew, oldRoute })
	routeTo = func(netip.Addr) (probe.RouteInfo, error) {
		return probe.RouteInfo{IfIndex: 17, LUID: 0x42}, nil
	}
	newBackend = func(probe.Config) (probe.Backend, error) {
		t.Fatal("the backend must not be created when the interface is unknown")
		return nil, nil
	}
	if _, err := New(ctx, Options{
		Target: "::1", Family: probe.Family6, IfIndex: 4294967295,
	}, nil); err == nil {
		t.Error("New: an unknown explicit IPv6 interface index must be rejected")
	}
}

func TestEngineCycleAndStats(t *testing.T) {
	fakeStaleOnce.Store(false)

	oldNew, oldRoute := newBackend, routeTo
	t.Cleanup(func() { newBackend, routeTo = oldNew, oldRoute })
	newBackend = func(probe.Config) (probe.Backend, error) { return fakeBackend{}, nil }
	routeTo = func(netip.Addr) (probe.RouteInfo, error) { return probe.RouteInfo{IfIndex: 17, LUID: 0x42}, nil }

	opt := Options{
		Target:        "192.0.2.1", // TEST-NET-1, a literal — DNS is not touched
		MaxHops:       4,
		Cycles:        2,
		QueriesPerHop: 2,
		Interval:      10 * time.Millisecond,
		Timeout:       50 * time.Millisecond,
		PayloadSize:   56,
		Workers:       4,
	}
	e, err := New(context.Background(), opt, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer e.Close()

	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	v := e.Snapshot()

	if !v.Reached {
		t.Fatal("the target must be reached at TTL=3")
	}
	if v.Cycle != 2 {
		t.Fatalf("Cycle=%d, want 2", v.Cycle)
	}
	// Exactly the hops up to the target: TTL 4 was probed in the first cycle but it must not
	// be shown — beyond the target the target itself answers, there are no separate hops.
	if len(v.Hops) != 3 {
		t.Fatalf("%d hops, want 3 (hops beyond the target are hidden)", len(v.Hops))
	}

	h1 := v.Hops[0]
	if h1.Snap.Sent != 4 || h1.Snap.Lost != 0 {
		t.Errorf("hop1 sent/lost = %d/%d, want 4/0", h1.Snap.Sent, h1.Snap.Lost)
	}
	if len(h1.Addrs) != 1 || h1.Addrs[0] != netip.MustParseAddr("10.0.0.1") {
		t.Errorf("hop1 addrs = %v, want [10.0.0.1]", h1.Addrs)
	}
	if h1.Pending {
		t.Error("hop1 must not be pending")
	}

	h2 := v.Hops[1]
	if h2.Snap.Sent != 3 || h2.Snap.Lost != 0 {
		t.Errorf("hop2 sent/lost = %d/%d, want 3/0 (one stale reply dropped)", h2.Snap.Sent, h2.Snap.Lost)
	}
	if v.StaleDropped != 1 {
		t.Errorf("StaleDropped=%d, want 1", v.StaleDropped)
	}

	h3 := v.Hops[2]
	if h3.Snap.Lost != 0 || h3.Addrs[0] != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("hop3 = %+v, want a reply from the target", h3)
	}

	for _, h := range v.Hops {
		if h.TTL > 3 {
			t.Errorf("the snapshot got a hop TTL=%d beyond the target", h.TTL)
		}
	}
}

// TestEngineStopsGrowingAfterReach checks that after the target is reached the engine
// stops sending probes at TTLs beyond the target (saves traffic and reduces network load).
func TestEngineStopsGrowingAfterReach(t *testing.T) {
	fakeStaleOnce.Store(true) // disable the stale scenario

	oldNew, oldRoute := newBackend, routeTo
	t.Cleanup(func() { newBackend, routeTo = oldNew, oldRoute })
	var calls atomic.Int32
	newBackend = func(probe.Config) (probe.Backend, error) { return countingBackend{&calls}, nil }
	routeTo = func(netip.Addr) (probe.RouteInfo, error) { return probe.RouteInfo{IfIndex: 17, LUID: 0x42}, nil }

	opt := Options{
		Target: "192.0.2.1", MaxHops: 5, Cycles: 3, QueriesPerHop: 1,
		Interval: time.Millisecond, Timeout: 20 * time.Millisecond, PayloadSize: 56, Workers: 8,
	}
	e, err := New(context.Background(), opt, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer e.Close()
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	// Cycle 1: TTL 1..5 = 5 probes. After it the target is found at TTL=3,
	// cycles 2 and 3 send only TTL 1..3 => 5 + 3 + 3 = 11 in total.
	if got := calls.Load(); got != 11 {
		t.Fatalf("%d probes in total, want 11 (5+3+3)", got)
	}
}

type countingBackend struct{ c *atomic.Int32 }

func (b countingBackend) Probe(_ context.Context, ttl int, _ []byte, _ time.Duration) (probe.Reply, error) {
	b.c.Add(1)
	if ttl < 3 {
		return probe.Reply{From: netip.MustParseAddr("10.0.0.9"), Status: statusTTLExpired, RTT: time.Millisecond}, nil
	}
	if ttl == 3 {
		return probe.Reply{From: netip.MustParseAddr("192.0.2.1"), Status: statusSuccess, RTT: 5 * time.Millisecond}, nil
	}
	return probe.Reply{Status: statusTimeout}, nil
}

func (countingBackend) Close() error { return nil }

// benchBackend answers instantly (gateway at TTL 1, target at TTL 2) — it isolates the
// engine's own overhead (dispatch loop, goroutine-per-probe, aggregation) from any I/O.
type benchBackend struct{}

func (benchBackend) Probe(_ context.Context, ttl int, _ []byte, _ time.Duration) (probe.Reply, error) {
	if ttl == 1 {
		return probe.Reply{From: netip.MustParseAddr("10.0.0.1"), Status: statusTTLExpired, RTT: time.Millisecond}, nil
	}
	return probe.Reply{From: netip.MustParseAddr("192.0.2.1"), Status: statusSuccess, RTT: 2 * time.Millisecond}, nil
}

func (benchBackend) Close() error { return nil }

// BenchmarkRunCycles measures the per-cycle engine cost at a worst-case realistic shape
// (max TTLs and queries). Step 5 of the optimisation plan (worker pool instead of a
// goroutine per probe) is only worth doing if these numbers matter next to the ~1 s
// between cycles; run with -benchmem to see allocations.
func BenchmarkRunCycles(b *testing.B) {
	oldNew, oldRoute := newBackend, routeTo
	b.Cleanup(func() { newBackend, routeTo = oldNew, oldRoute })
	newBackend = func(probe.Config) (probe.Backend, error) { return benchBackend{}, nil }
	routeTo = func(netip.Addr) (probe.RouteInfo, error) { return probe.RouteInfo{IfIndex: 17}, nil }

	e, err := New(context.Background(), Options{
		Target: "192.0.2.1", MaxHops: 30, Cycles: b.N, QueriesPerHop: 16,
		Interval: time.Nanosecond, Timeout: time.Second, PayloadSize: 56, Workers: 24,
	}, nil)
	if err != nil {
		b.Fatalf("New: %v", err)
	}
	b.ResetTimer()
	if err := e.Run(context.Background()); err != nil {
		b.Fatalf("Run: %v", err)
	}
	b.StopTimer()
}

// blockingBackend never answers on its own: every Probe hangs until the context is
// cancelled. It models a real network where probes are in flight at the moment the user
// presses "q" — the engine must react to ctx cancellation, not wait for the replies.
type blockingBackend struct {
	calls *atomic.Int32
}

func (b blockingBackend) Probe(ctx context.Context, _ int, _ []byte, _ time.Duration) (probe.Reply, error) {
	b.calls.Add(1)
	<-ctx.Done()
	return probe.Reply{}, ctx.Err()
}

func (blockingBackend) Close() error { return nil }

// TestRunStopsOnContextCancel is the engine-side half of the "q key does not quit" fix:
// an endless run (Cycles == 0, as in the interactive mode) must finish promptly and with a
// nil error once its context is cancelled — that is what lets cli.Run wait for the Run
// goroutine and exit cleanly instead of being killed by os.Exit.
func TestRunStopsOnContextCancel(t *testing.T) {
	oldNew, oldRoute := newBackend, routeTo
	t.Cleanup(func() { newBackend, routeTo = oldNew, oldRoute })

	var calls atomic.Int32
	newBackend = func(probe.Config) (probe.Backend, error) { return blockingBackend{&calls}, nil }
	routeTo = func(netip.Addr) (probe.RouteInfo, error) { return probe.RouteInfo{IfIndex: 17}, nil }

	e, err := New(context.Background(), Options{
		Target: "192.0.2.1", MaxHops: 4, Cycles: 0, QueriesPerHop: 1,
		Interval: time.Second, Timeout: 5 * time.Second, PayloadSize: 56, Workers: 4,
	}, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- e.Run(ctx) }()

	// Wait until the probes are actually in flight, then press the equivalent of "q".
	deadline := time.After(5 * time.Second)
	for calls.Load() == 0 {
		select {
		case <-deadline:
			t.Fatal("no probes were sent")
		case <-time.After(time.Millisecond):
		}
	}
	cancel()

	select {
	case err := <-runDone:
		if err != nil {
			t.Errorf("Run after cancel returned %v, want nil (normal interruption)", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not finish after the context was cancelled")
	}
}

// TestSnapshotDropsNeverProbedTrailingHops — hops are allocated for the whole --max-hops up
// front, so the rows the engine has not reached yet (the first cycle is still in flight, or
// every probe at that TTL failed at the API level) must not be rendered as empty "???" rows.
func TestSnapshotDropsNeverProbedTrailingHops(t *testing.T) {
	e := &Engine{
		opt: Options{Target: "192.0.2.1", Family: probe.Family4, MaxHops: 5},
		dst: netip.MustParseAddr("192.0.2.1"),
	}
	e.ensureHopsLocked(5)
	e.hops[0].st.Add(time.Millisecond, true)
	e.hops[0].observe(netip.MustParseAddr("10.0.0.1"))
	e.hops[1].st.Add(0, false) // probed but silent: such a hop must stay visible

	v := e.Snapshot()
	if len(v.Hops) != 2 {
		t.Fatalf("%d hops, want 2 (hops 3..5 were never probed): %+v", len(v.Hops), v.Hops)
	}
	if v.Hops[1].TTL != 2 {
		t.Errorf("last hop TTL=%d, want 2", v.Hops[1].TTL)
	}
	if v.Reached {
		t.Error("the target has not answered — Reached must be false")
	}
}

// closeCountBackend counts handle closings: together with wall-clock timings the tests
// below verify that the drain delay and the handle release happen exactly once even
// though Close is deferred twice (Run's defer plus the caller's defer).
type closeCountBackend struct{ closes *atomic.Int32 }

func (closeCountBackend) Probe(_ context.Context, ttl int, _ []byte, _ time.Duration) (probe.Reply, error) {
	if ttl >= 1 {
		return probe.Reply{From: netip.MustParseAddr("10.0.0.1"), Status: statusTTLExpired, RTT: time.Millisecond}, nil
	}
	return probe.Reply{Status: statusTimeout}, nil
}

func (b closeCountBackend) Close() error { b.closes.Add(1); return nil }

func TestCloseIdempotentDrainOnce(t *testing.T) {
	fakeStaleOnce.Store(true) // unrelated to this scenario

	oldNew, oldRoute := newBackend, routeTo
	t.Cleanup(func() { newBackend, routeTo = oldNew, oldRoute })
	var closes atomic.Int32
	newBackend = func(probe.Config) (probe.Backend, error) { return closeCountBackend{&closes}, nil }
	routeTo = func(netip.Addr) (probe.RouteInfo, error) { return probe.RouteInfo{IfIndex: 17}, nil }

	e, err := New(context.Background(), Options{
		Target: "192.0.2.1", MaxHops: 2, Cycles: 1, QueriesPerHop: 1,
		Interval: time.Millisecond, Timeout: 20 * time.Millisecond, PayloadSize: 56, Workers: 2,
	}, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	t0 := time.Now()
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	// Run's deferred Close must have paid the drain delay (probes were dispatched).
	if d := time.Since(t0); d < closeDrainDelay {
		t.Errorf("Run returned in %v, want at least the %v drain delay after real probing", d, closeDrainDelay)
	}

	t1 := time.Now()
	e.Close() // the caller's second defer: must be an instant no-op
	if d := time.Since(t1); d >= closeDrainDelay {
		t.Errorf("second Close slept %v, want < %v (the drain is paid at most once)", d, closeDrainDelay)
	}
	if got := closes.Load(); got != 2 {
		t.Errorf("handles closed %d times, want 2 (once per worker, despite two Close calls)", got)
	}
}

// TestCloseWithoutProbingIsImmediate — the New() error path closes engines that never
// sent a single probe; waiting closeDrainDelay there just slows the program down for
// nothing (there are no iphlpapi replies in flight to drain).
func TestCloseWithoutProbingIsImmediate(t *testing.T) {
	oldNew, oldRoute := newBackend, routeTo
	t.Cleanup(func() { newBackend, routeTo = oldNew, oldRoute })
	var closes atomic.Int32
	newBackend = func(probe.Config) (probe.Backend, error) { return closeCountBackend{&closes}, nil }
	routeTo = func(netip.Addr) (probe.RouteInfo, error) { return probe.RouteInfo{IfIndex: 17}, nil }

	e, err := New(context.Background(), Options{
		Target: "192.0.2.1", MaxHops: 2, Cycles: 1, QueriesPerHop: 1,
		Interval: time.Millisecond, Timeout: 20 * time.Millisecond, PayloadSize: 56, Workers: 1,
	}, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	t0 := time.Now()
	e.Close()
	if d := time.Since(t0); d >= closeDrainDelay {
		t.Errorf("Close before any probe slept %v, want < %v", d, closeDrainDelay)
	}
	if got := closes.Load(); got != 1 {
		t.Errorf("handles closed %d times, want 1", got)
	}
}

// eagerBackend imitates a target that answers at every TTL starting from its distance
// (this is how, for example, the local gateway behaves: it also answers at TTL=1).
type eagerBackend struct{ c *atomic.Int32 }

func (b eagerBackend) Probe(_ context.Context, ttl int, _ []byte, _ time.Duration) (probe.Reply, error) {
	b.c.Add(1)
	if ttl == 1 {
		return probe.Reply{From: netip.MustParseAddr("10.0.0.1"), Status: statusTTLExpired, RTT: time.Millisecond}, nil
	}
	return probe.Reply{From: netip.MustParseAddr("192.0.2.1"), Status: statusSuccess, RTT: 2 * time.Millisecond}, nil
}

func (eagerBackend) Close() error { return nil }

// TestTargetAnsweringAtEveryTTLDoesNotInflateHops — regression for a real case:
// tracerouting the local gateway showed 30 hops because the route length was computed as
// the maximum TTL that got a reply from the target.
func TestTargetAnsweringAtEveryTTLDoesNotInflateHops(t *testing.T) {
	oldNew, oldRoute := newBackend, routeTo
	t.Cleanup(func() { newBackend, routeTo = oldNew, oldRoute })
	var calls atomic.Int32
	newBackend = func(probe.Config) (probe.Backend, error) { return eagerBackend{&calls}, nil }
	routeTo = func(netip.Addr) (probe.RouteInfo, error) { return probe.RouteInfo{IfIndex: 17}, nil }

	e, err := New(context.Background(), Options{
		Target: "192.0.2.1", MaxHops: 5, Cycles: 2, QueriesPerHop: 1,
		Interval: time.Millisecond, Timeout: 20 * time.Millisecond, PayloadSize: 56, Workers: 8,
	}, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer e.Close()
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	v := e.Snapshot()
	if !v.Reached {
		t.Fatal("the target must be reached")
	}
	if len(v.Hops) != 2 {
		t.Fatalf("%d hops, want 2 (hops 3..5 are the same target at an inflated TTL)", len(v.Hops))
	}
	if v.Hops[1].Addrs[0] != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("hop 2 = %v, want the target", v.Hops[1].Addrs)
	}
	// Cycle 1: TTL 1..5, cycle 2: only TTL 1..2.
	if got := calls.Load(); got != 7 {
		t.Fatalf("%d probes in total, want 7 (5+2)", got)
	}
}
