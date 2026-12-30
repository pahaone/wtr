//go:build windows

package trace

import (
	"context"
	"os"
	"testing"
	"time"

	"wtr/internal/probe"
)

// TestLoopbackLive exercises the real iphlpapi backend end to end against the loopback
// interface. It is opt-in because unit tests and CI must not depend on the host network
// stack: set WTR_LIVE_TESTS=1 to run it.
func TestLoopbackLive(t *testing.T) {
	if os.Getenv("WTR_LIVE_TESTS") != "1" {
		t.Skip("set WTR_LIVE_TESTS=1 to run live loopback probes")
	}

	cases := []struct {
		name   string
		target string
		fam    probe.Family
	}{
		{"ipv4", "127.0.0.1", probe.Family4},
		{"ipv6", "::1", probe.Family6},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opt := Options{
				Target:        tc.target,
				Family:        tc.fam,
				MaxHops:       1,
				Cycles:        1,
				QueriesPerHop: 1,
				Interval:      100 * time.Millisecond,
				Timeout:       time.Second,
				PayloadSize:   56,
				Workers:       1,
			}
			e, err := New(context.Background(), opt, nil)
			if err != nil {
				if tc.fam == probe.Family6 {
					t.Skipf("IPv6 loopback unavailable: %v", err)
				}
				t.Fatalf("New: %v", err)
			}
			if err := e.Run(context.Background()); err != nil {
				t.Fatalf("Run: %v", err)
			}
			v := e.Snapshot()
			if !v.Reached {
				t.Fatalf("loopback target %s was not reached: %+v", tc.target, v.Hops)
			}
			if len(v.Hops) != 1 || len(v.Hops[0].Addrs) == 0 ||
				v.Hops[0].Addrs[0].Unmap() != v.Target.Unmap() {
				t.Fatalf("unexpected loopback hops: %+v", v.Hops)
			}
		})
	}
}
