package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wtr/internal/probe"
	"wtr/internal/render"
	"wtr/internal/trace"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestWriteReportPropagatesError(t *testing.T) {
	if err := writeReport(failingWriter{}, trace.View{}, render.Options{}); err == nil {
		t.Error("a report write error must be returned instead of ignored")
	}
}

func TestNormalizeDNSServer(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"8.8.8.8", "8.8.8.8:53", false},
		{"8.8.8.8:5353", "8.8.8.8:5353", false},
		{"  1.1.1.1  ", "1.1.1.1:53", false},
		{"dns.example.com", "dns.example.com:53", false},
		{"dns.example.com:5353", "dns.example.com:5353", false},
		{"::1", "[::1]:53", false},
		{"2606:4700:4700::1111", "[2606:4700:4700::1111]:53", false},
		{"[::1]:53", "[::1]:53", false},
		{"8.8.8.8:notaport", "", true},
		{"bad host name", "", true},
	}
	for _, c := range cases {
		got, err := normalizeDNSServer(c.in)
		if (err != nil) != c.wantErr {
			t.Errorf("normalizeDNSServer(%q): got error %v, want error=%v", c.in, err, c.wantErr)
			continue
		}
		if err == nil && got != c.want {
			t.Errorf("normalizeDNSServer(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// paint must wipe the rows left over from the previous frame: the table shrinks as soon as
// the target is reached (hops beyond it are dropped), and without "erase down" the old rows
// would keep hanging below the hint line.
func TestPaintErasesStaleRows(t *testing.T) {
	var b strings.Builder
	paint(&b, "row 1\nrow 2\n")
	got := b.String()
	if !strings.HasPrefix(got, "\x1b[H") {
		t.Errorf("the frame must start by homing the cursor, got %q", got)
	}
	if !strings.HasSuffix(got, "\x1b[J") {
		t.Errorf("the frame must end with erase-down, got %q", got)
	}
	head := strings.Index(got, "row 2")
	tail := strings.Index(got, "\x1b[J")
	if head < 0 || tail < head {
		t.Errorf("erase-down must come after the last row of the frame: %q", got)
	}
	if strings.Count(got, "\x1b[H") != 1 || strings.Count(got, "\x1b[J") != 1 {
		t.Errorf("exactly one home and one erase per frame: %q", got)
	}
}

func TestParseArgsDefaults(t *testing.T) {
	opt, ro, m, target, err := parseArgs([]string{"example.com"})
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if target != "example.com" || m != modeInteractive {
		t.Errorf("target=%q mode=%d, want example.com and interactive", target, m)
	}
	if opt.MaxHops != 30 || opt.QueriesPerHop != 1 || opt.PayloadSize != 56 {
		t.Errorf("hop/queries/payload = %d/%d/%d", opt.MaxHops, opt.QueriesPerHop, opt.PayloadSize)
	}
	if opt.Interval != time.Second || opt.Timeout != 5*time.Second {
		t.Errorf("interval/timeout = %v/%v", opt.Interval, opt.Timeout)
	}
	if opt.Gap <= 0 {
		t.Error("Gap must be set: without the micro-pause routers shave ICMP off with rate-limiting")
	}
	if opt.Cycles != 0 {
		t.Errorf("in the TUI cycles must be infinite, got %d", opt.Cycles)
	}
	if opt.Workers < 1 || opt.Workers > 24 {
		t.Errorf("Workers=%d out of range", opt.Workers)
	}
	if !ro.ShowNames || ro.ShowASN || ro.Jitter {
		t.Errorf("default render options: %+v", ro)
	}
}

func TestParseArgsReportMode(t *testing.T) {
	opt, _, m, target, err := parseArgs([]string{"-r", "-c", "5", "-i", "200ms", "-t", "1s", "8.8.8.8"})
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if m != modeReport || target != "8.8.8.8" {
		t.Errorf("mode=%d target=%q", m, target)
	}
	if opt.Cycles != 5 || opt.Interval != 200*time.Millisecond || opt.Timeout != time.Second {
		t.Errorf("cycles/interval/timeout = %d/%v/%v", opt.Cycles, opt.Interval, opt.Timeout)
	}
}

// Without -c, report mode must run 10 cycles, like mtr --report.
func TestParseArgsReportDefaultCycles(t *testing.T) {
	opt, _, _, _, err := parseArgs([]string{"--report", "1.1.1.1"})
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if opt.Cycles != 10 {
		t.Errorf("Cycles=%d, want 10", opt.Cycles)
	}
}

func TestParseArgsJSONAndToggles(t *testing.T) {
	_, ro, m, _, err := parseArgs([]string{"--json", "-j", "-w", "-a", "-n", "1.1.1.1"})
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if m != modeJSON {
		t.Errorf("mode=%d, want JSON", m)
	}
	if !ro.Jitter || !ro.Wide || !ro.ShowASN {
		t.Errorf("flags not applied: %+v", ro)
	}
	if ro.ShowNames {
		t.Error("-n must disable reverse names")
	}
}

func TestParseArgsFamilyAndBind(t *testing.T) {
	opt, _, _, _, err := parseArgs([]string{"-4", "-B", "192.168.1.10", "8.8.8.8"})
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if opt.Family != probe.Family4 {
		t.Errorf("Family=%v, want ipv4", opt.Family)
	}
	if opt.Src != netip.MustParseAddr("192.168.1.10") {
		t.Errorf("Src=%s", opt.Src)
	}
	if _, _, _, _, err := parseArgs([]string{"-6", "google.com"}); err != nil {
		t.Errorf("-6: %v", err)
	}
	if _, _, _, _, err := parseArgs([]string{"-4", "-6", "8.8.8.8"}); err == nil {
		t.Error("-4 and -6 must conflict")
	}
}

func TestParseArgsRejectsBindFamilyMismatch(t *testing.T) {
	bad := [][]string{
		{"-4", "-B", "::1", "8.8.8.8"},
		{"-6", "-B", "192.0.2.1", "::1"},
		{"-B", "::1", "8.8.8.8"},
		{"-B", "192.0.2.1", "::1"},
		{"-6", "-B", "::ffff:192.0.2.1", "::1"},
	}
	for _, args := range bad {
		if _, _, _, _, err := parseArgs(args); err == nil || err == flag.ErrHelp {
			t.Errorf("parseArgs(%v): no error received (%v)", args, err)
		}
	}

	// An IPv4-mapped address is an IPv4 source, not an IPv6 one.
	opt, _, _, _, err := parseArgs([]string{"-B", "::ffff:192.0.2.1", "8.8.8.8"})
	if err != nil {
		t.Fatalf("parseArgs with an IPv4-mapped bind: %v", err)
	}
	if opt.Src != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("Src=%s, want unmapped 192.0.2.1", opt.Src)
	}
}

func TestParseArgsInterfaceIPv6OnlyAndKnownIndex(t *testing.T) {
	if _, _, _, _, err := parseArgs([]string{"-I", "4294967295", "8.8.8.8"}); err == nil {
		t.Error("an unknown numeric interface index must be rejected")
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("net.Interfaces: %v", err)
	}
	if len(ifaces) == 0 {
		t.Skip("no network interfaces available")
	}
	idx := strconv.Itoa(ifaces[0].Index)

	for _, args := range [][]string{
		{"-4", "-I", idx, "8.8.8.8"},
		{"-I", idx, "8.8.8.8"},
	} {
		if _, _, _, _, err := parseArgs(args); err == nil {
			t.Errorf("parseArgs(%v): -I must be rejected for IPv4", args)
		}
	}

	opt, _, _, _, err := parseArgs([]string{"-6", "-I", idx, "::1"})
	if err != nil {
		t.Fatalf("parseArgs with -I for IPv6: %v", err)
	}
	if opt.IfIndex != uint32(ifaces[0].Index) {
		t.Errorf("IfIndex=%d, want %d", opt.IfIndex, ifaces[0].Index)
	}

	// For a hostname without -4/-6 the family is only known after resolution;
	// trace.New performs the IPv4 check.
	if _, _, _, _, err := parseArgs([]string{"-I", idx, "example.com"}); err != nil {
		t.Errorf("parseArgs must defer the family check for hostnames: %v", err)
	}
}

func TestParseArgsDNSServerNormalized(t *testing.T) {
	opt, _, _, _, err := parseArgs([]string{"-S", "8.8.8.8", "8.8.8.8"})
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if opt.DNSServer != "8.8.8.8:53" {
		t.Errorf("DNSServer=%q, want 8.8.8.8:53", opt.DNSServer)
	}
	if _, _, _, _, err := parseArgs([]string{"-S", "bad server", "8.8.8.8"}); err == nil {
		t.Error("an invalid --dns-server must be an error")
	}
}

func TestParseArgsValidation(t *testing.T) {
	bad := [][]string{
		{"-m", "0", "8.8.8.8"},
		{"-m", "65", "8.8.8.8"},
		{"-q", "0", "8.8.8.8"},
		{"-q", "17", "8.8.8.8"},
		{"-p", "5", "8.8.8.8"},
		{"-c", "-1", "8.8.8.8"},
		{"-B", "not-an-ip", "8.8.8.8"},
		{"-I", "NoSuchInterface12345", "8.8.8.8"},
		{"-z", "99", "8.8.8.8"},
		{"8.8.8.8", "extra"},
	}
	for _, args := range bad {
		if _, _, _, _, err := parseArgs(args); err == nil || err == flag.ErrHelp {
			t.Errorf("parseArgs(%v): no error received (%v)", args, err)
		}
	}
}

// Timeout and interval below a sensible minimum are clamped instead of breaking probing.
func TestParseArgsClampsTimings(t *testing.T) {
	opt, _, _, _, err := parseArgs([]string{"-i", "1ms", "-t", "1us", "8.8.8.8"})
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if opt.Interval < 100*time.Millisecond || opt.Timeout < 100*time.Millisecond {
		t.Errorf("after clamping: interval=%v timeout=%v", opt.Interval, opt.Timeout)
	}
}

func TestParseArgsVersionIsHelp(t *testing.T) {
	if _, _, _, _, err := parseArgs([]string{"--version"}); err != flag.ErrHelp {
		t.Errorf("--version must finish like help, got %v", err)
	}
}

// fakeTUIConsole supplies the interactive loop with scripted keys instead of a real
// Windows console.
type fakeTUIConsole struct {
	keys <-chan rune
}

func (fakeTUIConsole) RawInput() {}

func (f fakeTUIConsole) Keys(context.Context) <-chan rune { return f.keys }

func (fakeTUIConsole) Size() (cols, rows int) { return 100, 30 }

// TestInteractiveQuitDoesNotWaitForEngine covers the three ways the TUI can leave before
// the probing engine finishes: q, Ctrl+C and stdin closing. In every case the loop must
// return immediately and must not wait for the engine (the runDone channel here is never
// closed, modelling a worker still blocked inside IcmpSendEcho2 for up to -t).
// The engine owns its handles through Run's deferred Close, so quitting early is safe.
func TestInteractiveQuitDoesNotWaitForEngine(t *testing.T) {
	cases := []struct {
		name    string
		trigger func(cancel context.CancelFunc, keys chan rune)
	}{
		{"q key", func(context.CancelFunc, chan rune) {}},
		{"ctrl-c", func(cancel context.CancelFunc, _ chan rune) { cancel() }},
		{"keys channel closed", func(_ context.CancelFunc, keys chan rune) { close(keys) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			keys := make(chan rune, 1)
			if tc.name == "q key" {
				keys <- 'q'
			}
			tc.trigger(cancel, keys)

			done := make(chan struct{}) // never closed: models a still-running engine
			var stopped atomic.Bool
			var out bytes.Buffer
			ret := make(chan int, 1)
			go func() {
				ret <- interactive(ctx, func() { stopped.Store(true) }, &trace.Engine{},
					fakeTUIConsole{keys: keys}, nil, render.Options{}, &out, done)
			}()

			select {
			case code := <-ret:
				if code != 0 {
					t.Errorf("interactive returned %d, want 0", code)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("interactive did not return while the engine was still busy")
			}
			if !stopped.Load() {
				t.Error("stopRun was not called on quit")
			}
			if out.Len() == 0 {
				t.Error("nothing was drawn to the output")
			}
		})
	}
}
