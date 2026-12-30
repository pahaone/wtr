// Package cli parses command-line arguments (mtr/tracert compatible) and drives
// the run mode: interactive table, report or JSON.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"wtr/internal/console"
	"wtr/internal/dnsx"
	"wtr/internal/probe"
	"wtr/internal/render"
	"wtr/internal/trace"
)

// Version is the program version.
const Version = "1.1.0"

type mode int

const (
	modeInteractive mode = iota
	modeReport
	modeJSON
)

// Run is the CLI entry point. It returns the process exit code.
func Run(args []string) int {
	opts, ropts, m, target, err := parseArgs(args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "wtr: %v\n", err)
		return 2
	}

	con, err := console.Open()
	if err != nil {
		fmt.Fprintf(os.Stderr, "wtr: console unavailable: %v\n", err)
		return 1
	}
	defer con.Restore()

	// Without a TTY the interactive mode makes no sense — switch to a report (like mtr).
	if m == modeInteractive && !con.IsTTY() {
		m = modeReport
		if opts.Cycles == 0 {
			opts.Cycles = 10
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The engine runs on its own child context so that the interactive mode can stop it
	// deterministically (key "q"): cancelling only runCtx ends the probing loop without
	// tearing down the process. Ctrl+C cancels ctx, which propagates here as well.
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	// The resolver lives on its own context: cancelling ctx (Ctrl+C or the end of the
	// cycles) must not abort DNS queries that are already running, otherwise the final
	// report would come out without names and ASNs.
	resCtx, resStop := context.WithCancel(context.Background())
	defer resStop()

	var res trace.Resolver
	var dns *dnsx.Resolver
	if ropts.ShowNames || ropts.ShowASN {
		dns = dnsx.New(resCtx, dnsx.Config{
			Workers:       4,
			LookupNames:   ropts.ShowNames,
			ASNLookup:     ropts.ShowASN,
			LookupTimeout: 3 * time.Second,
			Server:        opts.DNSServer,
		})
		res = dns
	}

	opts.Target = target
	eng, err := trace.New(ctx, opts, res)
	if err != nil {
		fmt.Fprintf(os.Stderr, "wtr: %v\n", err)
		return 1
	}
	// Engine.Run owns eng.Close: it joins the workers before releasing the handles.
	// Do not defer Close here as well: on an immediate TUI quit the run goroutine may
	// still be blocked inside IcmpSendEcho2, and closing its handles from this goroutine
	// would free memory iphlpapi is still writing into. Report/JSON wait for runDone;
	// the TUI returns right after restoring the console, and the process exits.

	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		if err := eng.Run(runCtx); err != nil {
			fmt.Fprintf(os.Stderr, "wtr: %v\n", err)
		}
	}()

	switch m {
	case modeInteractive:
		return interactive(runCtx, cancelRun, eng, con, dns, ropts, os.Stdout, runDone)
	case modeJSON:
		<-runDone
		flushDNS(dns)
		data, err := render.JSON(eng.Snapshot(), true)
		if err != nil {
			fmt.Fprintf(os.Stderr, "wtr: json: %v\n", err)
			return 1
		}
		// Write the bytes straight out: fmt.Println(string(data)) copies the whole
		// document only to add a newline.
		data = append(data, '\n')
		if _, err := os.Stdout.Write(data); err != nil {
			fmt.Fprintf(os.Stderr, "wtr: json: %v\n", err)
			return 1
		}
		return 0
	default:
		<-runDone
		flushDNS(dns)
		if err := writeReport(os.Stdout, eng.Snapshot(), ropts); err != nil {
			fmt.Fprintf(os.Stderr, "wtr: report: %v\n", err)
			return 1
		}
		return 0
	}
}

func writeReport(w io.Writer, v trace.View, o render.Options) error {
	_, err := io.WriteString(w, render.Report(v, o))
	return err
}

// normalizeDNSServer turns the --dns-server value into host:port form: the standard
// port 53 is implied (as in dig/nslookup) and IPv6 addresses are wrapped in brackets.
// Without this, "-S 8.8.8.8" silently turned into a stream of failed connections and
// an empty name column in the report.
func normalizeDNSServer(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if h, p, err := net.SplitHostPort(s); err == nil && h != "" {
		port, cerr := strconv.Atoi(p)
		if cerr != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("invalid --dns-server %q: port must be a number 1..65535", s)
		}
		return s, nil
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		if ip.Is6() {
			return "[" + ip.String() + "]:53", nil
		}
		return ip.String() + ":53", nil
	}
	if !strings.Contains(s, ":") && !strings.ContainsAny(s, " \t") {
		return s + ":53", nil
	}
	return "", fmt.Errorf("invalid --dns-server %q: expected host or host:port", s)
}

// flushDNS waits for the reverse-name and ASN queues to drain before the final result
// is printed. Otherwise the report is cut off in the middle of the DNS queue and shows
// bare addresses where a name simply did not arrive in time. Time-bounded: a hanging
// DNS server must not turn `mtr -r` into an endless wait.
func flushDNS(r *dnsx.Resolver) {
	if r == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		r.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
	}
}

// paint redraws a frame from the top-left corner and erases everything below it.
// render.Frame does not pad the output up to the window height, so without "erase down"
// (\x1b[J) the rows of the previous, taller frame stay on the screen: that is exactly what
// happens as soon as the target is reached and the hops beyond it (which the engine hides)
// leave the table — the stale "???" rows keep hanging under the hint line.
func paint(w io.Writer, frame string) {
	fmt.Fprintf(w, "\x1b[H%s\x1b[J", frame)
}

// tuiConsole is the part of console.Console used by the interactive loop. It is an
// interface so the quit paths can be tested without a real console.
type tuiConsole interface {
	RawInput()
	Keys(context.Context) <-chan rune
	Size() (cols, rows int)
}

func interactive(ctx context.Context, stopRun context.CancelFunc, eng *trace.Engine, con tuiConsole, dns *dnsx.Resolver, o render.Options, out io.Writer, done <-chan struct{}) int {
	con.RawInput()
	keys := con.Keys(ctx)

	fmt.Fprint(out, "\x1b[2J\x1b[H\x1b[?25l") // clear the screen, hide the cursor
	defer fmt.Fprint(out, "\x1b[?25h\n")

	draw := func() {
		cols, rows := con.Size()
		paint(out, render.Frame(eng.Snapshot(), cols, rows, o))
	}
	draw()

	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-done:
			draw()
			return 0
		case <-ctx.Done():
			// Ctrl+C (or a cancelled parent context): cancel probing and leave right
			// away. Engine.Run still owns Close and will only release the handles after
			// its workers return, so returning here cannot race with IcmpSendEcho2.
			stopRun()
			draw()
			return 0
		case k, ok := <-keys:
			if !ok {
				// stdin reached EOF or failed: no more input can arrive. Shut down
				// instead of spinning on the closed channel (a receive from it is
				// always ready and yields a zero rune).
				stopRun()
				draw()
				return 0
			}
			switch k {
			case 'q', 'Q':
				// Do not wait for <-done: an in-flight IcmpSendEcho2 call is blocking
				// and may take up to -t to return. The console is restored by the
				// defers above and the process exits; Engine.Run's own deferred Close
				// still handles cleanup when cli.Run is used in-process.
				stopRun()
				draw()
				return 0
			case 'n', 'N':
				o.ShowNames = !o.ShowNames
				draw()
			case 'a', 'A':
				o.ShowASN = !o.ShowASN
				if dns != nil {
					// Start/stop collecting ASN values on the fly: without -a the
					// resolver was created with ASNLookup=false and would never query
					// Team Cymru, leaving the whole column as "?" forever.
					dns.SetASN(o.ShowASN)
				}
				draw()
			case 'j', 'J':
				o.Jitter = !o.Jitter
				draw()
			}
		case <-ticker.C:
			draw()
		}
	}
}

// addrFamily classifies an address the same way trace does: IPv4-mapped IPv6 addresses
// count as IPv4.
func addrFamily(a netip.Addr) probe.Family {
	if a.Unmap().Is4() {
		return probe.Family4
	}
	return probe.Family6
}

func parseArgs(args []string) (trace.Options, render.Options, mode, string, error) {
	var (
		fam4, fam6      bool
		report, jsonOut bool
		noDNS           bool
		asLookup        bool
		jitter          bool
		wide            bool
		cycles          int
		maxHops         int
		queries         int
		payload         int
		handles         int
		interval        time.Duration
		timeout         time.Duration
		src             string
		iface           string
		dnsServer       string
		showVersion     bool
	)

	fs := flag.NewFlagSet("wtr", flag.ContinueOnError)
	fs.Usage = func() { usage(fs.Output()) }
	fs.BoolVar(&fam4, "4", false, "")
	fs.BoolVar(&fam6, "6", false, "")
	fs.BoolVar(&report, "r", false, "")
	fs.BoolVar(&report, "report", false, "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.BoolVar(&noDNS, "n", false, "")
	fs.BoolVar(&noDNS, "no-dns", false, "")
	fs.BoolVar(&asLookup, "a", false, "")
	fs.BoolVar(&asLookup, "aslookup", false, "")
	fs.BoolVar(&jitter, "j", false, "")
	fs.BoolVar(&jitter, "jitter", false, "")
	fs.BoolVar(&wide, "w", false, "")
	fs.BoolVar(&wide, "wide", false, "")
	fs.IntVar(&cycles, "c", 0, "")
	fs.IntVar(&cycles, "cycles", 0, "")
	fs.IntVar(&maxHops, "m", 30, "")
	fs.IntVar(&maxHops, "max-hops", 30, "")
	fs.IntVar(&queries, "q", 1, "")
	fs.IntVar(&queries, "queries", 1, "")
	fs.IntVar(&payload, "p", 56, "")
	fs.IntVar(&payload, "psize", 56, "")
	fs.IntVar(&handles, "z", 0, "")
	fs.DurationVar(&interval, "i", time.Second, "")
	fs.DurationVar(&interval, "interval", time.Second, "")
	fs.DurationVar(&timeout, "t", 5*time.Second, "")
	fs.DurationVar(&timeout, "timeout", 5*time.Second, "")
	fs.StringVar(&src, "B", "", "")
	fs.StringVar(&src, "bind", "", "")
	fs.StringVar(&iface, "I", "", "")
	fs.StringVar(&iface, "interface", "", "")
	fs.StringVar(&dnsServer, "S", "", "")
	fs.StringVar(&dnsServer, "dns-server", "", "")
	fs.BoolVar(&showVersion, "version", false, "")

	if err := fs.Parse(args); err != nil {
		return trace.Options{}, render.Options{}, 0, "", err // flag has already printed the error/help text
	}
	if showVersion {
		fmt.Printf("wtr %s (Windows iphlpapi backend)\n", Version)
		return trace.Options{}, render.Options{}, 0, "", flag.ErrHelp
	}
	rest := fs.Args()
	if len(rest) == 0 {
		usage(os.Stderr)
		return trace.Options{}, render.Options{}, 0, "", errors.New("no target specified (an IP or a domain name)")
	}
	if len(rest) > 1 {
		return trace.Options{}, render.Options{}, 0, "", fmt.Errorf("extra arguments: %s", strings.Join(rest[1:], " "))
	}
	target := rest[0]

	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	opt := trace.Options{
		MaxHops:       maxHops,
		Cycles:        cycles,
		QueriesPerHop: queries,
		PayloadSize:   payload,
		Interval:      interval,
		Timeout:       timeout,
		Gap:           2 * time.Millisecond, // micro-stagger of TTL probe sends inside a cycle
		DNSServer:     dnsServer,
	}
	switch {
	case fam4 && fam6:
		return opt, render.Options{}, 0, "", errors.New("-4 and -6 are mutually exclusive")
	case fam4:
		opt.Family = probe.Family4
	case fam6:
		opt.Family = probe.Family6
	}
	if src != "" {
		a, err := netip.ParseAddr(src)
		if err != nil {
			return opt, render.Options{}, 0, "", fmt.Errorf("invalid --bind %q: %w", src, err)
		}
		opt.Src = a.Unmap()
	}
	if iface != "" {
		idx, err := probe.InterfaceByFlag(iface)
		if err != nil {
			return opt, render.Options{}, 0, "", err
		}
		opt.IfIndex = idx
	}

	m := modeInteractive
	if report {
		m = modeReport
	}
	if jsonOut {
		m = modeJSON
	}
	if m != modeInteractive && !set["cycles"] && !set["c"] {
		opt.Cycles = 10 // same default as mtr --report
	}

	ro := render.Options{ShowNames: !noDNS, ShowASN: asLookup, Jitter: jitter, Wide: wide}

	// Validate the options whose meaning depends on the address family. For a hostname
	// without -4/-6 the family is only known after resolution, so trace.New repeats
	// these checks there.
	targetFamily := opt.Family
	if targetFamily == 0 {
		if ip, err := netip.ParseAddr(target); err == nil {
			targetFamily = addrFamily(ip)
		}
	}
	if opt.Src.IsValid() && targetFamily != 0 && addrFamily(opt.Src) != targetFamily {
		return opt, ro, m, target, fmt.Errorf("--bind %s is %s, but target %s is %s",
			opt.Src, addrFamily(opt.Src), target, targetFamily)
	}
	if opt.IfIndex != 0 && targetFamily == probe.Family4 {
		return opt, ro, m, target, errors.New("-I/--interface is not supported for IPv4; use -B/--bind to select a source address")
	}

	// Range validation.
	if opt.MaxHops < 1 || opt.MaxHops > 64 {
		return opt, ro, m, target, fmt.Errorf("--max-hops/-m must be 1..64 (got %d)", opt.MaxHops)
	}
	if opt.Cycles < 0 {
		return opt, ro, m, target, errors.New("--cycles/-c cannot be negative")
	}
	if opt.QueriesPerHop < 1 || opt.QueriesPerHop > 16 {
		return opt, ro, m, target, fmt.Errorf("--queries/-q must be 1..16 (got %d)", opt.QueriesPerHop)
	}
	if opt.PayloadSize < 14 || opt.PayloadSize > 65000 {
		return opt, ro, m, target, fmt.Errorf("-p/--psize must be 14..65000 bytes (the minimum is the probe marker)")
	}
	ds, err := normalizeDNSServer(dnsServer)
	if err != nil {
		return opt, ro, m, target, err
	}
	opt.DNSServer = ds
	if opt.Interval < 100*time.Millisecond {
		opt.Interval = 100 * time.Millisecond
	}
	if opt.Timeout < 100*time.Millisecond {
		opt.Timeout = 100 * time.Millisecond
	}
	switch {
	case handles > 64:
		return opt, ro, m, target, errors.New("-z cannot exceed 64 ICMP handles")
	case handles > 0:
		opt.Workers = handles
	default:
		// There must be enough handles for every TTL of one cycle, but without excess.
		opt.Workers = opt.MaxHops * opt.QueriesPerHop
		if opt.Workers > 24 {
			opt.Workers = 24
		}
	}
	return opt, ro, m, target, nil
}

func usage(w io.Writer) {
	fmt.Fprintf(w, `wtr %s — a traceroute for Windows that needs no administrator rights
(backend: iphlpapi IcmpSendEcho2/Icmp6SendEcho2, the same as tracert.exe)

Usage: wtr [options] <target>

Modes:
  (default)          interactive table; quit with q or Ctrl+C
  -r, --report       final table after the run (10 cycles by default)
      --json         machine-readable output after the run

Options:
  -4, -6             IPv4 only / IPv6 only
  -c, --cycles N     number of cycles (0 = infinite; infinite by default in the TUI)
  -i, --interval DUR minimum interval between cycles (default 1s, minimum 100ms).
                     A cycle cannot finish sooner than its slowest probe, so when
                     some hops stay silent the cycle length is dominated by -t;
                     lower -t to actually see the interval between cycles.
  -t, --timeout DUR  per-probe reply timeout (default 5s)
  -m, --max-hops N   maximum hops / TTL (default 30)
  -q, --queries N    probes per hop per cycle (1..16)
  -p, --psize N      payload size in bytes (14..65000)
  -z N               parallel ICMP handles (default = max-hops*queries, up to 24)
  -B, --bind ADDR    source address of the probes (must match the target family)
  -I, --interface X  IPv6 interface: index or name ("Ethernet", "Wi-Fi");
                     IPv4 always follows the OS route (use -B)
  -n, --no-dns       do not resolve reverse names
  -a, --aslookup     request the ASN via Team Cymru (DNS)
  -S, --dns-server H DNS server for reverse names (host:port)
  -j, --jitter       jitter columns instead of StDev
  -w, --wide         wide host column in the report
      --version      version
  -h, --help         this help

Keys in the interactive mode: q — exit, n — names, a — ASN, j — jitter.

Examples:
  wtr example.com
  wtr -r -c 20 -i 500ms 8.8.8.8
  wtr --json -6 -a google.com
`, Version)
}
