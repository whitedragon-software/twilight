// Twilight — a portable, minimal Cloudflare WARP tunnel client.
//
// Run `twilight` (no arguments) or `twilight serve` to start the app: it
// serves the UI at http://127.0.0.1:9090, runs the WireGuard tunnel in
// userspace (sweeping endpoint ports until one handshakes), exposes
// HTTP/SOCKS5 loopback proxies and flips the Windows system proxy once
// the session starts. `register` and `status` remain CLI verbs.
//
// 0.3.0 startup resilience (the "double-click and the window flashes
// away" fix):
//   - logging starts before anything else; every startup step, error and
//     panic lands in twilight.log next to twilight.json, plus the
//     console and the UI's Logs panel,
//   - fatal errors and panics pause before exiting ("Press Enter to
//     close this window"), so the console can never vanish with the
//     reason unread,
//   - the UI and proxy ports fall back to the next free port when
//     something else (or a second Twilight instance) already owns the
//     default one — a port conflict can no longer abort startup,
//   - `--debug` mirrors WireGuard internals and per-connection detail on
//     the console as well.
//
// 0.2.0 field-log round: DNS goes through the new resolver (DoH over the
// tunnel raced against UDP — see internal/resolver), the domestic-bypass
// toggle sends known-CN hosts directly out the local network
// (internal/cnsites), and the UI shows DNS health and bypass stats.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"twilight/internal/cnsites"
	"twilight/internal/config"
	"twilight/internal/logx"
	"twilight/internal/proxy"
	"twilight/internal/registrar"
	"twilight/internal/settings"
	"twilight/internal/sysproxy"
	"twilight/internal/tunnel"
	"twilight/internal/webui"
)

const version = "0.2.0"

func main() {
	args := os.Args[1:]
	verb := "serve"
	if len(args) > 0 {
		verb = args[0]
		args = args[1:]
	}
	switch verb {
	case "serve":
		cmdServe(args)
	case "register":
		cmdRegister(args)
	case "status":
		cmdStatus(args)
	case "rotate":
		fmt.Println("rotate: not a CLI verb yet — use the Reconnect button in the web UI; it sweeps endpoints on the live session right away.")
		fmt.Println("Interim workaround: `twilight register --new` replaces the identity (new egress).")
	case "version":
		fmt.Println("twilight " + version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", verb)
		usage()
		os.Exit(2)
	}
}

// cmdServe runs the full app: UI server + WireGuard tunnel manager +
// loopback proxies + system-proxy toggle, with graceful shutdown.
func cmdServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "data directory for twilight.json and twilight.log")
	uiAddr := fs.String("ui-addr", webui.UIPortDefault, "address for the UI server")
	noBrowser := fs.Bool("no-browser", false, "do not open the browser automatically")
	dbg := fs.Bool("debug", false, "also print DEBUG lines (WireGuard internals, per-connection detail) on the console")
	if err := fs.Parse(args); err != nil {
		fatal("bad flags: %v", err)
	}

	// Recover any panic anywhere in startup: log the stack to
	// twilight.log, show it, and keep the console open — a crash must
	// never look like "the window flashed and disappeared".
	defer func() {
		if r := recover(); r != nil {
			logx.Errorf("panic: %v\n%s", r, debug.Stack())
			fmt.Fprintln(os.Stderr, "\nTwilight crashed:", r)
			fmt.Fprintln(os.Stderr, "the full stack trace was written to the log file")
			pauseBeforeExit()
			os.Exit(1)
		}
	}()

	if *dbg {
		logx.SetConsoleDebug()
	}

	dir, err := config.Resolve(*dataDir)
	if err != nil {
		logx.Init("") // console + UI ring only
		logx.Errorf("resolve data dir: %v", err)
		fatal("resolve data dir: %v", err)
	}
	// Logging comes first: from here on, everything is recorded even if
	// a later step dies.
	logx.Init(dir)
	defer logx.Close()
	logx.Infof("twilight %s starting — data dir %s", version, dir)

	// User preferences (domestic-bypass toggle); separate file so the
	// identity stays a pure identity artifact.
	store := settings.Load(dir)

	// A previous crash may have left the system proxy pointing at us.
	sysproxy.SelfHeal()

	mgr := tunnel.NewManager(dir)

	// System proxy toggle, called by the UI server's phase watcher
	// (session active -> on, otherwise -> off) and at shutdown. The HTTP
	// proxy address is filled in once its listener picked a port.
	var sysMu sync.Mutex
	sysOn := false
	sysRestore := func() {}
	httpAddr := ""
	onConnect := func() (string, error) {
		sysMu.Lock()
		defer sysMu.Unlock()
		restore, err := sysproxy.Enable(httpAddr)
		if err != nil {
			return err.Error(), err
		}
		sysOn = true
		sysRestore = restore
		return "", nil
	}
	onDisconnect := func() {
		sysMu.Lock()
		defer sysMu.Unlock()
		if sysOn {
			sysRestore()
			sysOn = false
		}
	}
	defer onDisconnect()
	defer mgr.Disconnect()

	// Loopback proxies: always listening, dial only works while connected.
	// Each listener falls back to the next port when the default is busy,
	// so a conflict can never abort startup. The Direct dialer plus the
	// bypass predicate route known-domestic hosts out the local network
	// instead of through the tunnel (toggle: UI / twilight-settings.json).
	directDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		d.Timeout = proxy.DirectTimeout()
		return d.DialContext(ctx, network, addr)
	}
	bypassFn := func(host string) bool {
		return store.BypassCN() && cnsites.Match(host)
	}
	httpAddr, httpLn := listenWithFallback(proxyCandidates(sysproxy.ProxyPorts), "HTTP proxy")
	socksAddr, socksLn := listenWithFallback(
		[]string{"127.0.0.1:1080", "127.0.0.1:1081", "127.0.0.1:1082", "127.0.0.1:1083"}, "SOCKS5 proxy")
	httpProxy := proxy.NewHTTPProxy(mgr.Dial())
	httpProxy.Direct = directDial
	httpProxy.Bypass = bypassFn
	socksProxy := proxy.NewSOCKS5(mgr.Dial())
	socksProxy.Direct = directDial
	socksProxy.Bypass = bypassFn
	go func() { _ = httpProxy.Serve(httpLn) }()
	go func() { _ = socksProxy.Serve(socksLn) }()

	// UI port: the flag's address first (with fallbacks only when the
	// user did not pin it explicitly).
	uiCandidates := []string{*uiAddr}
	if *uiAddr == webui.UIPortDefault {
		uiCandidates = append(uiCandidates, "127.0.0.1:9091", "127.0.0.1:9092")
	}
	uiAddrChosen, uiLn := listenWithFallback(uiCandidates, "UI server")

	ui := webui.New(dir, mgr, store, httpAddr, socksAddr, onConnect, onDisconnect)
	uiSrv := &http.Server{Addr: uiAddrChosen, Handler: ui.Handler()}
	go func() { _ = uiSrv.Serve(uiLn) }()

	url := "http://" + uiAddrChosen
	fmt.Printf("Twilight %s\n  UI         : %s\n  HTTP proxy : %s\n  SOCKS5     : %s\n  Data dir   : %s\n  Log file   : %s\n  Press Ctrl+C to quit.\n\n",
		version, url, httpAddr, socksAddr, dir, logx.Path())
	logx.Infof("ready — UI %s, HTTP proxy %s, SOCKS5 %s (system proxy switches on for the whole connect session)", url, httpAddr, socksAddr)
	if !*noBrowser {
		openBrowser(url)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()

	fmt.Println("\nshutting down ...")
	logx.Infof("shutting down — restoring system proxy and closing the tunnel")
	onDisconnect()
	mgr.Disconnect()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = uiSrv.Shutdown(shutdownCtx)
}

// listenWithFallback binds the first free address from candidates. A port
// already owned by another program (or a second Twilight instance) is the
// classic double-click killer; here it becomes a log line and a fallback
// instead of a dead console window.
func listenWithFallback(candidates []string, label string) (string, net.Listener) {
	for i, addr := range candidates {
		l, err := net.Listen("tcp", addr)
		if err == nil {
			logx.Infof("%s listening on %s", label, addr)
			return addr, l
		}
		if i < len(candidates)-1 {
			logx.Warnf("%s: cannot bind %s (%v) — trying the next port", label, addr, err)
			continue
		}
		fatal("%s: cannot bind %s (%v) — every candidate port failed (%s). Another Twilight instance may already be running, or another program owns these ports.",
			label, addr, err, strings.Join(candidates, ", "))
	}
	return "", nil // unreachable: fatal exits above
}

// proxyCandidates turns the sysproxy port list into loopback listen
// candidates (the HTTP proxy and the system proxy must agree).
func proxyCandidates(ports []string) []string {
	out := make([]string, 0, len(ports))
	for _, p := range ports {
		out = append(out, "127.0.0.1:"+p)
	}
	return out
}

// pauseBeforeExit keeps the console window open until Enter is pressed,
// so double-click users can read what went wrong. Redirected stdin (or
// TWILIGHT_NOPAUSE=1) skips the wait, so scripts are never blocked.
func pauseBeforeExit() {
	if os.Getenv("TWILIGHT_NOPAUSE") != "" {
		return
	}
	fmt.Fprintln(os.Stderr, "\nPress Enter to close this window ...")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

// openBrowser is best-effort; failure just means the user opens the URL.
func openBrowser(url string) {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("cmd", "/c", "start", url).Start()
	case "darwin":
		_ = exec.Command("open", url).Start()
	default:
		_ = exec.Command("xdg-open", url).Start()
	}
}

func cmdRegister(args []string) {
	fs := flag.NewFlagSet("register", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "data directory for twilight.json")
	force := fs.Bool("new", false, "replace an existing identity with a fresh one")
	if err := fs.Parse(args); err != nil {
		fatal("bad flags: %v", err)
	}

	dir, err := config.Resolve(*dataDir)
	if err != nil {
		fatal("resolve data dir: %v", err)
	}
	logx.Init(dir)
	defer logx.Close()
	path := config.Path(dir)

	if config.Exists(path) && !*force {
		fmt.Printf("already registered: %s exists\n", path)
		fmt.Println("use `twilight register --new` to replace it (this discards the old identity)")
		os.Exit(1)
	}

	fmt.Println("registering with Cloudflare WARP ...")
	logx.Infof("register: requesting a new WARP device identity")
	id, err := registrar.Register()
	if err != nil {
		fatal("register: %v", err)
	}
	if err := config.Save(path, id); err != nil {
		fatal("save: %v", err)
	}
	logx.Infof("register: identity saved to %s (device %s)", path, id.DeviceID)
	fmt.Printf("registered. identity written to %s\n\n", path)
	printIdentity(id)
}

func cmdStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "data directory for twilight.json")
	if err := fs.Parse(args); err != nil {
		fatal("bad flags: %v", err)
	}

	dir, err := config.Resolve(*dataDir)
	if err != nil {
		fatal("resolve data dir: %v", err)
	}
	logx.Init(dir)
	defer logx.Close()
	path := config.Path(dir)

	id, err := config.Load(path)
	if err != nil {
		fatal("load: %v", err)
	}
	fmt.Println("local identity:")
	printIdentity(id)

	fmt.Println("\nquerying Cloudflare ...")
	st, err := registrar.DeviceStatus(id)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: live status unavailable: %v\n", err)
		logx.Warnf("status: live query failed: %v", err)
		os.Exit(0)
	}
	fmt.Println("live status:")
	fmt.Printf("  device enabled : %v\n", st.Enabled)
	fmt.Printf("  warp enabled   : %v\n", st.WarpEnabled)
	fmt.Printf("  account type   : %s\n", st.Account.AccountType)
	if st.Account.TTL != "" {
		fmt.Printf("  account expires: %s\n", strings.Split(st.Account.TTL, "T")[0])
	}
	fmt.Printf("  device type    : %s\n", id.DeviceType)
}

func printIdentity(id *config.Identity) {
	status := id.AccountStatus
	if status == "" {
		status = "unknown"
	}
	fmt.Printf("  device id     : %s\n", id.DeviceID)
	fmt.Printf("  public key    : %s\n", id.PublicKey)
	fmt.Printf("  addresses     : %s  %s\n", id.AddressV4, id.AddressV6)
	fmt.Printf("  endpoint      : %s\n", id.EndpointV4)
	fmt.Printf("  dns           : %s\n", strings.Join(id.DNS, ", "))
	fmt.Printf("  account       : %s (%s)\n", status, id.AccountType)
	fmt.Printf("  private key   : stored in %s — never printed, keep the file safe\n", config.FileName)
}

// fatal reports a startup failure on the console AND in twilight.log,
// then keeps the console window open until Enter is pressed. This is the
// other half of the "flashes and disappears" fix: even when Twilight
// cannot start at all, the reason stays readable.
func fatal(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	logx.Errorf("fatal: %s", msg)
	fmt.Fprintln(os.Stderr, "\nerror:", msg)
	pauseBeforeExit()
	os.Exit(1)
}

func usage() {
	fmt.Print(`Twilight — portable Cloudflare WARP tunnel client (` + version + `)

Usage:
  twilight [serve] [--ui-addr ADDR] [--no-browser] [--debug]   run the app
  twilight register [--new] [--data-dir DIR]         register with WARP; writes one file: twilight.json
  twilight status  [--data-dir DIR]                  show identity + live account status
  twilight rotate  [--data-dir DIR]                  (M3) CLI pin/rotate — meanwhile use the UI's Reconnect button
  twilight version
  twilight help

Double-click behavior: ` + "`twilight`" + ` with no arguments starts the app and
opens the browser UI. If anything fails, the console stays open ("Press
Enter to close this window") and the reason is always written to
twilight.log next to twilight.json.

The app: Connect/Disconnect in the browser UI, SOCKS5 proxy on
127.0.0.1:1080, HTTP proxy on 127.0.0.1:8080 (both fall back to the next
free port when busy — the UI shows the actual addresses). Connect sweeps
endpoint candidates — the stored one first, then the nominated host on
ports 2408/500/1701/4500, then known WARP fallback hosts — and remembers
what works; a dead tunnel reconnects by itself, and a Reconnect button
sweeps on demand. On Windows the system proxy (per-user) turns on with
the session and is restored on disconnect. No admin rights anywhere.

Logging: everything is written to twilight.log (rotates past 4 MB, keeps
one .old) and streamable in the UI's Logs panel; --debug also mirrors
WireGuard internals on the console.

Flags:
  --data-dir DIR   where twilight.json and twilight.log live
                   (default: twilight-data/ next to the executable, else user config dir)
  --debug          console verbosity: DEBUG instead of INFO
  TWILIGHT_NOPAUSE=1  suppress the "Press Enter" pause on fatal errors (for scripts)

Portability: the binary needs no installation, no service, no admin rights.
Delete the binary and twilight-data/ and the machine is untouched.
`)
}
