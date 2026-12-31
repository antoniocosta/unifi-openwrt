// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/device"
	"github.com/antoniocosta/unifi-openwrt/internal/discovery"
	"github.com/antoniocosta/unifi-openwrt/internal/inform"
	"github.com/antoniocosta/unifi-openwrt/internal/models"
	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

// "uow -doctor" checks the setup of the AP it runs on and "uow -plan" shows
// what the controller's saved settings would change. Both only read, also next
// to a running daemon: They send no inform, because a second one under the
// AP's key would compete with the daemon's.

// apStateDir is the state directory the init script gives the daemon.
const apStateDir = "/etc/unifi-openwrt/state"

// diagnose runs -doctor or -plan and returns the exit code: 0 = no check
// failed (the plan was made), 1 = one did (no plan), 2 = bad arguments. The
// options come from /etc/config/unifi-openwrt, so other flags are refused
// rather than ignored.
func diagnose(flags *flag.FlagSet, doctorMode, planMode, anon bool, apAddr string) int {
	other := ""
	flags.Visit(func(f *flag.Flag) {
		if !slices.Contains([]string{"doctor", "plan", "anon", "ap"}, f.Name) {
			other = f.Name
		}
	})
	switch {
	case !doctorMode && !planMode:
		fmt.Fprintln(os.Stderr, "-anon works with -doctor only")
		return 2
	case other != "":
		fmt.Fprintf(os.Stderr, "-%s does not go with -doctor or -plan: They read the options in /etc/config/unifi-openwrt\n", other)
		return 2
	case flags.NArg() > 0:
		fmt.Fprintf(os.Stderr, "unexpected argument %q\n", flags.Arg(0))
		return 2
	case apAddr != "" && apAddr != "local":
		fmt.Fprintln(os.Stderr, "-doctor and -plan run on the AP itself: Leave out -ap")
		return 2
	case doctorMode && planMode:
		fmt.Fprintln(os.Stderr, "give -doctor or -plan, not both")
		return 2
	case planMode && anon:
		fmt.Fprintln(os.Stderr, "-anon works with -doctor only: The plan names SSIDs")
		return 2
	}
	ap := openwrt.NewClient(openwrt.Target{Addr: "local", Timeout: time.Minute})
	defer ap.Close()
	if planMode {
		return showPlan(os.Stdout, ap, apStateDir)
	}
	log.SetOutput(io.Discard) // the lookup of a controller's name logs it
	d := &doctor{ap: ap, stateDir: apStateDir, proc: os.DirFS("/proc"), self: os.Getpid(), resolve: inform.InformIP, dial: inform.DialContext, anon: anon}
	return d.run(os.Stdout)
}

// apConfig is /etc/config/unifi-openwrt with the init script's defaults.
type apConfig struct {
	enabled, apply, ftRelay, force11k, discovery bool
	model, informURL, uplinkPort, discoveryFrom  string
	ftVLANSSID                                   string
	ftEAP                                        bool
}

func readAPConfig(ap *openwrt.Client) (apConfig, error) {
	out, err := ap.Run("uci show unifi-openwrt")
	if err != nil {
		return apConfig{}, err
	}
	u := translate.ParseUCI(string(out))
	str := func(name, def string) string {
		if v := u["unifi-openwrt.main."+name]; v != "" {
			return v
		}
		return def
	}
	// the words OpenWrt's config_get_bool takes
	flag := func(name string, def bool) bool {
		switch str(name, "") {
		case "1", "on", "true", "yes", "enabled":
			return true
		case "0", "off", "false", "no", "disabled":
			return false
		}
		return def
	}
	return apConfig{
		enabled: flag("enabled", false), apply: flag("apply", true), ftRelay: flag("ft_relay", true),
		force11k: flag("force_11k", false), discovery: flag("discovery", false),
		ftVLANSSID: str("ft_vlan_ssid", ""), ftEAP: flag("ft_eap", false),
		model: str("model", "U7PG2"), informURL: str("inform_url", "http://192.168.1.1:8080/inform"),
		uplinkPort:    str("uplink_port", ""), // a UCI list: 'a' 'b' becomes "a b", as config_get gives it
		discoveryFrom: strings.Trim(strings.ReplaceAll(str("discovery_from", ""), "' '", " "), "'"),
	}, nil
}

type doctor struct {
	ap       *openwrt.Client
	stateDir string
	proc     fs.FS // /proc
	self     int   // own process id
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	resolve  func(informURL string) (string, error) // the address of its host
	anon     bool

	w              io.Writer
	scrub          func(string) string // with anon
	warned, failed int
}

func (d *doctor) line(result, check, found string) {
	text := fmt.Sprintf("%-4s  %s: %s\n", result, check, found)
	if d.anon {
		text = d.scrub(text)
	}
	io.WriteString(d.w, text)
}
func (d *doctor) ok(check, found string)   { d.line("OK", check, found) }
func (d *doctor) info(check, found string) { d.line("INFO", check, found) }
func (d *doctor) warn(check, found, fix string) {
	d.warned++
	d.line("WARN", check, found+". Fix: "+fix)
}
func (d *doctor) fail(check, found, fix string) {
	d.failed++
	d.line("FAIL", check, found+". Fix: "+fix)
}

func (d *doctor) run(w io.Writer) int {
	d.w, d.scrub = w, openwrt.TextScrubber()
	cfg, err := readAPConfig(d.ap)
	if err != nil {
		d.fail("config", "/etc/config/unifi-openwrt cannot be read", "Run this as root on the AP, with the package installed")
	} else {
		d.config(cfg)
	}
	running := d.daemon(err == nil && cfg.enabled)
	if err == nil {
		st, found, readable := d.state()
		if readable {
			d.controller(cfg, st, found)
		}
		d.options(cfg, running)
	}
	d.accessPoint(cfg, running)
	fmt.Fprintf(w, "\n%d failed, %d warning(s). Nothing was changed.\n", d.failed, d.warned)
	if d.anon {
		fmt.Fprintln(w, "MAC and IPv4 addresses and the controller's name are replaced. Read the output before you share it.")
	} else {
		fmt.Fprintln(w, "The output can hold addresses of your network. For a bug report use: uow -doctor -anon")
	}
	if d.failed > 0 {
		return 1
	}
	return 0
}

func (d *doctor) config(cfg apConfig) {
	if m, ok := models.Lookup(cfg.model); ok {
		d.ok("model", m.Display+" ("+m.Code+")")
	} else {
		d.fail("model", fmt.Sprintf("%q is no UniFi model the daemon knows, so it does not start", cfg.model),
			"Pick one from uow -ap local -suggest and set it with uci set unifi-openwrt.main.model=CODE; uci commit unifi-openwrt; /etc/init.d/unifi-openwrt restart")
	}
	if cfg.enabled {
		d.ok("service", "Enabled in /etc/config/unifi-openwrt")
	} else {
		d.warn("service", "Switched off in /etc/config/unifi-openwrt",
			"uci set unifi-openwrt.main.enabled=1; uci commit unifi-openwrt; /etc/init.d/unifi-openwrt start")
	}
	if !cfg.apply {
		d.info("apply", "Option apply is 0: The controller's settings are logged, not applied. uow -plan shows them")
	}
	if cfg.discovery && discovery.CheckFrom(cfg.discoveryFrom) != nil {
		d.warn("discovery", "Option discovery_from has an entry that is no address and no network, so discovery stays off",
			"uci set unifi-openwrt.main.discovery_from=ADDRESS; uci commit unifi-openwrt; /etc/init.d/unifi-openwrt restart")
	}
}

// options compares the running daemon with the config: The daemon reads its
// options only when it starts.
func (d *doctor) options(cfg apConfig, running []process) {
	for _, p := range running {
		var old []string
		if v, given := argValue(p.args, "model"); given && !strings.EqualFold(v, cfg.model) {
			old = append(old, fmt.Sprintf("model %q", v))
		}
		v, given := argValue(p.args, "apply")
		if applies := given && v != "false"; applies != cfg.apply {
			old = append(old, "apply "+map[bool]string{true: "on", false: "off"}[applies])
		}
		if len(old) > 0 {
			fix := "/etc/init.d/unifi-openwrt restart"
			if _, ok := models.Lookup(cfg.model); !ok {
				fix = "Do not restart it yet, as it does not start with the model in the config. Set a known model first (see the model line)"
			}
			d.warn("daemon options", "The running daemon was started with "+strings.Join(old, " and ")+", and /etc/config/unifi-openwrt says otherwise", fix)
			return
		}
	}
}

type process struct {
	pid  int
	args []string
}

// oneShot are the modes of uow that print something and end.
var oneShot = []string{"models", "suggest", "dump", "doctor", "plan"}

// daemons finds the running uow daemons in /proc.
func daemons(proc fs.FS, self int) ([]process, error) {
	entries, err := fs.ReadDir(proc, ".")
	if err != nil {
		return nil, err
	}
	var found []process
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		b, err := fs.ReadFile(proc, e.Name()+"/cmdline")
		if err != nil {
			continue // it ended meanwhile
		}
		args := strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
		if path.Base(args[0]) != "uow" || len(args) > 1 && args[1] == "wire-probe" ||
			slices.ContainsFunc(oneShot, func(name string) bool { _, given := argValue(args, name); return given }) {
			continue
		}
		found = append(found, process{pid, args})
	}
	// A command the daemon is starting has the daemon's command line for a moment
	pids := map[int]bool{}
	for _, p := range found {
		pids[p.pid] = true
	}
	return slices.DeleteFunc(found, func(p process) bool { return pids[parentPID(proc, p.pid)] }), nil
}

// parentPID reads the parent from /proc/<pid>/stat: "pid (name) state ppid".
func parentPID(proc fs.FS, pid int) int {
	b, _ := fs.ReadFile(proc, strconv.Itoa(pid)+"/stat")
	s := string(b)
	f := strings.Fields(s[strings.LastIndex(s, ")")+1:])
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(f[1])
	return n
}

// argValue finds "-name value" or "-name=value" in a command line.
func argValue(args []string, name string) (string, bool) {
	for i, a := range args[1:] {
		a, v, has := strings.Cut(strings.Replace(a, "--", "-", 1), "=")
		if a != "-"+name {
			continue
		}
		if !has && i+2 < len(args) {
			v = args[i+2]
		}
		return v, true
	}
	return "", false
}

func (d *doctor) daemon(enabled bool) []process {
	l, err := daemons(d.proc, d.self)
	switch {
	case err != nil:
		d.warn("daemon", "The running processes cannot be read", "Run this as root on the AP")
	case len(l) > 1:
		var pids []string
		for _, p := range l {
			pids = append(pids, strconv.Itoa(p.pid))
		}
		d.fail("daemon", fmt.Sprintf("%d daemons are running (process %s), and only one may inform for an AP", len(l), strings.Join(pids, ", ")),
			"/etc/init.d/unifi-openwrt stop, then kill the process that is left, then /etc/init.d/unifi-openwrt start")
	case len(l) == 1:
		d.ok("daemon", fmt.Sprintf("One is running (process %d)", l[0].pid))
	case enabled:
		d.fail("daemon", "The service is enabled and no daemon is running", "/etc/init.d/unifi-openwrt start, then read logread -e uow")
	default:
		d.info("daemon", "Not running")
	}
	return l
}

// state checks the state directory. readable is false when the daemon could
// not load its state either. The keys in it are never printed.
func (d *doctor) state() (st device.State, found, readable bool) {
	fi, err := os.Stat(d.stateDir)
	if errors.Is(err, fs.ErrNotExist) {
		d.info("state", d.stateDir+" is not there yet: The first start makes it")
		return st, false, true
	}
	if err != nil || !fi.IsDir() {
		d.fail("state", d.stateDir+" cannot be read as a directory", "Run this as root on the AP")
		return st, false, false
	}
	if m := fi.Mode().Perm(); m != 0o700 {
		d.warn("state", fmt.Sprintf("%s has mode %o, not 700, and it holds the device key", d.stateDir, m), "chmod 700 "+d.stateDir)
	} else {
		d.ok("state", d.stateDir+" has mode 700")
	}
	file := filepath.Join(d.stateDir, "state.json")
	st, found, err = device.Load(file)
	switch {
	case err != nil:
		d.fail("adoption", file+" cannot be read, so the daemon does not start", "Run this as root. If it still fails, remove the AP in the UniFi, delete the file and adopt again")
		return st, false, false
	case found && st.Adopted && st.Confirmed:
		d.ok("adoption", "Adopted")
	case found && st.Adopted:
		d.warn("adoption", "The AP has a key, and the controller has not answered with it yet", "Read logread -e uow, and see the controller check")
	default:
		d.info("adoption", "Not adopted yet: Click Adopt in the UniFi once the AP is listed there")
	}
	return st, found, true
}

// showURL is an inform URL for the output, without a user name or password.
func (d *doctor) showURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "the inform URL"
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	if a, err := netip.ParseAddr(u.Hostname()); d.anon && (err != nil || !a.Is4()) {
		port := u.Port()
		if u.Host = "controller.example"; port != "" {
			u.Host += ":" + port
		}
	}
	return u.String()
}

func (d *doctor) controller(cfg apConfig, st device.State, found bool) {
	const setURL = "uci set unifi-openwrt.main.inform_url=http://ADDRESS:8080/inform; uci commit unifi-openwrt; /etc/init.d/unifi-openwrt restart"
	const forget = "/etc/init.d/unifi-openwrt stop; rm " + apStateDir + "/state.json; /etc/init.d/unifi-openwrt start"
	badOption := !device.ValidInformURL(cfg.informURL)
	if badOption && found {
		d.warn("inform_url", "The option is no http or https URL. The daemon uses the address in its state for now", setURL)
	} else if badOption {
		d.fail("inform_url", "The option is no http or https URL", setURL)
		return
	} else if !literalHost(cfg.informURL) {
		d.warn("inform_url", "The option has a host name, which works only if this AP can resolve it", setURL)
	} else {
		d.ok("inform_url", "The option has an IP address")
	}
	// The daemon informs to the address in its state once it has one
	raw := cfg.informURL
	if found && st.InformURL != cfg.informURL {
		raw = st.InformURL
		switch {
		case st.Adopted:
			d.info("inform address", "The daemon uses "+d.showURL(raw)+" from its state, not option inform_url: The controller can move an adopted AP to another address")
		case !badOption: // a new state would take the bad option
			d.warn("inform address", "The daemon uses "+d.showURL(raw)+" from its state. A changed option inform_url has no effect while state.json is there", forget)
		}
	}
	if !device.ValidInformURL(raw) {
		d.fail("controller", "The inform URL in the state is no http or https URL", forget)
		return
	}
	for h, ip := range st.InformAddr {
		inform.SetInformAddr(h, ip)
	}
	u, _ := url.Parse(raw)
	why, fix := "", "Check the address and port of the controller, its firewall and the AP's cable"
	if a, err := netip.ParseAddr(u.Hostname()); err == nil && a.Is6() && a.IsLinkLocalUnicast() && a.Zone() == "" {
		why = " has a link-local address, which needs the AP's interface as its zone"
		fix = "Add the zone to the address, as in http://[fe80::1%25br-lan]:8080/inform"
	} else if err := d.lookup(raw); err != nil {
		// a slow DNS server does not use up the time for the connection
		why = " cannot be reached: " + err.Error()
		fix = "Check the AP's DNS server, or use the controller's IP address in the inform URL"
		if ip := st.InformAddr[u.Hostname()]; ip != "" && errors.Is(err, errDNSSlow) {
			// the daemon waits longer and then uses the learned address
			why = ""
			if port := u.Port(); port != "" {
				u.Host = net.JoinHostPort(ip, port)
			} else {
				u.Host = ip
			}
		}
	}
	if u.Scheme == "https" && u.Port() == "" {
		u.Host += ":443"
	}
	tls := u.Scheme == "https"
	u.Scheme = "http" // connect only, no TLS handshake
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if why == "" {
		if err := checkInformEndpoint(ctx, u.String(), d.dial, nil); err != nil {
			why = " does not accept a TCP connection (" + dialError(err) + ")"
		}
	}
	if why != "" {
		why = d.showURL(raw) + why
		switch {
		case cfg.discovery && !st.Adopted:
			d.warn("controller", why+". With discovery the controller can still find the AP", fix)
		case !cfg.enabled && !found:
			d.warn("controller", why+". The service is off and has not run yet", fix)
		default:
			d.fail("controller", why, fix)
		}
		return
	}
	text := d.showURL(raw) + " accepts a TCP connection. No inform was sent"
	if tls {
		text += ", and the TLS certificate was not checked"
	}
	d.ok("controller", text)
}

var errDNSSlow = errors.New("The DNS server gave no answer for its host name in 5 s")

// lookup resolves the host of an inform URL, for at most 5 s. The answer is
// kept for the dialer.
func (d *doctor) lookup(raw string) error {
	done := make(chan error, 1)
	go func() {
		_, err := d.resolve(raw)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			return errors.New("The DNS lookup of its host name failed")
		}
		return nil
	case <-time.After(5 * time.Second):
		return errDNSSlow
	}
}

// literalHost reports whether the host of a valid URL is an IP address.
func literalHost(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	_, err = netip.ParseAddr(u.Hostname())
	return err == nil
}

// dialError is why a connection failed, without addresses and names.
func dialError(err error) string {
	var ne net.Error
	var op *net.OpError
	switch {
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout():
		return "no answer in 5 s"
	case errors.As(err, &op) && op.Err != nil:
		return op.Err.Error()
	}
	return "its host has no usable address on this AP"
}

func bandName(b string) string {
	switch b {
	case "ng":
		return "2.4 GHz"
	case "6e":
		return "6 GHz"
	}
	return "5 GHz"
}

// accessPoint checks the LAN, the radios and the installed packages.
func (d *doctor) accessPoint(cfg apConfig, running []process) {
	su, err := d.ap.Setup()
	if err != nil {
		d.fail("access point", "The AP cannot be read", "Run this as root on the AP")
		return
	}
	if cfg.enabled && !su.Boot {
		d.warn("boot", "The service does not start when the AP starts", "/etc/init.d/unifi-openwrt enable")
	}
	if !su.Bridge {
		d.fail("br-lan", "There is no interface br-lan, and the daemon takes the AP's MAC address from it", "Name the LAN bridge br-lan in /etc/config/network")
		d.packages(cfg, su)
		return
	}
	snap, err := d.ap.Collect()
	if err != nil {
		d.fail("access point", "The daemon cannot read this AP ("+strings.Join(strings.Fields(err.Error()), " ")+")",
			"Run this as root. If it still fails, report it with the output of uow -dump -")
		d.packages(cfg, su)
		return
	}
	d.lan(su, snap, running)
	d.radios(su, snap)
	d.hostapd(su)
	d.packages(cfg, su)
}

func (d *doctor) lan(su openwrt.Setup, snap *openwrt.Snapshot, running []process) {
	const restart = "/etc/init.d/unifi-openwrt restart"
	mac, err := net.ParseMAC(snap.MAC)
	started := "" // another MAC address that a running daemon was given
	for _, p := range running {
		v, given := argValue(p.args, "mac")
		if m, perr := net.ParseMAC(v); given && perr == nil && m.String() != mac.String() {
			started = m.String()
		}
	}
	switch {
	case err != nil || len(mac) != 6 || mac[0]&1 != 0:
		d.fail("br-lan", "br-lan has no usable MAC address, and the daemon does not start without one", "Check the ports of br-lan in /etc/config/network")
	case started != "":
		d.fail("br-lan", fmt.Sprintf("The daemon was started with MAC address %s and br-lan has %s now", started, mac), restart)
	case snap.IP == "":
		d.warn("br-lan", "MAC address "+snap.MAC+", no IPv4 address", "Give the interface lan an address, unless the AP is managed on another interface")
	default:
		d.ok("br-lan", "MAC address "+snap.MAC+", IPv4 address "+snap.IP)
	}
	if ok, why := su.GuestLAN(); ok {
		d.ok("gateway", su.Gateway+" is reached through "+su.RouteDev+", in its subnet")
	} else {
		d.warn("gateway", why+": Guests on the shared LAN stay cut off, and other Wi-Fi clients get no address if the cable is not in a port of br-lan",
			"Put the cable in a port of br-lan, with the AP's address on br-lan (README, Requirements)")
	}
}

func (d *doctor) radios(su openwrt.Setup, snap *openwrt.Snapshot) {
	var l []string
	for _, r := range snap.Radios {
		name := r.Section
		if name == "" {
			name = r.Phy
		}
		text := name + " " + bandName(r.Band)
		if r.HWName != "" {
			text += " (" + r.HWName + ")"
		}
		l = append(l, text)
	}
	var on strings.Builder
	for _, r := range snap.OffRadios {
		fmt.Fprintf(&on, "uci set wireless.%s.disabled=0; ", r)
	}
	switchOn := on.String() + "uci commit wireless; wifi; /etc/init.d/unifi-openwrt restart"
	off := strings.Join(snap.OffRadios, ", ")
	switch {
	case len(l) == 0 && off != "":
		d.warn("radios", "All are disabled in /etc/config/wireless ("+off+"), so the UniFi shows the AP without radios", "Leave it if that is wanted, else "+switchOn)
	case len(l) == 0:
		d.fail("radios", "No Wi-Fi radio found", "Install the Wi-Fi driver of this AP, and rpcd-mod-iwinfo")
	default:
		if failed := su.FailedRadios; len(failed) > 0 {
			d.warn("radios", strings.Join(l, ", ")+". OpenWrt has given up starting "+strings.Join(failed, ", "), "Look for the cause in logread | grep -E 'netifd|hostapd'")
		} else {
			d.ok("radios", strings.Join(l, ", "))
		}
		if off != "" {
			d.info("radios off", "Disabled in /etc/config/wireless and not shown in the UniFi: "+off+". To switch one on: "+switchOn)
		}
	}
}

func (d *doctor) hostapd(su openwrt.Setup) {
	if !su.Hostapd {
		d.fail("hostapd", "Neither hostapd nor wpad is installed, so there is no Wi-Fi", install(su, "wpad-mbedtls")+startWpad)
		return
	}
	if !su.HostapdRuns {
		d.fail("hostapd", "It is installed and does not run, so there is no Wi-Fi. A full flash can cut the file off", "Free some flash space, then over a cable: "+reinstallWpad(su))
		return
	}
	f := d.ap.Features()
	if f.ProbeError != "" {
		d.warn("hostapd", "Its features cannot be read ("+f.ProbeError+")", "Run uow -doctor again")
		return
	}
	var missing []string
	for _, x := range []struct {
		has  bool
		name string
	}{{f.K, "802.11k"}, {f.V, "802.11v"}, {f.R, "802.11r"}, {f.RADIUS, "WPA-Enterprise"}} {
		if !x.has {
			missing = append(missing, x.name)
		}
	}
	switch {
	case su.BasicWpad != "":
		full := strings.Replace(su.BasicWpad, "-basic", "", 1)
		text := su.BasicWpad + " is a basic build, without the runtime deny list"
		if len(missing) > 0 {
			text += " and without " + strings.Join(missing, ", ")
		}
		fix := fmt.Sprintf("Over a cable, as the Wi-Fi restarts (%d kB of flash space are free, %d kB are needed): %s", su.FreeKB, swapSpace, swapWpad(su, full))
		if su.FreeKB < swapSpace {
			fix = fmt.Sprintf("Free some flash space first. A swap for %s needs %d kB and %d kB are free. Without that room the AP can end up without hostapd", full, swapSpace, su.FreeKB)
		}
		d.warn("hostapd", text, fix)
	case len(missing) > 0:
		d.warn("hostapd", "It has no "+strings.Join(missing, ", "), "Install a full wpad, for example wpad-mbedtls (README, Requirements)")
	default:
		d.ok("hostapd", "Full build: 802.11k, 802.11v, 802.11r, WPA-Enterprise")
	}
	if len(f.CCMP) == 0 {
		text := "It does not list the radio ciphers. Only WPA-Enterprise uses the list"
		if su.APK { // opkg cannot install iw-full next to iw
			text += ", and the optional package iw-full has it"
		}
		d.info("iw", text)
	}
}

func install(su openwrt.Setup, pkg string) string {
	if su.APK {
		return "apk update && apk add " + pkg
	}
	return "opkg update && opkg install " + pkg
}

// swapSpace is the free flash space, in kB, that the swap of a basic wpad needs.
// Measured on x86/64 with OpenWrt 25.12.6, the largest of three releases: The
// full package takes 1900 kB and the basic one 1112 kB. Removing the basic one
// frees nothing when it is part of the image, and removing a full one that was
// cut off may free nothing either.
const swapSpace = 3072

const startWpad = " && /etc/init.d/wpad enable && /etc/init.d/wpad start"

// swapWpad replaces the basic wpad: Nothing is removed without fresh package
// lists, and the basic one comes back when the full one cannot be installed.
// The full one is removed first then: A failed apk add leaves it in
// /etc/apk/world, where it conflicts. opkg reports success for a binary that a
// full flash cut off, so hostapd has to run (hostapd -v prints its version and
// exits with 1). Removing the basic one stops the wpad service. install.sh, the
// package's postinst and docs/packaging.md have the same text (TestSwapText).
// Without room for both packages the way back can fail too, so it does not start.
func swapWpad(su openwrt.Setup, full string) string {
	var swap string
	if su.APK {
		swap = fmt.Sprintf("apk update && { apk del %[1]s && apk add %[2]s || { apk del %[2]s; apk add %[1]s; }; }", su.BasicWpad, full)
	} else {
		swap = fmt.Sprintf("opkg update && { opkg remove %[1]s && opkg install %[2]s && hostapd -v 2>&1 | grep -q 'hostapd v' || { opkg remove %[2]s; opkg install %[1]s; }; }", su.BasicWpad, full)
	}
	// /%/ and $(NF-2), as df puts a long device name on a line of its own
	return fmt.Sprintf("if { df -k /overlay 2>/dev/null || df -k /; } | awk '/%%/ { f = $(NF-2) } END { exit (f+0 < %[1]d) }'; then %[2]s; else echo 'Not started: The swap needs %[1]d kB of free flash space'; false; fi",
		swapSpace, swap+startWpad)
}

// reinstallWpad is for a hostapd that is installed and does not run.
func reinstallWpad(su openwrt.Setup) string {
	switch {
	case su.Wpad == "":
		return install(su, "wpad-mbedtls") + startWpad
	case su.APK:
		return fmt.Sprintf("apk update && apk del %[1]s && apk add %[1]s", su.Wpad) + startWpad
	}
	return fmt.Sprintf("opkg update && opkg remove %[1]s && opkg install %[1]s", su.Wpad) + startWpad
}

func (d *doctor) packages(cfg apConfig, su openwrt.Setup) {
	check := func(has bool, pkg, use string) {
		if has {
			d.ok(pkg, "Installed ("+use+")")
		} else {
			d.warn(pkg, "Not found. It is needed for "+use, install(su, pkg))
		}
	}
	check(su.HostapdCLI, "hostapd-utils", "blocking a client at once and MAC filter changes without a Wi-Fi restart")
	check(su.NFT, "nftables", "guest WLANs, and rate limits without tc")
	check(d.ap.GuestBridge(), "kmod-nft-bridge", "guest isolation")
	if cfg.ftRelay {
		check(su.Veth, "kmod-veth", "fast roaming with UniFi APs")
	}
}
