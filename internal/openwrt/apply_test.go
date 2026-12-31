// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

func TestUCIBatchQuoting(t *testing.T) {
	b, err := UCIBatch([]translate.Op{
		{Key: "wireless.ap0.dtim_period", Value: "1"},
		{Key: "wireless.ap0.key", Value: `it's "x"\y`, Secret: true},
		{Del: true, Key: "wireless.radio0.txpower"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "set wireless.ap0.dtim_period='1'\nset wireless.ap0.key=\"it's \\\"x\\\"\\\\y\"\ndelete wireless.radio0.txpower\n"
	if b != want {
		t.Fatalf("got:\n%s\nwant:\n%s", b, want)
	}
	if _, err := UCIBatch([]translate.Op{{Key: "k", Value: "a\nb"}}); err == nil {
		t.Fatal("newline accepted")
	}
}

func TestWifiStatusOK(t *testing.T) {
	ok, _ := wifiStatusOK([]byte(`{"radio0":{"up":true,"disabled":false,"interfaces":[{}]},"radio2":{"up":false,"disabled":true,"interfaces":[]}}`))
	if !ok {
		t.Fatal("healthy status rejected")
	}
	ok, why := wifiStatusOK([]byte(`{"radio0":{"up":false,"disabled":false,"interfaces":[{}]}}`))
	if ok || !strings.Contains(why, "radio0") {
		t.Fatalf("down radio accepted: %s", why)
	}
	// a disabled device: radios without networks
	if ok, why := wifiStatusOK([]byte(`{"radio0":{"up":false,"disabled":false,"interfaces":[]}}`)); !ok {
		t.Fatalf("radio without networks rejected: %s", why)
	}
}

func TestUCIBatchList(t *testing.T) {
	b, err := UCIBatch([]translate.Op{{Key: "system.ntp.server", List: []string{"a.pool", "b.pool"}}})
	if err != nil {
		t.Fatal(err)
	}
	if b != "delete system.ntp.server\nadd_list system.ntp.server='a.pool'\nadd_list system.ntp.server='b.pool'\n" {
		t.Fatalf("%q", b)
	}
}

func TestBeepWAV(t *testing.T) {
	w := beepWAV()
	if string(w[:4]) != "RIFF" || string(w[8:16]) != "WAVEfmt " || string(w[36:40]) != "data" {
		t.Fatalf("bad header % x", w[:44])
	}
	if got := int(w[4]) | int(w[5])<<8 | int(w[6])<<16 | int(w[7])<<24; got != len(w)-8 {
		t.Fatalf("RIFF size %d, file %d", got, len(w))
	}
}

func TestApplyScriptRollback(t *testing.T) {
	_, sc, err := applyScript([]translate.Op{{Key: "wireless.radio0.txpower", Value: "20"}}, 300*time.Second, "ID1")
	if err != nil {
		t.Fatal(err)
	}
	rb := sc[strings.Index(sc, "<<'RB'"):strings.Index(sc, "\nRB\n")]
	ok := strings.Index(rb, "if [ -f /var/run/unifi-openwrt/ok-ID1 ]; then")
	restore := strings.Index(rb, "cp -p /etc/config/wireless.pre-unifi-ID1 /etc/config/wireless")
	if ok < 0 || restore < ok || strings.Count(rb, "rm -f /etc/config/*.pre-unifi-ID1") != 2 {
		t.Fatalf("rollback script:\n%s", rb)
	}
	if strings.Contains(sc, "%!") {
		t.Fatalf("format error:\n%s", sc)
	}
	// the timer starts with or without setsid (BusyBox may lack the applet)
	if !strings.Contains(sc, "command -v setsid") || !strings.Contains(sc, `(trap "" HUP; exec sh /var/run/unifi-openwrt/rollback-ID1.sh) </dev/null >/dev/null 2>&1 &`) {
		t.Fatalf("rollback timer has no fallback without setsid:\n%s", sc)
	}
}

// With no scan interface, iw fails (ENODEV, exit 237); under set -e that
// must not end the apply before the Wi-Fi reload.
func TestApplyScriptNoScanIface(t *testing.T) {
	_, sc, err := applyScript([]translate.Op{{Key: "wireless.radio0.channel", Value: "36"}}, time.Minute, "ID3")
	if err != nil {
		t.Fatal(err)
	}
	var line string
	for _, l := range strings.Split(sc, "\n") {
		if strings.Contains(l, "iw dev "+ScanIface+" del") && strings.Contains(l, "wifi reload") {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("no reload line in:\n%s", sc)
	}
	out, err := exec.Command("sh", "-c", "set -e; iw() { return 237; }; wifi() { echo reloaded; }; "+line).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "reloaded" {
		t.Errorf("%q: %v %s", line, err, out)
	}
}

// A wpad built without WNM still holds strings like "bss_transition_request";
// only a config key of its own means hostapd takes bss_transition.
func TestFeatureScript11v(t *testing.T) {
	for body, want := range map[string]bool{
		"#!/bin/sh\nexit 1\n# bss_transition_request\n": false,
		"#!/bin/sh\nexit 1\nbss_transition\n":           true,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "hostapd"), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		c := exec.Command("sh", "-c", featureScript)
		c.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
		out, err := c.Output()
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(out), "11v"); got != want {
			t.Errorf("%q: 11v = %v, want %v", body, got, want)
		}
	}
}

func TestApplyScriptSyntax(t *testing.T) {
	_, sc, err := applyScript([]translate.Op{{Key: "wireless.radio0.txpower", Value: "20"}, {Key: "network.lan.proto", Value: "dhcp"}, {Key: "system.@system[0].timezone", Value: "EST5EDT,M3.2.0,M11.1.0"}}, time.Minute, "ID2")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{sc, sc[strings.Index(sc, "<<'RB'\n")+7 : strings.Index(sc, "\nRB\n")], rollbackNowScript("ID2", false), rollbackNowScript("ID2", true)} {
		c := exec.Command("sh", "-n")
		c.Stdin = strings.NewReader(s)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("sh -n: %v %s\n%s", err, out, s)
		}
	}
}

func TestApplyScriptNetworkReloadsWifiAfterNetifd(t *testing.T) {
	// Network-only change (e.g. br-lan -> br-lan.1 vlan_filtering transition):
	// wifi reload must run inside the detached subshell after /etc/init.d/network reload
	// settles so default-network AP interfaces re-attach to br-lan.
	_, scNet, err := applyScript([]translate.Op{
		{Key: "network.d.vlan_filtering", Value: "1"},
		{Key: "network.lan.device", Value: "br-lan.1"},
	}, time.Minute, "NET1")
	if err != nil {
		t.Fatal(err)
	}
	rbNet := scNet[strings.Index(scNet, "<<'RB'\n")+7 : strings.Index(scNet, "\nRB\n")]
	mainNet := scNet[strings.Index(scNet, "\nRB\n"):]
	wantMain := `(trap "" HUP; set +e; sleep 1; /etc/init.d/network reload; sleep 3; ` + wifiReload + `) </dev/null >/dev/null 2>&1 &`
	wantRB := `(trap "" HUP; set +e; sleep 1; /etc/init.d/network reload; sleep 3; iw dev ` + ScanIface + ` del 2>/dev/null || true; wifi) </dev/null >/dev/null 2>&1 &`
	if !strings.Contains(mainNet, wantMain) {
		t.Fatalf("network-only apply script missing post-network wifi reload:\n%s", mainNet)
	}
	if !strings.Contains(rbNet, wantRB) {
		t.Fatalf("network-only rollback script missing post-network wifi restart:\n%s", rbNet)
	}

	// Both wireless and network changed: must NOT run wifi reload before network reload.
	_, scBoth, err := applyScript([]translate.Op{
		{Key: "wireless.ap0.ssid", Value: "home"},
		{Key: "network.lan.device", Value: "br-lan.1"},
	}, time.Minute, "NET2")
	if err != nil {
		t.Fatal(err)
	}
	mainBoth := scBoth[strings.Index(scBoth, "\nRB\n"):]
	rbBoth := scBoth[strings.Index(scBoth, "<<'RB'\n")+7 : strings.Index(scBoth, "\nRB\n")]
	if strings.Count(mainBoth, "wifi reload") != 1 || strings.Index(mainBoth, "wifi reload") < strings.Index(mainBoth, "/etc/init.d/network reload") {
		t.Fatalf("wireless+network apply must run single wifi reload after network reload:\n%s", mainBoth)
	}
	if strings.Count(rbBoth, "; wifi)") != 1 || strings.Index(rbBoth, "; wifi)") < strings.Index(rbBoth, "/etc/init.d/network reload") {
		t.Fatalf("wireless+network rollback must run wifi after network reload:\n%s", rbBoth)
	}

	// Plain network-only change (e.g. IP address or DNS): must NOT reload Wi-Fi.
	_, scPlainNet, err := applyScript([]translate.Op{
		{Key: "network.lan.ipaddr", Value: "192.0.2.20"},
		{Key: "network.lan.dns", List: []string{"192.0.2.1"}},
	}, time.Minute, "NET0")
	if err != nil {
		t.Fatal(err)
	}
	mainPlainNet := scPlainNet[strings.Index(scPlainNet, "\nRB\n"):]
	rbPlainNet := scPlainNet[strings.Index(scPlainNet, "<<'RB'\n")+7 : strings.Index(scPlainNet, "\nRB\n")]
	if strings.Contains(mainPlainNet, "wifi") || strings.Contains(rbPlainNet, "wifi") {
		t.Fatalf("plain network IP/DNS change must not reload Wi-Fi:\n%s", scPlainNet)
	}
	if !strings.Contains(mainPlainNet, "(sleep 1; /etc/init.d/network reload) </dev/null >/dev/null 2>&1 &") {
		t.Fatalf("plain network IP/DNS change missing detached network reload:\n%s", mainPlainNet)
	}

	// RollbackNow must also wait for network reload before restarting wifi when network was backed up.
	rbNow := rollbackNowScript("NET3", false)
	if !strings.Contains(rbNow, `(trap "" HUP; set +e; sleep 1; /etc/init.d/network reload; sleep 3; wifi) </dev/null >/dev/null 2>&1 &`) {
		t.Fatalf("RollbackNow missing post-network wifi restart:\n%s", rbNow)
	}
}

// A live plan gets today's script with only the Wi-Fi reload swapped for
// liveBlock; the rollback still restores and reloads.
func TestLiveApplyScript(t *testing.T) {
	ops := []translate.Op{{Key: "wireless.s1.maclist", List: []string{"02:00:00:00:00:01"}}}
	changed := []translate.ACL{{Section: "s1", Policy: "deny", MACs: []string{"02:00:00:00:00:01"}}}
	keep := []string{"02:00:00:00:00:02"}
	_, normal, err := applyScript(ops, time.Minute, "ID4")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(normal, wifiReload+"\n") != 1 {
		t.Fatalf("not one Wi-Fi reload in:\n%s", normal)
	}
	_, live, err := liveApplyScript(ops, changed, keep, time.Minute, "ID4")
	if err != nil {
		t.Fatal(err)
	}
	block, err := liveBlock(changed, keep, "/var/run", wifiReload)
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(normal, wifiReload+"\n", block, 1); live != want {
		t.Errorf("live script is not the normal one with the reload swapped:\n%s", live)
	}
	rb := live[strings.Index(live, "<<'RB'"):strings.Index(live, "\nRB\n")]
	if !strings.Contains(rb, "cp -p /etc/config/wireless.pre-unifi-ID4 /etc/config/wireless") || !strings.Contains(rb, "|| true; wifi\n") {
		t.Errorf("rollback no longer restores and reloads:\n%s", rb)
	}
	for _, s := range []string{live, rb[len("<<'RB'\n"):]} {
		c := exec.Command("sh", "-n")
		c.Stdin = strings.NewReader(s)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("sh -n: %v %s\n%s", err, out, s)
		}
	}
}

// wifiProbe output: the radio is "up" for netifd in every case, what differs
// is hostapd's state of the BSSes.
func TestWifiHealthBSS(t *testing.T) {
	status := `{"radio0":{"up":true,"disabled":false,"interfaces":[{"ifname":"phy0-ap0","config":{"mode":"ap"}},{"ifname":"phy0-sta0","config":{"mode":"sta"}}]},` +
		`"radio1":{"up":true,"disabled":false,"interfaces":[{"ifname":"phy1-ap0","config":{"mode":"ap"}}]}}`
	iw := "phy#1\n\tInterface phy1-ap0\n\t\ttype AP\n\t\tchannel 36 (5180 MHz), width: 80 MHz, center1: 5210 MHz\n" +
		"phy#0\n\tInterface phy0-sta0\n\t\ttype managed\n\tInterface phy0-ap0\n\t\ttype AP\n\t\tchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz\n"
	noChan := "phy#1\n\tInterface phy1-ap0\n\t\ttype AP\n\t\ttxpower 20.00 dBm\nphy#0\n\tInterface phy0-ap0\n\t\ttype AP\n\t\tchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz\n"
	probe := func(status, hostapd, iw string) []byte {
		return []byte(status + "\n=== hostapd\n" + hostapd + "=== iw\n" + iw)
	}
	for _, c := range []struct {
		name         string
		out          []byte
		ok, starting bool
		why          string
	}{
		{"all on the air", probe(status, "hostapd.phy0-ap0 ENABLED\nhostapd.phy1-ap0 ENABLED\n", iw), true, false, "2 radios ok"},
		{"radar check", probe(status, "hostapd.phy0-ap0 ENABLED\nhostapd.phy1-ap0 DFS\n", noChan), true, false, "2 radios ok"},
		{"channel selection running", probe(status, "hostapd.phy0-ap0 ENABLED\nhostapd.phy1-ap0 ACS\n", noChan), false, true, "phy1-ap0 (ACS)"},
		{"channel selection failed", probe(status, "hostapd.phy0-ap0 ENABLED\nhostapd.phy1-ap0 DISABLED\n", noChan), false, false, "phy1-ap0 (DISABLED)"},
		{"hostapd gone, no channel", probe(status, "hostapd.phy0-ap0 ENABLED\n", noChan), false, false, "phy1-ap0 (no channel)"},
		{"no hostapd objects, on a channel", probe(status, "", iw), true, false, "2 radios ok"},
		{"no state from hostapd, on a channel", probe(status, "hostapd.phy0-ap0 \nhostapd.phy1-ap0 \n", iw), true, false, "2 radios ok"},
		{"name not known yet", probe(strings.Replace(status, `"ifname":"phy1-ap0",`, "", 1), "hostapd.phy0-ap0 ENABLED\n", iw), false, true, "radio1"},
		{"broken wins over starting", probe(status, "hostapd.phy0-ap0 ACS\nhostapd.phy1-ap0 DISABLED\n", noChan), false, false, "phy1-ap0 (DISABLED)"},
		{"radio down", probe(strings.Replace(status, `"radio1":{"up":true`, `"radio1":{"up":false`, 1), "hostapd.phy0-ap0 ENABLED\n", iw), false, false, "radios not up: [radio1]"},
	} {
		ok, starting, why := wifiHealth(c.out)
		if ok != c.ok || starting != c.starting || !strings.Contains(why, c.why) {
			t.Errorf("%s: ok=%v starting=%v why=%q, want ok=%v starting=%v why with %q", c.name, ok, starting, why, c.ok, c.starting, c.why)
		}
		wantDFSOnly := strings.HasPrefix(c.why, "WLANs waiting on DFS:")
		if WifiWaitDFSOnly(why) != wantDFSOnly {
			t.Errorf("%s: WifiWaitDFSOnly(%q) = %v, want %v", c.name, why, WifiWaitDFSOnly(why), wantDFSOnly)
		}
	}
}

func TestWifiHealthMultiBSSDfsAcs(t *testing.T) {
	status := `{"radio0":{"up":true,"disabled":false,"interfaces":[` +
		`{"ifname":"phy0-ap0","config":{"mode":"ap"}},` +
		`{"ifname":"phy0-ap1","config":{"mode":"ap"}}]},` +
		`"radio1":{"up":true,"disabled":false,"interfaces":[` +
		`{"ifname":"phy1-ap0","config":{"mode":"ap"}},` +
		`{"ifname":"phy1-ap1","config":{"mode":"ap"}},` +
		`{"ifname":"phy1-ap2","config":{"mode":"ap"}}]}}`
	iwRadio0Up := "phy#0\n\tInterface phy0-ap0\n\t\ttype AP\n\t\tchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz\n" +
		"\tInterface phy0-ap1\n\t\ttype AP\n\t\tchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz\n" +
		"phy#1\n\tInterface phy1-ap0\n\t\ttype AP\n\t\ttxpower 20.00 dBm\n"
	probe := func(hostapd, iw string) []byte {
		return []byte(status + "\n=== hostapd\n" + hostapd + "=== iw\n" + iw)
	}
	for _, c := range []struct {
		name         string
		out          []byte
		ok, starting bool
		why          string
	}{
		{
			name:     "primary in DFS with unstarted sibling BSSes waits for CAC",
			out:      probe("hostapd.phy0-ap0 ENABLED\nhostapd.phy0-ap1 ENABLED\nhostapd.phy1-ap0 DFS\n", iwRadio0Up),
			ok:       false,
			starting: true,
			why:      "WLANs waiting on DFS: [phy1-ap1 (waiting on DFS) phy1-ap2 (waiting on DFS)]",
		},
		{
			name:     "ACS on radio0 with DFS sibling wait on radio1 is not DFS-only",
			out:      probe("hostapd.phy0-ap0 ACS\nhostapd.phy1-ap0 DFS\n", ""),
			ok:       false,
			starting: true,
			why:      "WLANs still starting: [phy0-ap0 (ACS) phy0-ap1 (waiting on ACS) phy1-ap1 (waiting on DFS) phy1-ap2 (waiting on DFS)]",
		},
		{
			name:     "primary in ACS with unstarted sibling BSSes",
			out:      probe("hostapd.phy0-ap0 ENABLED\nhostapd.phy0-ap1 ENABLED\nhostapd.phy1-ap0 ACS\n", iwRadio0Up),
			ok:       false,
			starting: true,
			why:      "phy1-ap1 (waiting on ACS)",
		},
		{
			name:     "primary in HT_SCAN with unstarted sibling BSSes",
			out:      probe("hostapd.phy0-ap0 ENABLED\nhostapd.phy0-ap1 ENABLED\nhostapd.phy1-ap0 HT_SCAN\n", iwRadio0Up),
			ok:       false,
			starting: true,
			why:      "phy1-ap1 (waiting on HT_SCAN)",
		},
		{
			name:     "primary in COUNTRY_UPDATE with unstarted sibling BSSes",
			out:      probe("hostapd.phy0-ap0 ENABLED\nhostapd.phy0-ap1 ENABLED\nhostapd.phy1-ap0 COUNTRY_UPDATE\n", iwRadio0Up),
			ok:       false,
			starting: true,
			why:      "phy1-ap1 (waiting on COUNTRY_UPDATE)",
		},
		{
			name:     "primary ENABLED with missing sibling BSS still fails",
			out:      probe("hostapd.phy0-ap0 ENABLED\nhostapd.phy0-ap1 ENABLED\nhostapd.phy1-ap0 ENABLED\n", iwRadio0Up),
			ok:       false,
			starting: false,
			why:      "phy1-ap1 (no channel)",
		},
		{
			name:     "primary in DFS with sibling explicitly DISABLED still fails",
			out:      probe("hostapd.phy0-ap0 ENABLED\nhostapd.phy0-ap1 ENABLED\nhostapd.phy1-ap0 DFS\nhostapd.phy1-ap1 DISABLED\n", iwRadio0Up),
			ok:       false,
			starting: false,
			why:      "phy1-ap1 (DISABLED)",
		},
		{
			name:     "primary in ACS with sibling explicitly UNINITIALIZED still fails",
			out:      probe("hostapd.phy0-ap0 ENABLED\nhostapd.phy0-ap1 ENABLED\nhostapd.phy1-ap0 ACS\nhostapd.phy1-ap1 UNINITIALIZED\n", iwRadio0Up),
			ok:       false,
			starting: false,
			why:      "phy1-ap1 (UNINITIALIZED)",
		},
		{
			name:     "DFS on radio1 does not mask broken sibling on radio0",
			out:      probe("hostapd.phy0-ap0 ENABLED\nhostapd.phy1-ap0 DFS\n", "phy#0\n\tInterface phy0-ap0\n\t\ttype AP\n\t\tchannel 6 (2437 MHz)\n"),
			ok:       false,
			starting: false,
			why:      "phy0-ap1 (no channel)",
		},
	} {
		ok, starting, why := wifiHealth(c.out)
		if ok != c.ok || starting != c.starting || !strings.Contains(why, c.why) {
			t.Errorf("%s: ok=%v starting=%v why=%q, want ok=%v starting=%v why with %q", c.name, ok, starting, why, c.ok, c.starting, c.why)
		}
	}
}

func TestWifiProbeHostapdCLIFallback(t *testing.T) {
	// Verify POSIX syntax of wifiProbe.
	chk := exec.Command("sh", "-n")
	chk.Stdin = strings.NewReader(wifiProbe)
	if out, err := chk.CombinedOutput(); err != nil {
		t.Fatalf("wifiProbe sh -n failed: %v\n%s", err, out)
	}

	ctrlDir, err := os.MkdirTemp("", "uow-hpcli-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(ctrlDir)

	// Create real UNIX sockets (matching `[ -S "$s" ]`) for global + 3 BSSes.
	for _, name := range []string{"global", "phy0-ap0", "phy1-ap0", "phy1-ap1"} {
		ln, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(ctrlDir, name), Net: "unixgram"})
		if err != nil {
			t.Fatalf("listen %s: %v", name, err)
		}
		defer ln.Close()
	}

	binDir := t.TempDir()
	callsFile := filepath.Join(t.TempDir(), "cli.calls")
	statusJSON := `{"radio0":{"up":true,"disabled":false,"interfaces":[{"ifname":"phy0-ap0","config":{"mode":"ap"}}]},` +
		`"radio1":{"up":true,"disabled":false,"interfaces":[{"ifname":"phy1-ap0","config":{"mode":"ap"}},{"ifname":"phy1-ap1","config":{"mode":"ap"}}]}}`

	writeStub := func(name, body string) {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeStub("ubus", `case "$1 $2" in
  "call network.wireless") printf '%s\n' "$STUB_WIRELESS_STATUS" ;;
  "list hostapd.*") printf '%s\n' "$STUB_UBUS_LIST" ;;
  "call hostapd."*) printf '%s\n' "ENABLED" ;;
esac`)
	writeStub("jsonfilter", `cat`)
	writeStub("iw", `printf 'phy#0\n\tInterface phy0-ap0\n\t\ttype AP\n\t\tchannel 6 (2437 MHz)\nphy#1\n\tInterface phy1-ap0\n\t\ttype AP\n\t\tchannel 52 (5260 MHz)\n'`)
	writeStub("hostapd_cli", `printf '%s\n' "$*" >> "$STUB_CLI_CALLS"
printf 'state=%s\ncac_time_seconds=60\nchannel=52\n' "$STUB_CLI_STATE"`)

	script := strings.ReplaceAll(wifiProbe, "/var/run/hostapd", ctrlDir)

	runProbe := func(ubusList, cliState string) ([]byte, string) {
		_ = os.Remove(callsFile)
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = append(os.Environ(),
			"PATH="+binDir+":"+os.Getenv("PATH"),
			"STUB_WIRELESS_STATUS="+statusJSON,
			"STUB_UBUS_LIST="+ubusList,
			"STUB_CLI_STATE="+cliState,
			"STUB_CLI_CALLS="+callsFile,
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("wifiProbe failed: %v\n%s", err, out)
		}
		calls, _ := os.ReadFile(callsFile)
		return out, string(calls)
	}

	// 1. OpenWrt 25.12 DFS CAC: ubus omits all phy1-* objects; hostapd_cli reports DFS.
	outDFS, callsDFS := runProbe("hostapd.phy0-ap0", "DFS")
	ok, starting, why := wifiHealth(outDFS)
	if !ok || starting {
		t.Fatalf("DFS via hostapd_cli fallback: got ok=%v starting=%v why=%q, want ok=true starting=false", ok, starting, why)
	}
	if strings.Contains(callsDFS, "global") || strings.Contains(callsDFS, "phy0-ap0") {
		t.Fatalf("hostapd_cli must skip global and already-seen ubus interfaces, calls:\n%s", callsDFS)
	}
	if !strings.Contains(callsDFS, "-i phy1-ap0 status") || !strings.Contains(callsDFS, "-i phy1-ap1 status") {
		t.Fatalf("expected hostapd_cli queries for missing phy1-* sockets, calls:\n%s", callsDFS)
	}

	// 2. OpenWrt 25.12 ACS: ubus omits all phy1-* objects; hostapd_cli reports ACS.
	outACS, _ := runProbe("hostapd.phy0-ap0", "ACS")
	ok, starting, why = wifiHealth(outACS)
	if ok || !starting || !strings.Contains(why, "ACS") {
		t.Fatalf("ACS via hostapd_cli fallback: got ok=%v starting=%v why=%q, want ok=false starting=true", ok, starting, why)
	}

	// 3. Steady state: ubus already answers for every BSS -> zero hostapd_cli invocations.
	outSteady, callsSteady := runProbe("hostapd.phy0-ap0\nhostapd.phy1-ap0\nhostapd.phy1-ap1", "ENABLED")
	ok, starting, why = wifiHealth(outSteady)
	if !ok || starting {
		t.Fatalf("steady state: got ok=%v starting=%v why=%q, want ok=true starting=false", ok, starting, why)
	}
	if strings.TrimSpace(callsSteady) != "" {
		t.Fatalf("expected zero hostapd_cli calls during steady state, got:\n%s", callsSteady)
	}
}

func TestHostapdCtrlStateUnixgramAndFallback(t *testing.T) {
	// Keep ctrlDir path short so unixgram sun_path stays well under 108 bytes.
	ctrlDir, err := os.MkdirTemp("", "uow-ug-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(ctrlDir)

	type clientMeta struct {
		mode os.FileMode
		path string
	}
	metaCh := make(chan clientMeta, 16)
	startFakeSock := func(name, reply string) func() {
		sockPath := filepath.Join(ctrlDir, name)
		pc, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sockPath, Net: "unixgram"})
		if err != nil {
			t.Fatalf("listen %s: %v", name, err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 256)
			for {
				n, addr, err := pc.ReadFromUnix(buf)
				if err != nil {
					return
				}
				if string(buf[:n]) == "STATUS" {
					if fi, err := os.Stat(addr.Name); err == nil {
						select {
						case metaCh <- clientMeta{mode: fi.Mode().Perm(), path: addr.Name}:
						default:
						}
					}
					_, _ = pc.WriteToUnix([]byte(reply), addr)
				}
			}
		}()
		return func() {
			_ = pc.Close()
			<-done
		}
	}

	stopDFS0 := startFakeSock("phy1-ap0", "state=DFS\ncac_time_seconds=60\ncac_time_left_seconds=58\nchannel=52\n")
	defer stopDFS0()
	stopACS0 := startFakeSock("phy1-acs0", "state=ACS\nchannel=0\n")
	defer stopACS0()
	stopDis := startFakeSock("phy1-dis", "state=DISABLED\n")
	defer stopDis()

	// Direct unit tests of hostapdCtrlState.
	if got := hostapdCtrlState(ctrlDir, "phy1-ap0"); got != "DFS" {
		t.Fatalf("hostapdCtrlState(phy1-ap0) = %q, want DFS", got)
	}
	meta := <-metaCh
	if meta.mode != 0o660 {
		t.Fatalf("client socket mode = %#o, want 0660 (required for ujail hostapd replies)", meta.mode)
	}
	if _, err := os.Stat(meta.path); !os.IsNotExist(err) {
		t.Fatalf("ephemeral client socket %q was not cleaned up (err=%v)", meta.path, err)
	}
	if got := hostapdCtrlState(ctrlDir, "phy1-acs0"); got != "ACS" {
		t.Fatalf("hostapdCtrlState(phy1-acs0) = %q, want ACS", got)
	}
	if got := hostapdCtrlState(ctrlDir, "phy1-dis"); got != "DISABLED" {
		t.Fatalf("hostapdCtrlState(phy1-dis) = %q, want DISABLED", got)
	}
	if got := hostapdCtrlState(ctrlDir, "nonexistent"); got != "" {
		t.Fatalf("hostapdCtrlState(nonexistent) = %q, want empty", got)
	}
	for _, bad := range []string{"", "global", ".", "..", "../phy1-ap0", "a/b"} {
		if got := hostapdCtrlState(ctrlDir, bad); got != "" {
			t.Fatalf("hostapdCtrlState(%q) = %q, want empty", bad, got)
		}
	}

	// Exact OpenWrt 25.12 4-BSS DFS CAC scenario:
	// ubus omits ALL phy1-* objects, iw dev lists ONLY phy1-ap0 on ch 52 (no phy1-ap1..ap3).
	status4BSS := `{"radio0":{"up":true,"disabled":false,"interfaces":[{"ifname":"phy0-ap0","config":{"mode":"ap"}}]},` +
		`"radio1":{"up":true,"disabled":false,"interfaces":[` +
		`{"ifname":"phy1-ap0","config":{"mode":"ap"}},` +
		`{"ifname":"phy1-ap1","config":{"mode":"ap"}},` +
		`{"ifname":"phy1-ap2","config":{"mode":"ap"}},` +
		`{"ifname":"phy1-ap3","config":{"mode":"ap"}}]}}`
	iw4BSS := "phy#0\n\tInterface phy0-ap0\n\t\ttype AP\n\t\tchannel 6 (2437 MHz)\n" +
		"phy#1\n\tInterface phy1-ap0\n\t\ttype AP\n\t\tchannel 52 (5260 MHz)\n"
	probeNoUbus := []byte(status4BSS + "\n=== hostapd\nhostapd.phy0-ap0 ENABLED\n=== iw\n" + iw4BSS)

	// Without fallback, reproduces the exact OpenWrt 25.12 false failure.
	if ok, starting, why := wifiHealthWithFallback(probeNoUbus, nil); ok || starting || !strings.Contains(why, "phy1-ap1 (no channel)") {
		t.Fatalf("expected failure without socket fallback, got ok=%v starting=%v why=%q", ok, starting, why)
	}

	// With unixgram socket fallback when only phy1-ap0 has a socket: siblings wait on DFS
	// (so the retry loop rides out a 60s CAC and judges them instead of confirming immediately).
	ok, starting, why := wifiHealthWithFallback(probeNoUbus, func(ifname string) string {
		return hostapdCtrlState(ctrlDir, ifname)
	})
	if ok || !starting || !WifiWaitDFSOnly(why) {
		t.Fatalf("expected DFS-only wait when sibling sockets absent, got ok=%v starting=%v why=%q", ok, starting, why)
	}
	// When every BSS socket on the radio reports DFS (OpenWrt 25.12 control sockets),
	// each BSS has an explicit DFS state.
	stopDFS1 := startFakeSock("phy1-ap1", "state=DFS\ncac_time_seconds=60\nchannel=52\n")
	defer stopDFS1()
	stopDFS2 := startFakeSock("phy1-ap2", "state=DFS\ncac_time_seconds=60\nchannel=52\n")
	defer stopDFS2()
	stopDFS3 := startFakeSock("phy1-ap3", "state=DFS\ncac_time_seconds=60\nchannel=52\n")
	defer stopDFS3()
	ok, starting, why = wifiHealthWithFallback(probeNoUbus, func(ifname string) string {
		return hostapdCtrlState(ctrlDir, ifname)
	})
	if !ok || starting {
		t.Fatalf("expected DFS healthy when all BSS sockets report DFS, got ok=%v starting=%v why=%q", ok, starting, why)
	}

	// With unixgram socket fallback reporting ACS on primary BSS -> starting=true:
	statusACS := strings.Replace(status4BSS, "phy1-ap0", "phy1-acs0", 1)
	probeACS := []byte(statusACS + "\n=== hostapd\nhostapd.phy0-ap0 ENABLED\n=== iw\nphy#0\n\tInterface phy0-ap0\n\t\ttype AP\n\t\tchannel 6 (2437 MHz)\n")
	ok, starting, why = wifiHealthWithFallback(probeACS, func(ifname string) string {
		return hostapdCtrlState(ctrlDir, ifname)
	})
	if ok || !starting || !strings.Contains(why, "ACS") {
		t.Fatalf("expected ACS starting via unixgram fallback, got ok=%v starting=%v why=%q", ok, starting, why)
	}

	// Broken sibling socket explicitly reporting DISABLED still fails even while primary is DFS:
	statusBroken := strings.Replace(status4BSS, "phy1-ap1", "phy1-dis", 1)
	probeBroken := []byte(statusBroken + "\n=== hostapd\nhostapd.phy0-ap0 ENABLED\n=== iw\n" + iw4BSS)
	ok, starting, why = wifiHealthWithFallback(probeBroken, func(ifname string) string {
		return hostapdCtrlState(ctrlDir, ifname)
	})
	if ok || starting || !strings.Contains(why, "phy1-dis (DISABLED)") {
		t.Fatalf("expected DISABLED sibling to fail even during DFS, got ok=%v starting=%v why=%q", ok, starting, why)
	}
}

func TestAPVLANProbe(t *testing.T) {
	c := exec.Command("sh", "-c", `iw() { printf '%s\n' 'Wiphy phy0' ' * AP' ' * AP/VLAN-other' ' Supported Ciphers:' ' * CCMP-128 (00-0f-ac:4)' 'Wiphy wl1' ' * CMAC (00-0f-ac:6)' ' * AP/VLAN' 'Wiphy phy2' ' * managed'; }
`+apVLANProbe)
	if out, err := c.CombinedOutput(); err != nil || string(out) != "ciphers:phy0\nccmp:phy0\ncmac:wl1\nap-vlan:wl1\n" {
		t.Fatalf("%s %v", out, err)
	}
}

// Nothing the daemon writes and then runs or trusts as root may sit in
// /tmp: A local user could put a file of that name there first. The check
// reads the package's own source, so that a new script is covered too.
func TestNoSharedTempFiles(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for n, l := range strings.Split(string(b), "\n") {
			l = strings.ReplaceAll(l, "/tmp/resolv.conf.d/", "") // read only, written by netifd
			l = strings.ReplaceAll(l, "/tmp/unifi-portal", "")   // an older version's directory: named and removed, never written
			if c := strings.TrimSpace(l); strings.HasPrefix(c, "//") || strings.HasPrefix(c, "#") {
				continue
			}
			if strings.Contains(l, "/tmp/") {
				t.Errorf("%s:%d uses /tmp: %s", f, n+1, strings.TrimSpace(l))
			}
		}
	}
	_, sc, err := applyScript([]translate.Op{{Key: "wireless.ap0.ssid", Value: "x"}}, 5*time.Minute, "ID1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sc, "set -e\n"+runDirScript+"\n") {
		t.Error("the apply script does not make the runtime directory first")
	}
}

func TestFeaturesFailedCollect(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	cl := NewClient(Target{Addr: "local"})
	f := cl.Features()
	if !f.EnterpriseUnknown {
		t.Fatal("missing ubus should leave Enterprise support unknown")
	}
	if !strings.Contains(f.ProbeError, "collecting radio features: ") {
		t.Errorf("lost the cause: %q", f.ProbeError)
	}
}

func TestProbeError(t *testing.T) {
	a, b := errors.New("exit status 1: one\ntwo"), errors.New("no answer")
	for want, got := range map[string]string{
		"": probeError(nil, nil),
		"reading hostapd features: exit status 1: one two":                                       probeError(a, nil),
		"collecting radio features: no answer":                                                   probeError(nil, b),
		"reading hostapd features: exit status 1: one two, collecting radio features: no answer": probeError(a, b),
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestPartialFeatures(t *testing.T) {
	f := radioFeatures([]byte("11k radius"), nil, false)
	if !f.EnterpriseUnknown || !f.K || f.APVLAN != nil {
		t.Fatal("lost hostapd features after failed collection")
	}
	snap := &Snapshot{Radios: []Radio{{Phy: "phy0", Band: "ng"}}}
	f = radioFeatures([]byte("radius"), snap, true)
	if !f.EnterpriseUnknown || f.RADIUS || f.APVLAN != nil || len(f.Phys) != 1 {
		t.Fatal("used incomplete script output or lost radio mapping")
	}
	if radioFeatures(nil, snap, false).EnterpriseUnknown {
		t.Fatal("successful probe without RADIUS is conclusive")
	}
}

func TestRadioCipherList(t *testing.T) {
	snap := &Snapshot{Radios: []Radio{{Phy: "phy0"}, {Phy: "phy1"}, {Phy: "phy2"}}}
	f := radioFeatures([]byte("ciphers:phy1 ccmp:phy1 ciphers:phy2"), snap, false)
	if _, ok := f.CCMP["wifi0"]; ok {
		t.Error("stock iw omitted the cipher list")
	}
	if !f.CCMP["wifi1"] || f.CMAC["wifi1"] {
		t.Error("expected only CCMP on phy1")
	}
	if v, ok := f.CCMP["wifi2"]; !ok || v {
		t.Error("reported list without CCMP")
	}
}

func TestFTEAPProbe(t *testing.T) {
	for _, s := range []string{"11r radius eap256", "11r radius eap256 ft-eap"} {
		f := radioFeatures([]byte(s), &Snapshot{}, false)
		if f.FTEAP != strings.Contains(s, "ft-eap") {
			t.Errorf("FT-EAP from %q", s)
		}
		if radioFeatures([]byte(s), &Snapshot{}, true).FTEAP {
			t.Error("used a partial probe")
		}
	}
}

func TestFeatureScriptFTEAP(t *testing.T) {
	for _, tc := range []struct {
		binary, loader string
		shell          bool
		want           bool
	}{
		{"WPA-EAP FT-EAP", "'FT-EAP'", false, true},
		{"FT-EAP ", `"FT-EAP"`, false, true},
		{"FT-EAP-SHA384", "'FT-EAP'", false, false},
		{"FT-EAP", "'FT-EAP-SHA384'", false, false},
		{"FT-EAP", `append wpa_key_mgmt "FT-EAP"`, true, true},
		{"FT-EAP", `append wpa_key_mgmt "FT-EAP-SHA384"`, true, false},
	} {
		dir := t.TempDir()
		files := map[string]string{"hostapd": "#!/bin/sh\nexit 1\n" + tc.binary + "\n", "iface.uc": tc.loader}
		if tc.shell {
			if err := os.Mkdir(filepath.Join(dir, "wireless"), 0755); err != nil {
				t.Fatal(err)
			}
			files["wireless/mac80211.sh"] = ". /lib/netifd/hostapd.sh"
			files["hostapd.sh"] = tc.loader
			files["iface.uc"] = "'FT-EAP'"
		}
		for name, body := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		script := strings.ReplaceAll(featureScript, "/lib/netifd/", dir+"/")
		script = strings.ReplaceAll(script, "/usr/share/ucode/wifi/", dir+"/")
		c := exec.Command("sh", "-c", script)
		c.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
		out, err := c.Output()
		if err != nil || radioFeatures(out, nil, false).FTEAP != tc.want {
			t.Errorf("%+v: %q, %v", tc, out, err)
		}
	}
}
