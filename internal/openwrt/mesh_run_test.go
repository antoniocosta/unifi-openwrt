// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// meshAP runs the watcher (meshScript) against stand-ins for the AP's
// commands. The files in its state directory are the world around it:
//
//	gw      the gateway is up
//	icmp    ... and answers a ping
//	cable   the cable leads to the gateway's network
//	parent  a parent AP of that network is in range
//	cfg     the wireless uplink is in the config
//	br.*    the bridge members
//	loops   one x per second with the cable and the uplink bridged to one network
type meshAP struct {
	t   *testing.T
	dir string
}

func startMeshAP(t *testing.T, state ...string) *meshAP {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX system")
	}
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	a := &meshAP{t, t.TempDir()}
	for _, d := range []string{"bin", "s", "net/lan1", "net/mesh0"} {
		if err := os.MkdirAll(filepath.Join(a.dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const linked = `[ -f $S/cfg ] && [ -f $S/parent ]`
	for name, body := range map[string]string{
		"ubus": `exit 0`,
		// netifd lists the configured members, in the bridge or not
		"jsonfilter": `case "$*" in *bridge-members*) echo lan1;; *) [ -f $S/cfg ] && echo mesh0;; esac; exit 0`,
		"uci": `case "$*" in
*get*) [ -f $S/cfg ] && echo wifi-iface;;
*delete*) rm -f $S/cfg;;
batch) cat > /dev/null; : > $S/cfg; echo x >> $S/joins;;
esac
exit 0`,
		"wifi": `if [ -f $S/cfg ]; then : > $S/br.mesh0; else rm -f $S/br.mesh0; fi`,
		"ip": `case "$*" in
"route show default") echo "default via 192.0.2.1 dev br-lan";;
*nomaster) rm -f $S/br.$3;;
*"master br-lan") : > $S/br.$3;;
esac`,
		"iw":     linked + ` && echo "Connected to 02:00:00:00:00:01"`,
		"logger": `echo "$*" >> $S/log`,
		"ping": `[ -f $S/gw ] && [ -f $S/icmp ] || exit 1
[ -f $S/cable ] && [ -f $S/br.lan1 ] && exit 0
[ -f $S/br.mesh0 ] && ` + linked,
		"helper": `[ -f $S/cable ] || exit 1
[ -f $S/gw ] && exit 0
[ -f $S/br.mesh0 ] && ` + linked + ` && exit 3
exit 1`,
		"sleep": `[ -f $S/cable ] && [ -f $S/br.lan1 ] && [ -f $S/br.mesh0 ] && ` + linked + ` && echo x >> $S/loops
echo x >> $S/passes
exec ` + sleep + ` 0.003`,
	} {
		a.write("bin/"+name, "#!/bin/sh\n"+body+"\n")
	}
	a.write("net/lan1/carrier", "1\n")
	a.write("mesh.conf", "MESH_SSID=x\nMESH_PSK=x\nMESH_RADIO=radio1\nMESH_UOW="+a.dir+"/bin/helper\n")
	a.write("s/br.lan1", "")
	for _, f := range state {
		a.write("s/"+f, "")
	}
	script := strings.NewReplacer(
		"#!/bin/sh\n", "PATH="+a.dir+"/bin:$PATH; S="+a.dir+"/s; export S\n",
		"/etc/unifi-openwrt/mesh.conf", a.dir+"/mesh.conf",
		"/tmp/unifi-mesh.held", a.dir+"/held",
		"/sys/class/net", a.dir+"/net",
	).Replace(meshScript)
	a.write("mesh.sh", script)
	cmd := exec.Command("sh", filepath.Join(a.dir, "mesh.sh"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	return a
}

func (a *meshAP) write(name, body string) {
	a.t.Helper()
	if err := os.WriteFile(filepath.Join(a.dir, name), []byte(body), 0o755); err != nil {
		a.t.Fatal(err)
	}
}

func (a *meshAP) remove(name string) { os.Remove(filepath.Join(a.dir, "s", name)) }

func (a *meshAP) has(name string) bool {
	_, err := os.Stat(filepath.Join(a.dir, "s", name))
	return err == nil
}

func (a *meshAP) read(name string) string {
	b, _ := os.ReadFile(filepath.Join(a.dir, "s", name))
	return string(b)
}

func (a *meshAP) count(name string) int { return strings.Count(a.read(name), "x") }

func (a *meshAP) until(what string, ok func() bool) {
	a.t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if ok() {
			return
		}
	}
	a.t.Fatalf("never happened: %s\n%s", what, a.read("log"))
}

// seconds waits for n passes of the loop, which are a second each on an AP.
func (a *meshAP) seconds(n int) {
	a.t.Helper()
	end := a.count("passes") + n
	a.until("the loop turning", func() bool { return a.count("passes") >= end })
}

// The gateway goes down, the switch and the parent AP stay up: The cable and
// the wireless uplink lead to one network and must not both be in the bridge.
func TestMeshGatewayDownNoLoop(t *testing.T) {
	a := startMeshAP(t, "gw", "icmp", "cable", "parent")
	a.seconds(40)
	if a.has("joins") {
		t.Fatalf("joined with a gateway that answers:\n%s", a.read("log"))
	}
	a.remove("gw")
	a.until("a try over the mesh", func() bool { return a.count("joins") == 1 })
	a.until("the cable back and the uplink gone", func() bool { return a.has("br.lan1") && !a.has("cfg") })
	a.seconds(150) // 30 s to the first try, then 60, then 120
	if n := a.count("joins"); n < 2 || n > 3 {
		t.Errorf("%d tries: the wait must double", n)
	}
	a.write("s/gw", "")
	a.until("the cable alone again", func() bool { return a.has("br.lan1") && !a.has("cfg") && !a.has("br.mesh0") })
	if n := a.count("loops"); n > 0 {
		t.Errorf("a loop for %d s:\n%s", n, a.read("log"))
	}
}

// The gateway comes back while the cable is held out of the bridge and the
// uplink has not associated: The cable has to go back in.
func TestMeshGatewayBackWhileHeld(t *testing.T) {
	a := startMeshAP(t, "gw", "icmp", "cable")
	a.remove("gw")
	a.until("the cable held", func() bool { return a.has("cfg") && !a.has("br.lan1") })
	a.write("s/gw", "")
	a.until("the cable back in the bridge", func() bool { return a.has("br.lan1") && !a.has("cfg") })
}

// A cable to an empty VLAN: The uplink stays, and the cable's side is bridged.
func TestMeshCableElsewhere(t *testing.T) {
	a := startMeshAP(t, "gw", "icmp", "parent")
	a.until("the uplink next to the cable", func() bool { return a.has("br.mesh0") && a.has("br.lan1") && a.has("cfg") })
	a.seconds(60)
	if n := a.count("joins"); n != 1 || !a.has("cfg") {
		t.Errorf("%d joins, the uplink did not stay:\n%s", n, a.read("log"))
	}
}

// A gateway that answers ARP but no ping is there.
func TestMeshGatewayARPOnly(t *testing.T) {
	a := startMeshAP(t, "gw", "cable", "parent")
	a.seconds(120)
	if a.has("joins") {
		t.Errorf("joined next to a cable that reaches the gateway:\n%s", a.read("log"))
	}
}
