// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"encoding/json"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/device"
	"github.com/antoniocosta/unifi-openwrt/internal/inform"
	"github.com/antoniocosta/unifi-openwrt/internal/models"
	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
)

// The same U6ENT profile can run on dual-band and tri-band APs. Only
// support_wifi6e should differ when the PHY reports 6 GHz AP support.
func TestWiFi6EInform(t *testing.T) {
	model, _ := models.Lookup("U6ENT")
	p := models.Profile(model)
	x := device.Session{S: device.NewState("http://192.0.2.1:8080/inform"),
		Dev:      inform.Device{Model: p.Model, MAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}},
		WifiCaps: int(p.WifiCaps)}
	x.S.Adopted = true
	caps := map[string]openwrt.RadioCaps{"6e": {RadioCaps: p.Radios["6e"].RadioCaps}}
	now := time.Unix(1000, 0)
	for _, tc := range []struct {
		name, data string
		rows, off  int
	}{
		{"live", `=== iface phy7-ap0 phy7
{"mode":"Master","channel":37,"frequency":6135,"htmode":"HE160","txpower":18}
=== assoc phy7-ap0
{"results":[]}`, 1, 0},
		{"idle", `=== wstatus
{"radio0":{"config":{"band":"6g","htmode":"HE80"}}}`, 1, 0},
		{"disabled", `=== wstatus
{"radio0":{"disabled":true,"config":{"band":"6g"}}}`, 0, 1},
		{"dual band", `=== wstatus
{"radio0":{"config":{"band":"2g"}},"radio1":{"config":{"band":"5g","htmode":"HE160"}}}`, 2, 0},
		{"bad status", "=== wstatus\n{", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := func(probe string) map[string]any {
				t.Helper()
				s, err := openwrt.Parse([]byte("=== board\n{}\n"+probe+tc.data), now)
				if err != nil {
					t.Fatal(err)
				}
				if len(s.Radios) != tc.rows || len(s.OffRadios) != tc.off {
					t.Fatalf("got %d radios, %d disabled", len(s.Radios), len(s.OffRadios))
				}
				x.Extra = func() map[string]any { return s.Fields(nil, openwrt.CfgInfo{}, caps) }
				b, err := x.Payload(now)
				if err != nil {
					t.Fatal(err)
				}
				var m map[string]any
				if err := json.Unmarshal(b, &m); err != nil {
					t.Fatal(err)
				}
				return m
			}
			want := payload("")
			if _, ok := want["support_wifi6e"]; ok {
				t.Fatal("claimed Wi-Fi 6E without PHY evidence")
			}
			want["support_wifi6e"] = true
			got := payload("=== wifi6e\n1\n")
			if !reflect.DeepEqual(got, want) {
				t.Errorf("expected only support_wifi6e to change, got support_wifi6e=%v", got["support_wifi6e"])
			}
		})
	}
}

// After a restart the daemon must start even when the AP cannot resolve
// the inform host (.invalid never resolves): it uses the learned address.
func TestLocalIPTowardLearnedAddr(t *testing.T) {
	inform.SetInformAddr("unifi.invalid", "127.0.0.1")
	ip, err := localIPToward("http://unifi.invalid:8080/inform")
	if err != nil || ip != "127.0.0.1" {
		t.Fatalf("%q %v", ip, err)
	}
}

// The check after an apply dials the controller like the inform POST does,
// so a name the AP cannot resolve does not roll every apply back.
func TestReachableLearnedAddr(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	inform.SetInformAddr("ctrl.invalid", "127.0.0.1")
	if err := reachable("http://ctrl.invalid:" + port + "/inform"); err != nil {
		t.Errorf("learned address: %v", err)
	}
}

func TestWaitWifiHealth(t *testing.T) {
	noSleep := func(time.Duration) {}

	t.Run("rides out 60s DFS CAC and judges siblings healthy", func(t *testing.T) {
		calls := 0
		ok, why := waitWifiHealth(func() (bool, bool, string) {
			calls++
			if calls <= 6 {
				return false, true, "WLANs waiting on DFS: [phy1-ap1 (waiting on DFS)]"
			}
			return true, false, "2 radios ok"
		}, noSleep)
		if !ok || why != "2 radios ok" || calls != 7 {
			t.Fatalf("got ok=%v why=%q calls=%d, want ok=true why=2 radios ok calls=7", ok, why, calls)
		}
	})

	t.Run("rides out 60s DFS CAC and rolls back dropped sibling", func(t *testing.T) {
		calls := 0
		ok, why := waitWifiHealth(func() (bool, bool, string) {
			calls++
			if calls <= 6 {
				return false, true, "WLANs waiting on DFS: [phy1-ap1 (waiting on DFS)]"
			}
			return false, false, "WLANs not on the air: [phy1-ap1 (no channel)]"
		}, noSleep)
		if ok || !strings.Contains(why, "phy1-ap1 (no channel)") || calls != 7 {
			t.Fatalf("got ok=%v why=%q calls=%d, want rollback after CAC at call 7", ok, why, calls)
		}
	})

	t.Run("accepts DFS alone once tries run out for 10-minute CAC", func(t *testing.T) {
		calls := 0
		ok, why := waitWifiHealth(func() (bool, bool, string) {
			calls++
			return false, true, "WLANs waiting on DFS: [phy1-ap1 (waiting on DFS)]"
		}, noSleep)
		if !ok || !strings.Contains(why, "WLANs waiting on DFS:") || calls != 16 {
			t.Fatalf("got ok=%v why=%q calls=%d, want ok=true after 16 checks", ok, why, calls)
		}
	})

	t.Run("does not accept when another radio is still stuck in ACS", func(t *testing.T) {
		calls := 0
		ok, why := waitWifiHealth(func() (bool, bool, string) {
			calls++
			return false, true, "WLANs still starting: [phy0-ap0 (ACS) phy1-ap1 (waiting on DFS)]"
		}, noSleep)
		if ok || !strings.Contains(why, "phy0-ap0 (ACS)") || calls != 16 {
			t.Fatalf("got ok=%v why=%q calls=%d, want ok=false after 16 checks", ok, why, calls)
		}
	})
}

func TestWLANIDs(t *testing.T) {
	ids, err := parseWLANIDs("Example Guest=2,Lab=A=3")
	if err != nil || ids["Example Guest"] != "2" || ids["Lab=A"] != "3" {
		t.Fatalf("got %v, %v", ids, err)
	}
	for _, bad := range []string{"Example", "=2", "Example=0", "Example=x", "Example=1,Example=2"} {
		if _, err := parseWLANIDs(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
