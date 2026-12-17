// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/antoniocosta/unifi-openwrt/internal/inform"
)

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
