// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestParseOnHub(t *testing.T) {
	b, err := os.ReadFile("testdata/onhub-collect.txt")
	if err != nil {
		t.Fatal(err)
	}
	s, err := Parse(b, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if s.Model != "TP-Link OnHub" || s.IP != "192.168.1.2" || s.Gateway != "192.168.1.1" || s.MAC == "" {
		t.Fatalf("identity: %+v", s)
	}
	if len(s.Radios) != 2 || s.Radios[0].Band != "ng" || s.Radios[1].Band != "na" {
		t.Fatalf("radios: %+v", s.Radios)
	}
	r0, r1 := s.Radios[0], s.Radios[1]
	if r0.Channel != 6 || r0.Width != 20 || r0.NSS != 3 || r0.TxMax != 30 || r1.Channel != 36 || r1.Width != 80 {
		t.Errorf("radio facts: %+v / %+v", r0, r1)
	}
	if len(r0.VAPs) != 1 || len(r0.VAPs[0].Stations) != 1 || r0.VAPs[0].Stations[0].Signal > -10 || r0.VAPs[0].Stations[0].TxRate == 0 {
		t.Errorf("vaps/stations: %+v", r0.VAPs)
	}
	f := s.Fields(s, CfgInfo{IDs: map[string]string{"HomeWiFi": "abc123"}, DevName: map[string]string{"HomeWiFi|wifi1": "ath7"}}, nil)
	vaps := f["vap_table"].([]map[string]any)
	if len(vaps) != 2 || vaps[0]["name"] != "ath0" || vaps[0]["radio_name"] != "wifi0" || vaps[0]["state"] != "RUN" || vaps[0]["id"] != "abc123" || vaps[1]["name"] != "ath7" {
		t.Errorf("vap_table: %v", vaps)
	}
	if st := vaps[0]["sta_table"].([]map[string]any); len(st) != 1 || st[0]["rssi"].(int) <= 0 {
		t.Errorf("sta_table: %v", st)
	}
	if it := f["if_table"].([]map[string]any); len(it) != 1 || it[0]["name"] != "eth0" || it[0]["speed"] != 1000 {
		t.Errorf("if_table: %v", it)
	}
}

func TestTxPowerLimits(t *testing.T) {
	// On an Askey SBE1V1K, iwinfo lists only 255 on 6 GHz. The active
	// power and the maximum for the current frequency are still available.
	const sentinel = `{"dbm":255}`
	const current = `* 6055.0 MHz [21] (30.0 dBm)`
	for _, tc := range []struct {
		name, list, line string
		min, max         int
	}{
		{"sentinel", sentinel, current, 0, 30},
		{"whole MHz", sentinel, `* 6055 MHz [21] (23.5 dBm) (no IR)`, 0, 23},
		{"other frequency", sentinel, `* 5180.0 MHz [36] (24.0 dBm)`, 0, 0},
		{"no limit", sentinel, `* 6055.0 MHz [21] (disabled)`, 0, 0},
		{"old capture", sentinel, "", 0, 0},
		{"mixed", `{"dbm":255},{"dbm":6},{"dbm":24},{"dbm":255}`, current, 6, 24},
		{"zero minimum", `{"dbm":0},{"dbm":1},{"dbm":22}`, current, 0, 22},
		{"empty list", "", current, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `=== board
{}
=== iface wlan0 phy0
{"mode":"Master","frequency":6055,"channel":21,"txpower":20}
=== assoc wlan0
{"results":[]}
=== txpw wlan0
{"results":[` + tc.list + `]}
=== freqpower wlan0
` + tc.line + "\n"
			s, err := Parse([]byte(raw), time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			row := s.Fields(nil, CfgInfo{}, nil)["radio_table"].([]map[string]any)[0]
			if row["min_txpower"] != tc.min || row["max_txpower"] != tc.max || row["tx_power"] != 20 {
				t.Errorf("reported %v..%v at %v, want %d..%d at 20", row["min_txpower"], row["max_txpower"], row["tx_power"], tc.min, tc.max)
			}
			if rng := s.RadioTxPower()["wifi0"]; rng != [2]int{tc.min, tc.max} {
				t.Errorf("planner got %v, want %d..%d", rng, tc.min, tc.max)
			}
		})
	}
}

func TestWLANIDs(t *testing.T) {
	got := WLANIDs("wireless.1.ssid=HomeWiFi\nwireless.1.id=6aa0\naaa.1.wpa.psk=secret\nwireless.2.ssid=guest\n")
	if got["HomeWiFi"] != "6aa0" || len(got) != 1 {
		t.Fatalf("%v", got)
	}
}

// Two interfaces on one phy must give one radio with two VAPs.
func TestGroupByPhy(t *testing.T) {
	b, _ := os.ReadFile("testdata/onhub-collect.txt")
	s := string(b)
	// duplicate the 2.4 GHz interface section as a second interface on phy1
	i := strings.Index(s, "=== iface phy1-ap0 phy1")
	j := strings.Index(s, "=== iface phy2-ap0 phy2")
	dup := strings.ReplaceAll(s[i:j], "phy1-ap0", "phy1-ap1")
	snap, err := Parse([]byte(s[:j]+dup+s[j:]), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Radios) != 2 || len(snap.Radios[0].VAPs) != 2 {
		t.Fatalf("radios=%d vaps0=%d", len(snap.Radios), len(snap.Radios[0].VAPs))
	}
	f := snap.Fields(nil, CfgInfo{}, nil)
	if n := len(f["radio_table"].([]map[string]any)); n != 2 {
		t.Fatalf("radio_table %d", n)
	}
	if n := len(f["vap_table"].([]map[string]any)); n != 3 {
		t.Fatalf("vap_table %d", n)
	}
}

func TestParseLanBridgeVLAN(t *testing.T) {
	// Under bridge-vlan, br-lan.1 is printed before br-lan; the first inet wins.
	out := `=== board
{"hostname":"ap","model":"m","release":{"description":"OpenWrt"}}
=== lan
12: br-lan.1@br-lan: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500
    inet 192.0.2.10/24 brd 192.0.2.255 scope global br-lan.1
10: br-lan: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500
    inet 192.0.2.99/24 brd 192.0.2.255 scope global br-lan
02:00:00:00:00:01
`
	s, err := Parse([]byte(out), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if s.IP != "192.0.2.10" || s.Netmask != "255.255.255.0" || s.MAC != "02:00:00:00:00:01" {
		t.Fatalf("got IP=%q Netmask=%q MAC=%q", s.IP, s.Netmask, s.MAC)
	}
}
