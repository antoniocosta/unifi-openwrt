// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"strings"
	"testing"
	"time"
)

func TestNeighborElement(t *testing.T) {
	el, err := NeighborElement(Neighbor{BSSID: "5a:11:22:33:44:04", Freq: 5745, Channel: 149})
	if err != nil {
		t.Fatal(err)
	}
	// bssid, info 0x000018af little-endian, class 125, channel 149, VHT
	if want := "5a1122334404af1800007d9509"; el != want {
		t.Errorf("got %s, want %s", el, want)
	}
	el, _ = NeighborElement(Neighbor{BSSID: "42:11:22:33:44:02", Freq: 2412, Channel: 1})
	if want := "421122334402af0800005101" + "07"; el != want {
		t.Errorf("2.4 GHz: got %s, want %s", el, want)
	}
	if _, err := NeighborElement(Neighbor{BSSID: "x", Freq: 5745, Channel: 149}); err == nil {
		t.Error("bad bssid accepted")
	}
}

func TestConfiguredNeighbors(t *testing.T) {
	s := &Snapshot{Radios: []Radio{{VAPs: []Radio{{BSSID: "02:00:00:00:00:01"}}}}}
	peers := RoamingPeers{
		{BSSID: "02:00:00:00:00:01", SSID: "home", Freq: 5180}, // own
		{BSSID: "02:00:00:00:00:02", SSID: "home", Freq: 5745},
		{BSSID: "02:00:00:00:00:02", SSID: "home", Freq: 5745}, // duplicate
		{BSSID: "02:00:00:00:00:03", SSID: "other", Freq: 5180},
		{BSSID: "invalid", SSID: "home", Freq: 5180},
		{BSSID: "02:00:00:00:00:04", SSID: "home", Freq: 5181},
	}
	nb := peers.Neighbors(s, "home", "phy0-ap0")
	if len(nb) != 1 || nb[0].BSSID != "02:00:00:00:00:02" || nb[0].Channel != 149 {
		t.Errorf("neighbors: %+v", nb)
	}
}

func TestSatisfaction(t *testing.T) {
	// sub-scores, as in UAP firmware 6.8.2
	for _, c := range []struct{ kbps, avail, want int }{
		{866700, 100, 100}, {866700, 15, 99}, {100000, 100, 98}, {12000, 100, 84}, {6000, 100, 71}, {500, 100, 0},
	} {
		if got := phyScore(c.kbps, c.avail, 5180); got != c.want {
			t.Errorf("phy %d kbps avail %d: %d, want %d", c.kbps, c.avail, got, c.want)
		}
	}
	if phyScore(6000, 100, 2437) != 100 {
		t.Error("2.4 GHz clients always score 100 on PHY rate")
	}
	for _, c := range []struct {
		r, a int64
		want int
	}{{60, 100, 100}, {179, 179, 100}, {180, 180, 62}, {20, 200, 100}, {100, 200, 88}, {134, 200, 79}, {200, 200, 62}} {
		if got := retryScore(c.r, c.a); got != c.want {
			t.Errorf("retries %d/%d: %d, want %d", c.r, c.a, got, c.want)
		}
	}
}

func TestKeepSeenAndOwnBands(t *testing.T) {
	t0 := time.Unix(10000, 0)
	old := ScanResult{Time: t0.Add(-20 * time.Minute), BSS: []BSS{{BSSID: "a"}, {BSSID: "b"}}}
	stale := ScanResult{Time: t0.Add(-2 * time.Hour), BSS: []BSS{{BSSID: "z"}}}
	cur := KeepSeen(old, ScanResult{Time: t0, BSS: []BSS{{BSSID: "a"}}}, time.Hour)
	if len(cur.BSS) != 2 || cur.BSS[1].BSSID != "b" || !cur.BSS[1].Seen.Equal(old.Time) || !cur.BSS[0].Seen.Equal(t0) {
		t.Errorf("keep: %+v", cur.BSS)
	}
	if c := KeepSeen(stale, ScanResult{Time: t0}, time.Hour); len(c.BSS) != 0 {
		t.Errorf("stale kept: %+v", c.BSS)
	}
	rows := ScanTable(cur, t0, nil, nil, nil)
	if len(rows) != 0 { // no freq in these fixtures
		t.Errorf("rows: %v", rows)
	}
	s := &Snapshot{Radios: []Radio{
		{Band: "ng", Channel: 6, VAPs: []Radio{{Iface: "phy0-ap0", Mode: "Master", SSID: "home", BSSID: "08:55:66:77:00:03"}}},
		{Band: "na", Channel: 36, VAPs: []Radio{{Iface: "phy1-ap0", Mode: "Master", SSID: "home", BSSID: "08:55:66:77:00:05"}, {Iface: "phy1-ap1", Mode: "Master", SSID: "x", BSSID: "0a:55:66:77:00:05"}}},
	}}
	nb := OwnOtherBands(s, "home", "phy0-ap0")
	if len(nb) != 1 || nb[0].BSSID != "08:55:66:77:00:05" || nb[0].Freq != 5180 || nb[0].Channel != 36 {
		t.Errorf("own other bands: %+v", nb)
	}
}

func TestPortTable(t *testing.T) {
	s := &Snapshot{MAC: "08:55:66:77:00:01", Ports: []Port{
		{Name: "lan1", MAC: "08:55:66:77:00:01", Up: true, Speed: 1000, FullDuplex: true, RxBytes: 5},
		{Name: "teql0"},
		{Name: "wan", MAC: "08:55:66:77:00:04", Speed: -1},
	}}
	m := s.Fields(nil, CfgInfo{}, nil)
	rows, _ := m["port_table"].([]map[string]any)
	if len(rows) != 2 || rows[0]["name"] != "Main" || rows[0]["is_uplink"] != true || rows[0]["speed"] != 1000 ||
		rows[1]["name"] != "Secondary" || rows[1]["up"] != false || rows[1]["speed"] != 0 || m["has_eth1"] != true {
		t.Errorf("port_table: %v has_eth1 %v", rows, m["has_eth1"])
	}
	if it := m["if_table"].([]map[string]any); it[0]["num_port"] != 2 {
		t.Errorf("if_table: %v", it)
	}
}

func TestMeshAccept(t *testing.T) {
	got := MeshAccept("40:11:22:33:44:01", "", "401122334402", "junk")
	want := []string{"00:11:22:33:44:00/00:ff:ff:ff:ff:00", "00:11:22:33:44:00/00:ff:ff:ff:ff:00"}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v", got)
	}
	if MeshAccept("", "") != nil {
		t.Fatal("auto should be empty")
	}
}

func TestConfiguredFTLimits(t *testing.T) {
	peers := RoamingPeers{
		{SSID: "one", AKMs: []string{"PSK", "SAE", "FT/SAE"}},
		{SSID: "two", AKMs: []string{"PSK", "FT/PSK", "SAE"}},
		{SSID: "both", AKMs: []string{"PSK", "FT/PSK", "SAE", "FT/SAE"}},
		{SSID: "wpa3", AKMs: []string{"SAE", "FT/SAE"}},
		{SSID: "unknown"},
	}
	psk, sae := peers.FTLimits()
	if len(psk) != 1 || !psk["one"] || len(sae) != 1 || !sae["two"] {
		t.Fatalf("PSK %v, SAE %v", psk, sae)
	}
}

func TestParseRoamingPeers(t *testing.T) {
	s := &Snapshot{Radios: []Radio{{VAPs: []Radio{{BSSID: "02:00:00:00:00:01"}}}}}
	for _, c := range []struct {
		name, entry         string
		peers, notes        int
		neighbour, psk, sae bool // listed, FT-PSK and FT-SAE withheld
	}{
		{"as in the docs", `{"ssid":"x","bssid":"02:00:00:00:00:02","freq":5180,"akms":["PSK","SAE","FT/SAE"]}`, 1, 0, true, true, false},
		{"hostapd names", `{"ssid":"x","bssid":"02:00:00:00:00:02","freq":5180,"akms":["WPA-PSK","FT-PSK","SAE","FT-SAE"]}`, 1, 0, true, false, false},
		{"hostapd names, no FT", `{"ssid":"x","bssid":"02:00:00:00:00:02","freq":5180,"akms":["WPA-PSK","sae"]}`, 1, 0, true, true, true},
		{"no freq", `{"ssid":"x","bssid":"02:00:00:00:00:02","akms":["PSK"]}`, 1, 0, false, true, false},
		{"no akms", `{"ssid":"x","bssid":"02:00:00:00:00:02","freq":5180}`, 1, 0, true, false, false},
		{"bad freq", `{"ssid":"x","bssid":"02:00:00:00:00:02","freq":5181,"akms":["PSK"]}`, 1, 1, false, true, false},
		{"6 GHz", `{"ssid":"x","bssid":"02:00:00:00:00:02","freq":5975,"akms":["PSK"]}`, 1, 1, false, true, false},
		{"freq as text", `{"ssid":"x","bssid":"02:00:00:00:00:02","freq":"5180","akms":["PSK"]}`, 1, 1, false, true, false},
		{"no bssid", `{"ssid":"x","freq":5180,"akms":["PSK"]}`, 1, 1, false, true, false},
		{"bad bssid", `{"ssid":"x","bssid":"junk","freq":5180,"akms":["PSK"]}`, 1, 1, false, true, false},
		{"multicast bssid", `{"ssid":"x","bssid":"03:00:00:00:00:02","freq":5180,"akms":["PSK"]}`, 1, 1, false, true, false},
		{"no ssid", `{"bssid":"02:00:00:00:00:02","freq":5180,"akms":["PSK"]}`, 0, 1, false, false, false},
		{"akms as text", `{"ssid":"x","bssid":"02:00:00:00:00:02","freq":5180,"akms":"PSK"}`, 0, 1, false, false, false},
		{"null", `null`, 0, 1, false, false, false},
	} {
		// a good entry after it always counts
		peers, notes, err := ParseRoamingPeers([]byte("[" + c.entry + `,{"ssid":"good","bssid":"02:00:00:00:00:09","akms":["PSK"]}]`))
		if err != nil || len(peers) != c.peers+1 || len(notes) != c.notes {
			t.Errorf("%s: %+v, notes %q, %v", c.name, peers, notes, err)
			continue
		}
		psk, sae := peers.FTLimits()
		if nb := peers.Neighbors(s, "x", "phy0-ap0"); (len(nb) == 1) != c.neighbour || psk["x"] != c.psk || sae["x"] != c.sae || !psk["good"] {
			t.Errorf("%s: neighbours %+v, PSK %v, SAE %v", c.name, nb, psk, sae)
		}
		if strings.HasPrefix(c.name, "multicast") && peers[0].BSSID != "" {
			t.Errorf("%s: kept %s", c.name, peers[0].BSSID)
		}
	}
	if _, _, err := ParseRoamingPeers([]byte("[")); err == nil {
		t.Error("broken JSON accepted")
	}
}

func TestEnterpriseFTLimits(t *testing.T) {
	for suites, want := range map[string]bool{
		`"WPA-EAP"`: true, `"IEEE 802.1X/SHA-256"`: true,
		`"WPA-EAP","FT-EAP"`: false, `"IEEE 802.1X","FT/IEEE 802.1X"`: false,
		`"SAE"`: false, "": false,
	} {
		peers, _, err := ParseRoamingPeers([]byte(`[{"ssid":"example","bssid":"02:00:00:00:00:01","freq":5180,"akms":[` + suites + `]}]`))
		if err != nil || len(peers) != 1 || peers.EnterpriseFTLimits()["example"] != want {
			t.Errorf("akms %s: %v", suites, err)
		}
	}
}
