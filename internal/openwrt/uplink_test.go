// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import "testing"

// An AP can have an associated station on a separate network even while
// the gateway is on the cable. A port with link alone could be a downlink.
func TestWiredUplinkWithClient(t *testing.T) {
	const gateway = "02:00:00:00:00:01"
	for _, tc := range []struct {
		name, port string
		fdbPort    int
		uplink     string
	}{
		{"wired gateway", "", 5, "eth0"},
		{"configured port", "wan", 5, "eth0"},
		{"gateway on wireless bridge port", "wan", 8, "ath1"},
		{"gateway not learned", "", 0, "ath1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Snapshot{
				UplinkName: tc.port,
				Gateway:    "192.0.2.1",
				ARP:        map[string]string{gateway: "192.0.2.1"},
				Ports:      []Port{{Name: "wan", Up: true, BridgePort: 5}},
				Radios: []Radio{{Band: "ng", Channel: 6, VAPs: []Radio{
					{Mode: "Master"},
					{Mode: "Client", Stations: []Station{{MAC: "02:00:00:00:00:02"}}},
				}}},
			}
			if tc.fdbPort != 0 {
				s.FDB = []FDBEntry{{MAC: gateway, Port: tc.fdbPort}}
			}
			f := s.Fields(nil, CfgInfo{}, nil)
			eth := f["if_table"].([]map[string]any)[0]
			if f["uplink"] != tc.uplink || eth["up"] != (tc.uplink == "eth0") {
				t.Errorf("uplink = %v, eth0 up = %v, want %s", f["uplink"], eth["up"], tc.uplink)
			}
			vaps := f["vap_table"].([]map[string]any)
			want := 1
			if tc.uplink != "eth0" {
				want++
			}
			if len(vaps) != want || vaps[0]["usage"] != "user" || f["num_sta"] != 0 {
				t.Errorf("got %d VAPs and %v clients, want %d VAPs and no clients", len(vaps), f["num_sta"], want)
			}
		})
	}
}

func TestMeshUplinkFields(t *testing.T) {
	s := &Snapshot{
		MAC:   "08:55:66:77:00:01",
		ARP:   map[string]string{"40:11:22:33:44:01": "192.168.1.1", "02:00:00:00:00:a3": "192.168.1.53"},
		Ports: []Port{{Name: "lan1", Up: false}},
		Radios: []Radio{{Phy: "phy1", Band: "na", Channel: 149, VAPs: []Radio{
			{Iface: "phy1-ap0", Mode: "Master", SSID: "HomeWiFi", BSSID: "c2:00:00:00:00:01",
				Stations: []Station{{MAC: "aa:bb:cc:dd:ee:ff", Signal: -60, Noise: -95}}},
			{Iface: "phy1-sta0", Mode: "Client", SSID: "vwire-x", BSSID: "0e:55:66:77:00:05",
				Stations: []Station{{MAC: "5e:11:22:33:44:04", Signal: -57, Noise: -95, TxRate: 866700, RxRate: 780000}}},
		}}},
	}
	f := s.Fields(nil, CfgInfo{DevName: map[string]string{"vwire-x|wifi0": "vwireap4"}}, nil)
	if f["uplink"] != "ath1" {
		t.Fatalf("uplink = %v, want ath1", f["uplink"])
	}
	if f["num_sta"] != 1 {
		t.Errorf("num_sta = %v: the parent AP is not a client", f["num_sta"])
	}
	var up map[string]any
	for _, v := range f["vap_table"].([]map[string]any) {
		if v["usage"] == "uplink" {
			up = v
		}
	}
	if up == nil || up["ap_mac"] != "5e:11:22:33:44:04" || up["rssi"] != 38 || up["name"] != "ath1" {
		t.Fatalf("uplink vap = %v", up)
	}
	if st := up["sta_table"].([]map[string]any); len(st) != 1 || st[0]["mac"] != "5e:11:22:33:44:04" {
		t.Errorf("uplink sta_table must hold the parent: %v", up["sta_table"])
	}
	if st := up["sta_table"].([]map[string]any); st[0]["serialno"] != "40:11:22:33:44:01" {
		t.Errorf("serialno = %v, want the parent's device MAC", st[0]["serialno"])
	}
	if it, ok := f["if_table"].([]map[string]any); ok && it[0]["up"] != false {
		t.Errorf("eth0 should be down while meshed: %v", it[0])
	}
}

// The parent AP's own MAC is found in the forwarding database when the ARP
// table does not have it (a mesh child has no IP traffic with its parent).
func TestNeighboursFromFDB(t *testing.T) {
	s := &Snapshot{ARP: map[string]string{"aa:bb:cc:00:00:01": "192.168.1.9"},
		FDB: []FDBEntry{{MAC: "40:11:22:33:44:01", Port: 8}, {MAC: "5A:11:22:33:44:03", Port: 8}, {MAC: "02:aa:bb:cc:dd:01", Port: 1, Local: true}}}
	n := s.Neighbours()
	if _, ok := n["02:aa:bb:cc:dd:01"]; ok {
		t.Error("the AP's own address counted as a neighbour")
	}
	if n["aa:bb:cc:00:00:01"] != "192.168.1.9" {
		t.Errorf("ARP entry lost: %v", n)
	}
	if got := parentDevice("5a:11:22:33:44:03", n); got != "40:11:22:33:44:01" {
		t.Errorf("parent device = %q, want the AP's own MAC from the FDB", got)
	}
	if got := parentDevice("5a:11:22:33:44:03", s.ARP); got != "" {
		t.Errorf("ARP alone should not find the parent, got %q", got)
	}
}

func TestMeshParentOnSeparateBridge(t *testing.T) {
	const dump = `=== iface sta0 phy0
{"mode":"Client","frequency":5180,"channel":36}
=== assoc sta0
{"results":[{"mac":"06:00:00:00:00:06"}]}
=== brif br-other
0x102 sta1
=== brfdb br-other
020000000003 2 0 0 1
=== brif br-radio
0x102 sta0
0x2 lan1
=== brfdb br-radio
020000000004 2 0 0 0
020000000005 2 1 0 1
`
	for _, tc := range []struct{ name, rows, arp, want string }{
		{"unrelated or local only", "", "", ""},
		{"station port", "020000000001 2 0 0 1\n", "", "02:00:00:00:00:01"},
		{"also in ARP", "020000000001 2 0 0 1\n", "02:00:00:00:00:01", "02:00:00:00:00:01"},
		{"ambiguous", "020000000001 2 0 0 1\n", "02:00:00:00:00:02", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, err := parseRadio("sta0", "phy0", sections([]byte(dump+tc.rows)))
			if err != nil {
				t.Fatal(err)
			}
			s := &Snapshot{Radios: []Radio{{Band: "na", Channel: 36, VAPs: []Radio{v}}}}
			if tc.arp != "" {
				s.ARP = map[string]string{tc.arp: "192.0.2.1"}
			}
			fields := s.Fields(nil, CfgInfo{}, nil)
			up := fields["vap_table"].([]map[string]any)[0]
			row := up["sta_table"].([]map[string]any)[0]
			if got, _ := row["serialno"].(string); got != tc.want {
				t.Errorf("serialno = %q, want %q", got, tc.want)
			}
			if len(s.Neighbours()) != len(s.ARP) {
				t.Error("station MACs leaked into global neighbours")
			}
		})
	}
}
