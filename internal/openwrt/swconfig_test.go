// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"strings"
	"testing"
	"time"
)

// An anonymized AR8337-style switch reading. Board roles are the physical
// labels, not the switch port numbers; CPU port 0 and unused port 6 are hidden.
const legacySwitchFixture = `=== board
{"hostname":"ap","model":"test AP","release":{"description":"OpenWrt"}}
=== route
default via 192.0.2.1 dev br-lan
=== arp
IP address HW type Flags HW address Mask Device
192.0.2.1 0x1 0x2 02:00:00:00:00:01 * br-lan
=== lan
inet 192.0.2.2/24
02:00:00:00:00:02
=== port eth0
mac=02:00:00:00:00:02
oper=up
speed=1000
=== switchmeta
{"switch0":{"ports":[{"num":0,"device":"eth0"},{"num":2,"role":"lan","index":1},{"num":3,"role":"lan","index":2},{"num":4,"role":"lan","index":3},{"num":5,"role":"lan","index":4},{"num":1,"role":"wan"}]}}
=== swconfig switch0
arl_table: address resolution table
Port 0: MAC 02:00:00:00:00:02
Port 1: MAC 02:00:00:00:00:01
Port 1: MAC 02:00:00:00:00:03
Port 2: MAC 02:00:00:00:00:04
Port 2: MAC 02:00:00:00:00:04
Port 3: MAC 02:00:00:00:00:05
Port 0:
 link: port:0 link:up speed:1000baseT full-duplex
Port 1:
 RxGoodByte : 1500 (1.5 KiB)
 TxByte : 2512 (2.5 KiB)
 pvid: 1
 link: port:1 link:up speed:1000baseT full-duplex auto
Port 2:
 RxGoodByte : 200
 TxByte : 400
 pvid: 1
 link: port:2 link:up speed:100baseT full-duplex auto
Port 3:
 pvid: 1
 link: port:3 link:down
Port 4:
 pvid: 1
 link: port:4 link:down
Port 5:
 pvid: 1
 link: port:5 link:down
Port 6:
 link: port:6 link:down
VLAN 1:
 vid: 1
 ports: 0t 1 2 3 4 5
=== lldp
{"lldp":{"interface":{"eth0.1":{"chassis":{"switch":{"id":{"value":"02:00:00:00:00:03"}}},"port":{"id":{"value":"Port 17"}}}}}}
`

func TestLegacySwitchMonitoring(t *testing.T) {
	for _, data := range [][]byte{[]byte(legacySwitchFixture), Scrub([]byte(legacySwitchFixture))} {
		s, err := Parse(data, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		s.RearUplink = 5
		if len(s.Ports) != 5 || s.uplinkPort().Name != "wan" {
			t.Fatalf("ports = %+v", s.Ports)
		}
		fields := s.Fields(nil, CfgInfo{}, nil)
		rows := fields["port_table"].([]map[string]any)
		if len(rows) != 5 || rows[0]["ifname"] != "lan1" || rows[4]["ifname"] != "wan" || rows[4]["is_uplink"] != true {
			t.Fatalf("port_table = %+v", rows)
		}
		if rows[0]["speed"] != 100 || rows[0]["rx_bytes"] != int64(200) || rows[4]["tx_bytes"] != int64(2512) {
			t.Fatalf("port counters = %+v", rows)
		}
		if _, ok := rows[4]["mac_table"]; ok {
			t.Fatal("uplink learned addresses exposed as clients")
		}
		clients := rows[0]["mac_table"].([]map[string]any)
		if len(clients) != 1 || clients[0]["vlan"] != 1 {
			t.Fatalf("clients = %+v", clients)
		}
		if len(rows[1]["mac_table"].([]map[string]any)) != 0 {
			t.Fatal("stale learned address on disconnected port")
		}
		lldp, ok := fields["lldp_table"].([]map[string]any)
		if !ok || len(lldp) != 1 || lldp[0]["local_port_idx"] != 5 || lldp[0]["port_id"] != "Port 17" {
			t.Fatalf("lldp = %+v", fields["lldp_table"])
		}
	}
}

func TestLegacySwitchConservativeFallback(t *testing.T) {
	// A trunk's ARL entries do not identify their VLAN. Never invent one.
	withTrunk := strings.Replace(legacySwitchFixture, "=== lldp", "VLAN 2:\n vid: 20\n ports: 0t 2t\n=== lldp", 1)
	s, err := Parse([]byte(withTrunk), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if s.Ports[0].SwitchVLAN != 0 || len(s.switchMACRows(s.Ports[0])) != 0 {
		t.Fatalf("ambiguous trunk = %+v", s.Ports[0])
	}
	// Incomplete switch readings must not replace the real Linux interface.
	incomplete := strings.Replace(legacySwitchFixture, "link: port:5 link:down", "unsupported", 1)
	s, err = Parse([]byte(incomplete), time.Time{})
	if err != nil || len(s.Ports) != 1 || s.Ports[0].Name != "eth0" {
		t.Fatalf("incomplete reading = %+v, %v", s, err)
	}
	// Another board numbering scheme (CPU 6, WAN 0).
	other := strings.NewReplacer(
		`"num":0,"device":"eth0"`, `"num":6,"device":"eth0"`,
		`"num":1,"role":"wan"`, `"num":0,"role":"wan"`,
	).Replace(legacySwitchFixture)
	s, err = Parse([]byte(other), time.Time{})
	if err != nil || len(s.Ports) != 5 || s.Ports[4].SwitchPort != 0 {
		t.Fatalf("different board mapping = %+v, %v", s, err)
	}
}

func TestLegacySwitchUncertainUplink(t *testing.T) {
	data := strings.Replace(legacySwitchFixture, "Port 1: MAC 02:00:00:00:00:01", "", 1)
	s, err := Parse([]byte(data), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if s.switchUplinkKnown() {
		t.Fatal("uplink guessed without gateway evidence")
	}
	for _, row := range s.Fields(nil, CfgInfo{}, nil)["port_table"].([]map[string]any) {
		if _, ok := row["mac_table"]; ok {
			t.Fatal("clients reported without a known uplink")
		}
	}
}

// Two neighbours can arrive on the same VLAN netdev from different jacks.
// The actual ARL port, rather than the netdev or neighbour ordering,
// determines where each is reported.
func TestLegacySwitchSharedLLDP(t *testing.T) {
	s, err := Parse([]byte(legacySwitchFixture), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	s.RearUplink = 5
	s.LLDP = parseLLDP([]byte(`{"lldp":[{"interface":[
{"name":"eth0.1","chassis":[{"id":[{"value":"02:00:00:00:00:03"}]}],"port":[{"id":[{"value":"Port 17"}]}]},
{"name":"eth0.1","chassis":[{"id":[{"value":"02:00:00:00:00:04"}]}],"port":[{"id":[{"value":"02:00:00:00:00:04"}]}]},
{"name":"eth0.1","chassis":[{"id":[{"value":"02:00:00:00:00:99"}]}],"port":[{"id":[{"value":"unknown"}]}]}
]}]}`))
	rows, ok := s.Fields(nil, CfgInfo{}, nil)["lldp_table"].([]map[string]any)
	if !ok || len(rows) != 2 || rows[0]["local_port_idx"] != 5 || rows[1]["local_port_idx"] != 1 {
		t.Fatalf("shared-interface LLDP = %+v", rows)
	}
}

// A trunk jack (untagged PVID 90, tagged VLAN 1) gets its wired clients with
// the VLAN of the bridge port <cpu>.<vid> each was learned on. Addresses on a
// VLAN the jack is not a member of, or that no bridge has learned, are left out.
func TestLegacySwitchTrunkClients(t *testing.T) {
	trunk := strings.NewReplacer(
		"Port 2: MAC 02:00:00:00:00:04\nPort 2: MAC 02:00:00:00:00:04",
		"Port 2: MAC 02:00:00:00:00:04\nPort 2: MAC 02:00:00:00:00:06\nPort 2: MAC 02:00:00:00:00:07\nPort 2: MAC a4:b1:c2:d3:e4:f5",
		" pvid: 1\n link: port:2", " pvid: 90\n link: port:2",
		" ports: 0t 1 2 3 4 5", " ports: 0t 1 2t 3 4 5\nVLAN 2:\n vid: 10\n ports: 0t 1t\nVLAN 3:\n vid: 90\n ports: 0t 1t 2",
		"=== lldp", `=== brif br-lan
0x1 eth0.1
0x2 wlan0
=== brfdb br-lan
020000000001 1 0 100 0
020000000007 1 0 300 0
=== brif br-vlan10
0x1 eth0.10
=== brfdb br-vlan10
020000000006 1 0 200 0
=== brif br-vlan90
0x1 eth0.90
=== brfdb br-vlan90
020000000004 1 0 150 0
020000000007 1 0 900 0
=== lldp`,
	).Replace(legacySwitchFixture)
	scrubbed := Scrub([]byte(trunk))
	if strings.Contains(strings.ToLower(string(scrubbed)), "a4b1c2d3e4f5") || strings.Contains(strings.ToLower(string(scrubbed)), "a4:b1:c2") {
		t.Fatal("bridge FDB or ARL address left in the dump")
	}
	for _, data := range [][]byte{[]byte(trunk), scrubbed} {
		s, err := Parse(data, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		s.RearUplink = 5
		lan1 := s.Ports[0]
		if lan1.Name != "lan1" || lan1.SwitchVLAN != 0 {
			t.Fatalf("lan1 = %+v", lan1)
		}
		rows := s.Fields(nil, CfgInfo{}, nil)["port_table"].([]map[string]any)
		clients := rows[0]["mac_table"].([]map[string]any)
		vlans := map[any]int{}
		for _, c := range clients {
			vlans[c["vlan"]]++
		}
		// .04 on VLAN 90, .07 on VLAN 1 (youngest entry), .06 only on VLAN 10
		// (not a member), the unseen address not at all.
		if len(clients) != 2 || vlans[90] != 1 || vlans[1] != 1 {
			t.Fatalf("trunk clients = %+v", clients)
		}
	}
}
