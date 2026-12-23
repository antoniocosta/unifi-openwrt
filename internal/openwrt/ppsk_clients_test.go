// SPDX-License-Identifier: GPL-2.0-or-later
package openwrt

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestPPSKClientAttribution(t *testing.T) {
	var input strings.Builder
	input.WriteString("=== board\n{}\n=== apvlans\nphy1-ap0-v4\n")
	add := func(iface, ssid string, first, count int) {
		fmt.Fprintf(&input, "=== iface %s phy1\n{\"mode\":\"Master\",\"frequency\":2412,\"ssid\":%q}\n=== assoc %s\n{\"results\":[", iface, ssid, iface)
		for i := first; i < first+count; i++ {
			if i != first {
				input.WriteString(",")
			}
			fmt.Fprintf(&input, `{"mac":"02:00:00:00:00:%02x","authorized":true,"signal":-51,"rx":{"bytes":123}}`, i)
		}
		input.WriteString("]}\n")
	}
	add("phy1-ap1", "other", 29, 1)
	add("phy1-ap0-v4", "", 1, 28)
	add("phy1-ap0", "home", 0, 0)
	s, err := Parse([]byte(input.String()), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	info := InfoFromCfg("wireless.1.ssid=home\nwireless.1.id=test-wlan\nwireless.1.devname=wifi0ap0\nwireless.1.parent=wifi0\n")
	m := s.Fields(nil, info, nil)
	vs := m["vap_table"].([]map[string]any)
	if len(vs) != 2 || m["num_sta"] != 29 || vs[0]["name"] != "wifi0ap0" || vs[0]["id"] != "test-wlan" || vs[0]["num_sta"] != 28 || vs[1]["num_sta"] != 1 {
		t.Fatalf("unexpected attribution: %v", vs)
	}
	rows := vs[0]["sta_table"].([]map[string]any)
	if len(rows) != 28 || rows[0]["signal"] != -51 || rows[0]["rx_bytes"] != int64(123) {
		t.Fatal("station metrics lost")
	}
}
func TestPPSKDedup(t *testing.T) {
	st := Station{MAC: "02:00:00:00:00:01", Authorized: true}
	mk := func(name, phy string) Radio {
		return Radio{Iface: name, Phy: phy, Mode: "Master", Stations: []Station{st}}
	}
	rs := []Radio{mk("ap", "a"), mk("ap-v4", "a"), mk("ap-v8", "a"), mk("ap-v9", "b"), mk("ap-v2", "a"), mk("ap-vbad", "a")}
	got := mergeVLANStations(rs, &secMap{data: map[string][]byte{"apvlans": []byte("ap-v4 ap-v8 ap-v9")}})
	if len(got) != 4 || len(got[0].Stations) != 1 {
		t.Fatal("unexpected merge")
	}
}
