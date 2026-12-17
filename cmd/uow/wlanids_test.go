// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"testing"

	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
)

func TestWLANIDs(t *testing.T) {
	for _, bad := range []string{"Example", "=2", "Example=", "Example=0", "Example=-1", "Example=x", "Example=1,", "Example=1,Example=2"} {
		if _, err := parseWLANIDs(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestVAPReportIDs(t *testing.T) {
	const cfg = "wireless.1.ssid=Other\nwireless.1.id=4\nwireless.2.ssid=Lab=A\nwireless.2.id=5\n"
	s := openwrt.Snapshot{Radios: []openwrt.Radio{
		{Band: "na", VAPs: []openwrt.Radio{{SSID: "Example Guest"}, {SSID: "Other"}, {SSID: "Lab=A"}}},
		{Band: "6e", VAPs: []openwrt.Radio{{SSID: "Example Guest"}}},
	}}
	for _, tc := range []struct {
		flag string
		want []any
	}{
		{"", []any{nil, "4", "5", nil}},
		{"Example Guest=2,Lab=A=3", []any{"2", "4", "3", "2"}},
	} {
		ids, err := parseWLANIDs(tc.flag)
		if err != nil {
			t.Fatal(err)
		}
		rows := s.Fields(nil, reportInfo(cfg, ids), nil)["vap_table"].([]map[string]any)
		if len(rows) != len(tc.want) {
			t.Fatalf("got %d VAPs, want %d", len(rows), len(tc.want))
		}
		for i, want := range tc.want {
			if got := rows[i]["id"]; got != want {
				t.Errorf("flag %q, row %d: got %v, want %v", tc.flag, i, got, want)
			}
		}
	}
}
