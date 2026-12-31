// SPDX-License-Identifier: GPL-2.0-or-later

package translate

import (
	"maps"
	"strings"
	"testing"
)

func TestEnterpriseFTLeavesPersonalAlone(t *testing.T) {
	for name, s := range map[string]string{"mixed": cfg, "ppsk": privateCfg, "psk": strings.Split(privateCfg, "aaa.1.dynamic_vlan")[0] + "aaa.1.wpa.psk=example-value\n"} {
		c := ParseCfg(s)
		c["aaa.1.ft.status"] = "enabled"
		c["aaa.1.iapp_key"] = strings.Repeat("ab", 16)
		f := knownFeatures
		f.R = true
		f.FTRelay = true
		f.UplinkPort = "eth0"
		run := func() UCI { u := ParseUCI(cur); applyChanges(u, Plan(c, u, f).Ops); return u }
		a := run()
		f.FTEAP = true
		f.FTVLANSSID = "home"
		f.NoFTEAP = map[string]bool{"home": true}
		if !maps.Equal(a, run()) {
			t.Error(name)
		}
		if a["wireless.ap0.ieee80211r"] != "1" || a["wireless.ap0.disabled"] == "1" {
			t.Fatal(name, "personal FT not active")
		}
	}
}

func TestEnterpriseFTWithdrawal(t *testing.T) {
	c, u := liveEnterprise()
	f := knownFeatures
	f.R = true
	f.FTEAP = true
	f.FTRelay = true
	f.UplinkPort = "eth0"
	c["aaa.1.iapp_key"] = strings.Repeat("ab", 16)
	c["aaa.1.dynamic_vlan"] = "1"
	c["wireless.2.devname"] = "wifi0ap1"
	c["bridge.2.devname"] = "br0.77"
	c["bridge.2.port.1.devname"] = "wifi0ap1"
	f.FTVLANSSID = "home"
	applyChanges(u, Plan(c, u, f).Ops)
	if u["wireless.ap0.ieee80211r"] != "1" {
		t.Fatal("setup")
	}

	const k = "wireless.ap0."
	for _, tc := range []string{"unchanged", "withdrawn", "rotated", "server changed", "port changed", "secret changed", "disabled", "no RADIUS", "removed", "off"} {
		t.Run(tc, func(t *testing.T) {
			c, u := maps.Clone(c), maps.Clone(u)
			probe := Features{EnterpriseUnknown: true, UplinkPort: "eth0", FTRelay: true, FTVLANSSID: "home"}
			switch tc {
			case "withdrawn":
				probe.FTVLANSSID = ""
			case "server changed":
				c["aaa.1.radius.auth.1.ip"] = "192.0.2.3"
			case "port changed":
				c["aaa.1.radius.auth.1.port"] = "1814"
			case "secret changed":
				c["aaa.1.radius.auth.1.secret"] = "example-replaced"
			case "rotated":
				c["aaa.1.iapp_key"] = strings.Repeat("cd", 16)
			case "disabled":
				c["aaa.1.ft.status"] = "disabled"
			case "no RADIUS":
				probe = f
				probe.RADIUS = false
			case "removed":
				probe = f
				delete(c, "wireless.1.ssid")
			case "off":
				probe = f
				c["wireless.1.status"] = "disabled"
			}
			r := Plan(c, u, probe)
			for _, op := range r.Ops {
				if strings.Contains(op.String(), strings.Repeat("ab", 16)) {
					t.Fatal("old key in plan")
				}
			}
			applyChanges(u, r.Ops)
			if (u[k+"ieee80211r"] == "1") != (tc == "unchanged") {
				t.Fatal("unexpected FT setting")
			}
			for _, o := range []string{"mobility_domain", "r0kh", "r1kh", "pmk_r1_push", "ft_psk_generate_local"} {
				if _, present := u[k+o]; present != (tc == "unchanged") {
					t.Errorf("unexpected %s", o)
				}
			}
			if probe.EnterpriseUnknown && (u[k+"auth_server"] != "192.0.2.1" || u[k+"disabled"] == "1" || u[k+"dynamic_vlan"] != "1") {
				t.Fatal("changed RADIUS WLAN")
			}
		})
	}
}

func TestEnterpriseFTVLANChanges(t *testing.T) {
	c, u := liveEnterprise()
	f := knownFeatures
	f.R, f.FTEAP, f.FTRelay, f.FTVLANSSID = true, true, true, "home"
	c["aaa.1.iapp_key"] = strings.Repeat("ab", 16)
	c["aaa.1.dynamic_vlan"] = "2"
	c["wireless.2.devname"] = "wifi0ap1"
	c["bridge.2.devname"] = "br0.77"
	c["bridge.2.port.1.devname"] = "wifi0ap1"
	const k = "wireless.ap0."
	applyChanges(u, Plan(c, u, f).Ops)
	if u[k+"ieee80211r"] != "1" || u[k+"dynamic_vlan"] != "2" {
		t.Fatal("mandatory VLAN not set")
	}
	for _, tc := range []string{"no VLAN", "no AP/VLAN", "old loader", "no dynamic VLAN", "bad policy", "no uplink", "no RADIUS server", "new RADIUS server"} {
		t.Run(tc, func(t *testing.T) {
			c, u, f := maps.Clone(c), maps.Clone(u), f
			switch tc {
			case "no VLAN":
				delete(c, "bridge.2.devname")
			case "no AP/VLAN":
				f.APVLAN = nil
			case "old loader":
				f.RequiresPSKFile = true
			case "no dynamic VLAN":
				f.DynamicVLAN = false
			case "bad policy":
				c["aaa.1.dynamic_vlan"] = "3"
			case "no uplink":
				f.UplinkPort = ""
			case "no RADIUS server":
				delete(c, "aaa.1.radius.auth.1.ip")
			case "new RADIUS server":
				c["aaa.1.radius.auth.1.ip"] = "192.0.2.3"
				c["aaa.1.radius.auth.1.secret"] = "example-new"
			}
			r := Plan(c, u, f)
			for _, op := range r.Ops {
				if strings.Contains(op.String(), "example-") {
					t.Fatal("RADIUS secret in plan")
				}
			}
			applyChanges(u, r.Ops)
			if tc == "new RADIUS server" {
				if u[k+"auth_server"] != "192.0.2.3" || u[k+"auth_secret"] != "example-new" || u[k+"dynamic_vlan"] != "2" || u[k+"disabled"] == "1" {
					t.Fatal("RADIUS change lost")
				}
			} else if u[k+"disabled"] != "1" || u[k+"r0kh"] != "" || u[k+"r1kh"] != "" {
				t.Fatal("expected the WLAN off and FT keys removed")
			}
		})
	}
}

// Without -ft-eap no Enterprise WLAN gets FT-EAP, whatever the AP offers.
func TestEnterpriseFTNeedsOptIn(t *testing.T) {
	cfg := Cfg{"aaa.1.dynamic_vlan": "0", "aaa.1.iapp_key": "00112233445566778899aabbccddeeff"}
	f := Features{FTEAP: true, FTRelay: true}
	if got := enterpriseFTProblem(cfg, "aaa.1.", "home", f); got != "" {
		t.Fatalf("with the option: %q", got)
	}
	f.FTEAPOff = true
	if got := enterpriseFTProblem(cfg, "aaa.1.", "home", f); got != "not switched on (ft_eap)" {
		t.Fatalf("without the option: %q", got)
	}
}
