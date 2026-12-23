// SPDX-License-Identifier: GPL-2.0-or-later
package translate

import (
	"strings"
	"testing"
)

const privateCfg = `radio.1.phyname=wifi0
radio.1.ieee_mode=11nght20
wireless.1.ssid=home
wireless.1.parent=wifi0
wireless.1.devname=wifi0ap0
aaa.1.wpa=2
aaa.1.wpa.key.1.mgmt=WPA-PSK
aaa.1.dynamic_vlan=1
aaa.1.wpa.psk=unused-example
aaa.1.wpa.psk_file.status=enabled
aaa.1.wpa.psk_file.1.psk=example-tagged
aaa.1.wpa.psk_file.1.vlanid=77
aaa.1.wpa.psk_file.2.psk=example-native
`

func TestPrivateKeys(t *testing.T) {
	c, u := ParseCfg(privateCfg), ParseUCI(cur)
	apply := func() {
		for _, o := range Plan(c, u, Features{APVLAN: map[string]bool{"wifi0": true}, UplinkPort: "eth0"}).Ops {
			if strings.Contains(o.String(), "example-") || strings.Contains(o.String(), "s3cret-pass") || o.Value == "unused-example" {
				t.Fatal("unexpected key exposure")
			}
			if o.Del {
				delete(u, o.Key)
				for k := range u {
					if strings.HasPrefix(k, o.Key+".") {
						delete(u, k)
					}
				}
			} else if o.List != nil {
				u[o.Key] = strings.Join(o.List, " ")
			} else {
				u[o.Key] = o.Value
			}
		}
	}
	apply()
	for k, v := range map[string]string{"wireless.ap0.key": "", "wireless.ap0.dynamic_vlan": "1", "wireless.uowppsk_ap0_s1.vid": "77", "wireless.uowppsk_ap0_s2.key": "example-native", "wireless.uowppsk_ap0_v77.network": "uow77", "network.uowvlan77.ports": "eth0.77"} {
		if u[k] != v {
			t.Error(k)
		}
	}
	for _, o := range Plan(c, u, Features{APVLAN: map[string]bool{"wifi0": true}, UplinkPort: "eth0"}).Ops {
		if strings.Contains(o.Key, "ppsk") {
			t.Error("unstable", o.Key)
		}
	}
	delete(c, "aaa.1.wpa.psk_file.1.vlanid")
	c["aaa.1.wpa.psk_file.1.psk"] = "example-rotate"
	apply()
	if u["wireless.uowppsk_ap0_s1.vid"] != "" || u["wireless.uowppsk_ap0_s1.key"] != "example-rotate" || u["wireless.uowppsk_ap0_v77"] != "" {
		t.Fatal("stale mapping")
	}
	c = ParseCfg(cfg)
	apply()
	if u["wireless.ap0.dynamic_vlan"] != "" || u["wireless.uowppsk_ap0_s1"] != "" || u["wireless.ap0.key"] == "" {
		t.Fatal("ordinary key not restored")
	}
}
func TestInvalidPrivateKeysStayOff(t *testing.T) {
	for k, v := range map[string]string{"1.vlanid": "4095", "2.psk": "example-tagged", "1.psk": "", "status": "disabled", "2.vlanid": "0"} {
		c := ParseCfg(privateCfg)
		c["aaa.1.wpa.psk_file."+k] = v
		off := false
		for _, o := range Plan(c, ParseUCI(cur), Features{APVLAN: map[string]bool{"wifi0": true}}).Ops {
			if o.Key == "wireless.ap0.disabled" && o.Value == "1" {
				off = true
			}
			if o.Key == "wireless.ap0.key" {
				t.Fatal("used fallback")
			}
		}
		if !off {
			t.Error(k)
		}
	}
}

func TestUnsupportedPPSKStaysOff(t *testing.T) {
	for _, tc := range []struct {
		name, extra, reason string
		f                   Features
	}{
		{"tagged BSS with implicit key", "bridge.2.devname=br0.42\nbridge.2.port.1.devname=wifi0ap0", "ambiguous", Features{}},
		{"guest", "aaa.1.is_guest=true", "guest policy", Features{}},
		{"wireless guest", "wireless.1.is_guest=enabled", "guest policy", Features{}},
		{"wrong radio", "", "AP/VLAN", Features{APVLAN: map[string]bool{"wifi1": true}}},
		{"legacy netifd", "", "explicit PSK file", Features{RequiresPSKFile: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			off := false
			r := Plan(ParseCfg(privateCfg+tc.extra), ParseUCI(cur), tc.f)
			if !strings.Contains(strings.Join(r.Notes, " "), tc.reason) {
				t.Fatal(r.Notes)
			}
			for _, o := range r.Ops {
				if o.Key == "wireless.ap0.disabled" && o.Value == "1" {
					off = true
				}
				if !o.Del && (o.Key == "wireless.ap0.key" || strings.HasPrefix(o.Key, "wireless.uowppsk_") || strings.HasPrefix(o.Key, "network.uowvlan77.")) {
					t.Errorf("unexpected %s", o.Key)
				}
			}
			if !off {
				t.Fatal("PPSK WLAN left enabled")
			}
		})
	}
}

func TestPPSKRateLimit(t *testing.T) {
	for _, tc := range []struct {
		name, dev, option string
		tagged, warn      bool
	}{
		{"download", "wifi0ap0", "dwnlink", true, true},
		{"upload", "wifi0ap0", "uplink.1", true, true},
		{"unrelated", "wifi0ap1", "dwnlink", true, false},
		{"native only", "wifi0ap0", "dwnlink", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := ParseCfg(privateCfg + "qos.status=enabled\nqos.vap.1.devname=" + tc.dev + "\nqos.vap.1." + tc.option + ".maxspeed=100")
			if !tc.tagged {
				delete(c, "aaa.1.wpa.psk_file.1.vlanid")
			}
			r := Plan(c, ParseUCI(cur), Features{APVLAN: map[string]bool{"wifi0": tc.tagged}})
			if strings.Contains(strings.Join(r.Notes, " "), "rate limit does not cover") != tc.warn {
				t.Fatal(r.Notes)
			}
			enabled := false
			for _, o := range r.Ops {
				if o.Key == "wireless.ap0.disabled" && o.Value == "1" {
					t.Fatal("unexpected disable")
				}
				if o.Key == "wireless.uowppsk_ap0_s1" && !o.Del {
					enabled = true
				}
			}
			if !enabled {
				t.Fatal("missing PPSK")
			}
		})
	}
}

// A plan made while the AP's radios could not be read (APVLAN nil) must not
// switch a PPSK WLAN off. A radio that was read and lacks AP/VLAN still does.
func TestPPSKWhenRadiosUnread(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    Features
		on   bool
	}{
		{"radios not read", Features{}, true},
		{"radio read, no AP/VLAN", Features{APVLAN: map[string]bool{}}, false},
		{"radio read, AP/VLAN", Features{APVLAN: map[string]bool{"wifi0": true}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			off, station := false, false
			for _, o := range Plan(ParseCfg(privateCfg), ParseUCI(cur), tc.f).Ops {
				if o.Key == "wireless.ap0.disabled" && o.Value == "1" {
					off = true
				}
				if o.Key == "wireless.uowppsk_ap0_s1" && !o.Del {
					station = true
				}
				if o.Key == "wireless.ap0.key" && !o.Del {
					t.Fatal("ordinary key written")
				}
			}
			if off == tc.on || station != tc.on {
				t.Errorf("off=%v station=%v, want on=%v", off, station, tc.on)
			}
		})
	}
}
