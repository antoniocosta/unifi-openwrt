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
		for _, o := range Plan(c, u, Features{UplinkPort: "eth0"}).Ops {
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
	for _, o := range Plan(c, u, Features{UplinkPort: "eth0"}).Ops {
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
		for _, o := range Plan(c, ParseUCI(cur), Features{}).Ops {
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
