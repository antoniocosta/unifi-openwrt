// SPDX-License-Identifier: GPL-2.0-or-later
package translate

import (
	"strings"
	"testing"
)

const enterpriseCfg = `radio.1.phyname=wifi0
radio.1.ieee_mode=11nght20
wireless.1.ssid=home
wireless.1.parent=wifi0
wireless.1.devname=wifi0ap0
aaa.1.wpa=2
aaa.1.wpa.key.1.mgmt=WPA-EAP
aaa.1.wpa.1.pairwise=CCMP
aaa.1.wpa3.support=enabled
aaa.1.wpa3.transition=disabled
aaa.1.pmf.status=enabled
aaa.1.pmf.mode=2
aaa.1.ft.status=enabled
aaa.1.radius.auth.1.ip=192.0.2.1
aaa.1.radius.auth.1.port=1812
aaa.1.radius.auth.1.secret=example-auth
aaa.1.radius.acct.1.ip=192.0.2.2
aaa.1.radius.acct.1.port=1813
aaa.1.radius.acct.1.secret=example-acct
`

func TestEnterprise(t *testing.T) {
	radios := map[string]bool{"wifi0": true}
	f := Features{RADIUS: true, EAPSHA256: true, CCMP: radios, CMAC: radios, APVLAN: radios, DynamicVLAN: true, R: true, FTRelay: true, UplinkPort: "eth0"}
	c, u := ParseCfg(enterpriseCfg), ParseUCI(cur)
	apply := func() {
		for _, op := range Plan(c, u, f).Ops {
			if strings.Contains(op.String(), "example-") {
				t.Fatal("secret in plan")
			}
			if op.Del {
				for k := range u {
					if k == op.Key || strings.HasPrefix(k, op.Key+".") {
						delete(u, k)
					}
				}
			} else if op.List != nil {
				u[op.Key] = strings.Join(op.List, " ")
			} else {
				u[op.Key] = op.Value
			}
		}
	}
	check := func(k, v string) {
		t.Helper()
		if u["wireless.ap0."+k] != v {
			t.Error(k)
		}
	}
	apply()
	check("encryption", "wpa3")
	check("ieee80211w", "2")
	check("auth_server", "192.0.2.1")
	check("acct_port", "1813")
	check("auth_secret", "example-auth")
	check("key", "")
	if u["wireless.ap0.ieee80211r"] == "1" {
		t.Fatal("FT-EAP enabled")
	}
	c["aaa.1.wpa3.transition"] = "enabled"
	c["aaa.1.pmf.mode"] = "1"
	apply()
	check("encryption", "wpa3-mixed")
	c["aaa.1.wpa3.transition"] = "disabled"
	c["aaa.1.wpa3.support"] = "disabled"
	apply()
	check("encryption", "wpa2")
	c["aaa.1.dynamic_vlan"] = "1"
	c["wireless.2.devname"] = "wifi0ap1"
	c["bridge.2.devname"] = "br0.77"
	c["bridge.2.port.1.devname"] = "wifi0ap1"
	apply()
	check("dynamic_vlan", "1")
	if u["wireless.uowppsk_ap0_v77.network"] != "uow77" || u["network.uowvlan77.ports"] != "eth0.77" {
		t.Fatal("missing tagged network")
	}
	for _, op := range Plan(c, u, f).Ops {
		if strings.HasPrefix(op.Key, "wireless.ap0.") || strings.Contains(op.Key, "uowppsk") {
			t.Error("unstable", op.Key)
		}
	}
	// Losing the uplink invalidates the mapping even if the bridge still
	// exists in the current UCI snapshot.
	f.UplinkPort = ""
	apply()
	check("disabled", "1")
	check("auth_secret", "")
	if _, ok := u["wireless.uowppsk_ap0_v77"]; ok {
		t.Fatal("mapping without uplink")
	}
	f.UplinkPort = "eth0"
	apply()
	check("disabled", "0")
	check("dynamic_vlan", "1")
	c["aaa.1.dynamic_vlan"] = "0"
	c["aaa.1.radius.auth.1.secret"] = "example-rotated"
	apply()
	check("auth_secret", "example-rotated")
	check("dynamic_vlan", "")
	if _, ok := u["wireless.uowppsk_ap0_v77"]; ok {
		t.Fatal("stale VLAN mapping")
	}
	c = ParseCfg(privateCfg)
	apply()
	check("auth_secret", "")
	check("acct_secret", "")
	check("auth_server", "")
	check("dynamic_vlan", "1")
}

func TestEnterpriseReject(t *testing.T) {
	radios := map[string]bool{"wifi0": true}
	f := Features{RADIUS: true, EAPSHA256: true, CCMP: radios, CMAC: radios}
	for k, v := range map[string]string{
		"pmf.mode": "1", "radius.auth.1.secret": "", "radius.acct.1.port": "0",
		"radius.auth.1.ip": "bad", "dynamic_vlan": "1", "wpa.key.2.mgmt": "SAE",
		"wpa.1.pairwise": "GCMP-256", "radius.auth.2.ip": "192.0.2.5",
		"radius.acct.1.secret": "example-invalid\nline", "radius.auth.1.port": "65536",
		"is_guest": "enabled",
	} {
		c := ParseCfg(enterpriseCfg)
		c["aaa.1."+k] = v
		enc, _, _ := enterprise(c, "1", "2g", "", []string{"77"}, f)
		if enc != "" {
			t.Error(k)
		}
	}
	f.CCMP = map[string]bool{"wifi0": true, "wifi1": false}
	for _, radio := range []string{"wifi1", "wifi0"} {
		if radio == "wifi0" {
			f.EAPSHA256 = false
		}
		c := ParseCfg(enterpriseCfg)
		c["wireless.1.parent"] = radio
		enc, _, _ := enterprise(c, "1", "5g", "", nil, f)
		if enc != "" {
			t.Error("unexpected fallback", enc)
		}
	}
}

func TestEnterpriseConflictsStayOff(t *testing.T) {
	radios := map[string]bool{"wifi0": true}
	f := Features{RADIUS: true, EAPSHA256: true, CCMP: radios, CMAC: radios}
	for _, option := range []string{"eap_server", "auth_server_addr", "acct_server_shared_secret"} {
		u := ParseUCI(cur)
		u["wireless.ap0."+option] = "1"
		disabled := false
		for _, op := range Plan(ParseCfg(enterpriseCfg), u, f).Ops {
			if op.Key == "wireless.ap0.disabled" && op.Value == "1" {
				disabled = true
			}
			if op.Key == "wireless.ap0.auth_secret" && !op.Del {
				t.Fatal("unexpected RADIUS configuration")
			}
		}
		if !disabled {
			t.Errorf("BSS still active with %s", option)
		}
	}
	// also under a new name: Without the section the next plan would see no
	// conflict
	f.Sections = map[string]string{"wifi0": "radio0"}
	u := ParseUCI(strings.ReplaceAll(cur, "wireless.ap0", "wireless.unifi_radio0_1"))
	u["wireless.unifi_radio0_1.ssid"], u["wireless.unifi_radio0_1.eap_server"] = "old", "1"
	applyOps(t, u, Plan(ParseCfg(enterpriseCfg), u, f).Ops)
	if u["wireless.unifi_radio0_1.eap_server"] != "1" || u["wireless.unifi_radio0_1.disabled"] != "1" {
		t.Error("renamed: The section with the local settings is not just switched off")
	}
}

func TestEnterpriseVLANPolicy(t *testing.T) {
	radios := map[string]bool{"wifi0": true}
	f := Features{RADIUS: true, EAPSHA256: true, CCMP: radios, CMAC: radios, APVLAN: radios, DynamicVLAN: true}
	c := ParseCfg(enterpriseCfg)
	for _, k := range []string{"ip", "port", "secret"} {
		delete(c, "aaa.1.radius.acct.1."+k)
	}
	c["aaa.1.dynamic_vlan"] = "2"
	for _, tc := range []struct {
		network   string
		vids      []string
		supported bool
	}{
		{"", nil, false},                 // no tagged networks
		{"uow77", []string{"77"}, false}, // the WLAN itself is tagged
		{"", []string{"77"}, true},
	} {
		enc, opts, _ := enterprise(c, "1", "5g", tc.network, tc.vids, f)
		if (enc != "") != tc.supported {
			t.Errorf("network %q, VLANs %v: got encryption %q, want supported=%t", tc.network, tc.vids, enc, tc.supported)
		}
		if tc.supported && (opts["dynamic_vlan"] != "2" || opts["acct_secret"] != "") {
			t.Error("want mandatory VLAN assignment without accounting")
		}
	}
	c["aaa.1.dynamic_vlan"] = "0"
	if enc, _, _ := enterprise(c, "1", "5g", "uow77", nil, f); enc != "wpa3" {
		t.Error("fixed tagged network rejected")
	}
	c["aaa.1.wpa3.transition"] = "enabled"
	if enc, _, _ := enterprise(c, "1", "6g", "", nil, f); enc != "" {
		t.Error("transition mode on 6 GHz")
	}
}

func TestEnterpriseUnknownCiphers(t *testing.T) {
	c := ParseCfg(enterpriseCfg)
	f := Features{RADIUS: true, EAPSHA256: true}
	if enc, _, why := enterprise(c, "1", "5g", "", nil, f); enc != "wpa3" {
		t.Fatal(why)
	}
	f.CMAC = map[string]bool{"wifi0": false}
	if enc, _, _ := enterprise(c, "1", "5g", "", nil, f); enc != "" {
		t.Fatal("CMAC missing from reported list")
	}
}

func TestRadiusMACAuth(t *testing.T) {
	for _, security := range []string{"", "aaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-PSK\naaa.1.wpa.psk=example-personal\n"} {
		base := strings.Split(enterpriseCfg, "aaa.1.wpa=")[0] + security
		c := ParseCfg(base + "aaa.1.radius.macacl.status=enabled\naaa.1.radius.auth.1.ip=192.0.2.3\naaa.1.radius.auth.1.secret=example-local\n")
		u := ParseUCI(cur)
		u["wireless.ap0.auth_secret"] = "example-local"
		if enterpriseRequested(c, "aaa.1.") {
			t.Fatal("MAC authentication selected Enterprise")
		}
		for _, op := range Plan(c, u, Features{}).Ops {
			if strings.HasPrefix(op.Key, "wireless.ap0.auth_") || op.Key == "wireless.ap0.disabled" && op.Value == "1" {
				t.Error(op.Key)
			}
		}
	}
}

func TestRadiusOwnership(t *testing.T) {
	const k = "wireless.ap0."
	u := UCI{k + "acct_secret": "example-local", k + "acct_server": "192.0.2.2", k + "acct_port": "1813"}
	opts := map[string]string{"auth_secret": "example-managed", "auth_server": "192.0.2.1", "auth_port": "1812"}
	var r Result
	r.radiusOptions(u, k, opts)
	for _, op := range r.Ops {
		if strings.Contains(op.Key, "acct_") || strings.Contains(op.String(), "example-") {
			t.Fatal(op.Key)
		}
		u[op.Key] = op.Value
	}
	var cleanup Result
	cleanup.radiusOptions(u, k, nil)
	for _, op := range cleanup.Ops {
		if !op.Del || strings.Contains(op.String(), "example-") {
			t.Fatal(op.Key)
		}
		delete(u, op.Key)
	}
	if len(u) != 3 || u[k+"acct_secret"] != "example-local" || u[k+"auth_secret"] != "" {
		t.Fatal("local and managed options confused")
	}
	opts["acct_secret"] = "example-different"
	if !radiusConflict(u, "ap0", opts) {
		t.Fatal("would overwrite local accounting")
	}
}

func TestEnterpriseProbeFailure(t *testing.T) {
	c := ParseCfg(enterpriseCfg + `wireless.2.parent=wifi0
wireless.2.ssid=personal
aaa.2.wpa=2
aaa.2.wpa.key.1.mgmt=WPA-PSK
aaa.2.wpa.psk=example-personal
aaa.1.dynamic_vlan=1
`)
	u := ParseUCI(cur + `wireless.ap0.uow_radius='auth_server auth_secret'
wireless.ap0.auth_server='192.0.2.1'
wireless.ap0.auth_secret='example-auth'
wireless.ap0.dynamic_vlan='1'
wireless.uowppsk_ap0_v77=wifi-vlan
wireless.uowppsk_ap0_v77.iface='ap0'
wireless.uowppsk_ap0_v77.network='uow77'
network.uow77=interface
network.uowvlan77=device
`)
	delete(u, "wireless.ap0.key")
	u["wireless.ap0.encryption"] = "wpa3"
	f := Features{EnterpriseUnknown: true}
	personal := false
	for _, op := range Plan(c, u, f).Ops {
		if strings.HasPrefix(op.Key, "wireless.ap0.") || strings.Contains(op.Key, "uowppsk_ap0") || op.Key == "network.uow77" || op.Key == "network.uowvlan77" {
			t.Errorf("changed %s", op.Key)
		}
		if op.Key == "wireless.unifi_radio0_2.ssid" && op.Value == "personal" {
			personal = true
		}
	}
	if !personal {
		t.Fatal("failed probe blocked Personal WLAN")
	}
	c["wireless.1.ssid"] = "new"
	for _, op := range Plan(c, u, f).Ops {
		if strings.HasPrefix(op.Key, "wireless.unifi_radio0_1") {
			t.Errorf("created Enterprise WLAN: %s", op.Key)
		}
	}
	c["wireless.1.ssid"] = "home"
	c["wireless.1.status"] = "disabled"
	for _, op := range Plan(c, u, f).Ops {
		if op.Key == "wireless.ap0.disabled" && op.Value == "1" {
			return
		}
	}
	t.Error("ignored explicit disable")
}

func TestEnterpriseImplicitManagementCipher(t *testing.T) {
	c, u := ParseCfg(enterpriseCfg), ParseUCI(cur)
	const k = "wireless.ap0.ieee80211w_mgmt_cipher"
	u[k] = "BIP-GMAC-256"
	for _, op := range Plan(c, u, Features{RADIUS: true, EAPSHA256: true}).Ops {
		if op.Key == k && op.Del {
			return
		}
	}
	t.Fatal("local management cipher overrides default CMAC")
}

func TestMissingRadiusKeyManagement(t *testing.T) {
	c := ParseCfg(enterpriseCfg)
	delete(c, "aaa.1.wpa.key.1.mgmt")
	for _, f := range []Features{{RADIUS: true}, {EnterpriseUnknown: true}} {
		off := false
		for _, op := range Plan(c, ParseUCI(cur), f).Ops {
			if op.Key == "wireless.ap0.disabled" && op.Value == "1" {
				off = true
			}
			if op.Key == "wireless.ap0.encryption" {
				t.Error("changed encryption instead of leaving WLAN off")
			}
		}
		if !off {
			t.Error("kept WLAN on with stale Personal key")
		}
	}
}

func TestEnterpriseFT(t *testing.T) {
	c, u := liveEnterprise()
	f := knownFeatures
	f.R, f.FTEAP, f.FTRelay = true, true, true
	key := strings.Repeat("ab", 16)
	c["aaa.1.iapp_key"] = key
	check := func(on bool) {
		t.Helper()
		r := Plan(c, u, f)
		for _, op := range r.Ops {
			if strings.Contains(op.String(), key) {
				t.Fatal("controller key in plan")
			}
		}
		applyChanges(u, r.Ops)
		const k = "wireless.ap0."
		if u[k+"disabled"] == "1" || u[k+"auth_server"] != "192.0.2.1" {
			t.Fatal("lost the Enterprise WLAN")
		}
		if (u[k+"ieee80211r"] == "1") != on {
			t.Fatalf("want FT-EAP %v, notes %v", on, r.Notes)
		}
		for _, opt := range []string{"mobility_domain", "r0kh", "r1kh", "pmk_r1_push"} {
			if (u[k+opt] != "") != on {
				t.Errorf("%s, want present %v", opt, on)
			}
		}
	}

	check(false) // no VLAN policy
	c["aaa.1.dynamic_vlan"] = "0"
	check(true)
	check(true) // a second plan keeps the keys
	f.FTRelay = false
	check(false)
	f.FTRelay = true
	f.NoFTEAP = map[string]bool{"home": true}
	check(false)
	f.NoFTEAP = nil
	f.FTEAP = false
	check(false)
	f.FTEAP = true
	f.R = false
	check(false)
	f.R = true
	c["aaa.1.ft.status"] = "disabled"
	check(false)
	c["aaa.1.ft.status"] = "enabled"
	c["aaa.1.iapp_key"] = key + "\n"
	check(false)
	c["aaa.1.iapp_key"] = key

	c["wireless.2.devname"] = "wifi0ap1"
	c["bridge.2.devname"] = "br0.77"
	c["bridge.2.port.1.devname"] = "wifi0ap1"
	for _, mode := range []string{"wpa3", "wpa3-mixed", "wpa2"} {
		if mode == "wpa3-mixed" {
			c["aaa.1.wpa3.transition"], c["aaa.1.pmf.mode"] = "enabled", "1"
		}
		if mode == "wpa2" {
			c["aaa.1.wpa3.transition"], c["aaa.1.wpa3.support"] = "disabled", "disabled"
		}
		for _, v := range []string{"1", "2"} {
			c["aaa.1.dynamic_vlan"] = v
			f.FTVLANSSID = "Home"
			check(false)
			f.FTVLANSSID = "home"
			check(true)
			if u["wireless.ap0.encryption"] != mode || u["wireless.ap0.dynamic_vlan"] != v ||
				u["wireless.uowppsk_ap0_v77.network"] != "uow77" {
				t.Fatalf("changed %s or dynamic_vlan=%s", mode, v)
			}
			f.FTVLANSSID = ""
			check(false)
		}
	}
}
