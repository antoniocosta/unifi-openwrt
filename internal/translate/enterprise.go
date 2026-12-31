// SPDX-License-Identifier: GPL-2.0-or-later
package translate

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// radiusConflict checks for a local EAP server or options that would
// override auth_server, acct_server and their ports and secrets.
func radiusConflict(cur UCI, iface string, opts map[string]string) bool {
	k := "wireless." + iface + "."
	switch cur[k+"eap_server"] {
	case "", "0", "false", "off", "no":
	default:
		return true
	}
	for _, kind := range []string{"auth", "acct"} {
		for _, suffix := range []string{"_server_addr", "_server_port", "_server_shared_secret"} {
			if cur[k+kind+suffix] != "" {
				return true
			}
		}
	}
	// Never overwrite a hand-made option. Identical values can be used
	// without taking ownership of them.
	owned := strings.Fields(cur[k+"uow_radius"])
	for _, o := range radiusFields {
		old, exists := cur[k+o]
		if !exists || slices.Contains(owned, o) || old == opts[o] {
			continue
		}
		if strings.HasSuffix(o, "_server") && listEq(old, []string{opts[o]}) {
			continue
		}
		if opts[o] != "" {
			return true
		}
	}
	return false
}

// RADIUS MAC authentication can also put radius.auth on a Personal
// or open WLAN. Only the key management selects Enterprise.
func enterpriseRequested(c Cfg, a string) bool {
	for _, i := range indices(c, a+"wpa.key") {
		if strings.Contains(c[a+"wpa.key."+i+".mgmt"], "EAP") {
			return true
		}
	}
	return false
}

// keepEnterprise protects the station VLANs from the cleanup pass too.
// A Personal or open WLAN with the same SSID must not stay on air.
func keepEnterprise(cur UCI, iface string, keep map[string]bool) bool {
	key := "wireless." + iface
	enc, _, _ := strings.Cut(cur[key+".encryption"], "+")
	switch enc {
	case "wpa2", "wpa3", "wpa3-mixed":
		protect := func(k string) {
			keep[k] = true
			if net := cur[k+".network"]; isUowVLAN(net, "uow") {
				id := strings.TrimPrefix(net, "uow")
				keep["network."+net] = true
				keep["network.uowvlan"+id] = true
				keep["network.uowbv"+id] = true
			}
		}
		protect(key)
		for k, kind := range cur {
			if kind == "wifi-vlan" && cur[k+".iface"] == iface {
				protect(k)
			}
		}
		return true
	}
	return false
}

// enterprise returns the OpenWrt encryption, RADIUS options and a note.
// UniFi sends WPA-EAP even for WPA3-only. netifd builds wpa_key_mgmt
// from the encryption mode and PMF.
func enterprise(c Cfg, n, band, network string, vids []string, f Features) (string, map[string]string, string) {
	a, w := "aaa."+n+".", "wireless."+n+"."
	radio := c[w+"parent"]
	fail := func(reason string) (string, map[string]string, string) { return "", nil, reason }
	if !f.RADIUS {
		return fail("[WPA-EAP] is not supported by this hostapd (needs RADIUS)")
	}
	if c[a+"wpa"] != "2" || c[a+"wpa.key.1.mgmt"] != "WPA-EAP" || len(indices(c, a+"wpa.key")) != 1 ||
		c[a+"wpa.1.pairwise"] != "CCMP" || c[a+"wpa.psk_file.status"] == "enabled" ||
		c[a+"radius.macacl.status"] == "enabled" {
		return fail("unsupported Enterprise security settings")
	}
	for _, prefix := range []string{a, w} {
		switch c[prefix+"is_guest"] {
		case "true", "enabled", "1":
			return fail("guest Enterprise policy is unsupported")
		}
	}
	mode := "wpa2"
	pm := pmf(c[a+"pmf.status"], c[a+"pmf.mode"])
	switch c[a+"wpa3.support"] {
	case "enabled":
		mode = "wpa3"
		switch c[a+"wpa3.transition"] {
		case "enabled":
			mode = "wpa3-mixed"
		case "", "disabled":
			if pm != "2" {
				return fail("WPA3 Enterprise requires mandatory PMF")
			}
		default:
			return fail("unknown WPA3 transition setting")
		}
		if pm == "0" || !f.EAPSHA256 {
			return fail("WPA3 Enterprise requires PMF and EAP-SHA256 support")
		}
	case "", "disabled":
		if v := c[a+"wpa3.transition"]; v != "" && v != "disabled" {
			return fail("inconsistent WPA3 transition setting")
		}
	default:
		return fail("unknown WPA3 mode")
	}
	if band == "6g" && mode != "wpa3" {
		return fail("6 GHz requires WPA3 Enterprise")
	}
	cipher := c[a+"pmf.cipher"]
	ccmp, knownCCMP := f.CCMP[radio]
	cmac, knownCMAC := f.CMAC[radio]
	if knownCCMP && !ccmp || pm != "0" && (knownCMAC && !cmac || cipher != "" && cipher != "AES-128-CMAC") {
		return fail("Enterprise cipher support not confirmed for this radio")
	}
	opts := map[string]string{}
	for _, kind := range []string{"auth", "acct"} {
		prefix := a + "radius." + kind
		ids := indices(c, prefix)
		if kind == "acct" && len(ids) == 0 {
			continue
		}
		p := prefix + ".1."
		ip, err := netip.ParseAddr(c[p+"ip"])
		port, portErr := strconv.ParseUint(c[p+"port"], 10, 16)
		secret := c[p+"secret"]
		if len(ids) != 1 || ids[0] != "1" || err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() ||
			portErr != nil || port == 0 || secret == "" || strings.TrimSpace(secret) != secret ||
			strings.ContainsFunc(secret, unicode.IsControl) || strings.ContainsAny(secret, "'\\") {
			return fail("invalid or unsupported RADIUS " + kind + " configuration")
		}
		opts[kind+"_server"] = ip.String()
		opts[kind+"_port"] = strconv.Itoa(int(port))
		opts[kind+"_secret"] = secret
	}
	switch v := c[a+"dynamic_vlan"]; v {
	case "", "0":
	case "1", "2":
		if network != "" || len(vids) == 0 || !f.APVLAN[radio] || !f.DynamicVLAN || f.RequiresPSKFile {
			return fail("dynamic RADIUS VLAN needs a native WLAN, AP/VLAN and known tagged networks")
		}
		opts["dynamic_vlan"] = v
	default:
		return fail("unknown RADIUS VLAN policy")
	}
	return mode, opts, ""
}

var radiusFields = []string{"auth_server", "auth_port", "auth_secret", "acct_server", "acct_port", "acct_secret"}

// radiusOptions replaces the server lists and removes old settings when
// the WLAN changes security. Mark deletions secret too: Op prints Old.
func (r *Result) radiusOptions(cur UCI, k string, opts map[string]string) {
	// An existing wifi-iface can have any name. Remember just the names
	// of the options we wrote, in the same UCI transaction as the options.
	marker := k + "uow_radius"
	owned := strings.Fields(cur[marker])
	var next []string
	for _, o := range radiusFields {
		old, ok := cur[k+o]
		val := opts[o]
		if ok && !slices.Contains(owned, o) {
			continue
		}
		if val != "" {
			next = append(next, o)
		}
		if !ok && val == "" {
			continue
		}
		op := Op{Key: k + o, Old: old, Secret: strings.HasSuffix(o, "_secret")}
		if val == "" {
			op.Del = true
		} else if strings.HasSuffix(o, "_server") {
			op.List = []string{val}
			if listEq(old, op.List) {
				continue
			}
		} else {
			if old == val {
				continue
			}
			op.Value = val
		}
		r.Ops = append(r.Ops, op)
	}
	if v := strings.Join(next, " "); v != cur[marker] {
		r.Ops = append(r.Ops, Op{Key: marker, Old: cur[marker], Value: v, Del: v == ""})
	}
}

// A fast transition skips the RADIUS login. On a dynamic VLAN the
// new AP must get the assignment from the old one. Require the
// administrator to name the WLAN on which to try this.
func enterpriseFTProblem(cfg Cfg, a, ssid string, f Features) string {
	if f.FTEAPOff {
		return "not switched on (ft_eap)"
	}
	switch cfg[a+"dynamic_vlan"] {
	case "0":
	case "1", "2":
		if ssid == "" || f.FTVLANSSID != ssid {
			return "dynamic VLAN needs -ft-vlan-ssid"
		}
	default:
		return "unknown VLAN policy"
	}
	switch {
	case !f.EnterpriseUnknown && !f.FTEAP:
		return "hostapd or the Wi-Fi script lacks FT-EAP"
	case !f.FTRelay:
		return "the fast roaming relay is not running"
	case !ftKey.MatchString(cfg[a+"iapp_key"]):
		return "missing or invalid controller key"
	case f.NoFTEAP[ssid]:
		return "another AP of this WLAN does not offer it"
	}
	return ""
}

// A failed probe can delay a new configuration. It must not extend
// permission to use the old key or a withdrawn VLAN assignment.
func keepEnterpriseFT(cfg Cfg, a, ssid string, f Features, cur UCI, k string) bool {
	if cfg[a+"ft.status"] != "enabled" || enterpriseFTProblem(cfg, a, ssid, f) != "" || cmp.Or(cur[k+"dynamic_vlan"], "0") != cfg[a+"dynamic_vlan"] {
		return false
	}
	// Do not keep fast roaming with the previous authentication server.
	auth := a + "radius.auth.1."
	if len(indices(cfg, a+"radius.auth")) != 1 || !listEq(cur[k+"auth_server"], []string{cfg[auth+"ip"]}) ||
		cur[k+"auth_port"] != cfg[auth+"port"] || cur[k+"auth_secret"] != cfg[auth+"secret"] {
		return false
	}
	for opt, list := range ftHolders(cfg[a+"iapp_key"]) {
		if !listEq(cur[k+opt], list) {
			return false
		}
	}
	return true
}

func (r *Result) clearEnterpriseFT(cur UCI, k string) {
	if old, ok := cur[k+"ieee80211r"]; ok {
		r.Ops = append(r.Ops, Op{Key: k + "ieee80211r", Del: true, Old: old})
	}
	r.Ops = append(r.Ops, clearFT(cur, k)...)
}
