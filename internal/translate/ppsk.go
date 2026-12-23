// SPDX-License-Identifier: GPL-2.0-or-later

package translate

import (
	"encoding/hex"
	"strconv"
	"strings"
)

type privateKey struct{ index, key, vid string }

// nil means ordinary security. An error must never fall through to wpa.psk.
func privateKeys(c Cfg, n, enc, network string, f Features) ([]privateKey, string) {
	a, w := "aaa."+n+".", "wireless."+n+"."
	p := a + "wpa.psk_file."
	status := c[p+"status"]
	const invalid = "invalid or unsupported WPA2 private key configuration"
	for field := range c {
		suffix, ok := strings.CutPrefix(field, p)
		if !ok || suffix == "status" {
			continue
		}
		idx, opt, ok := strings.Cut(suffix, ".")
		if _, err := strconv.Atoi(idx); !ok || err != nil || (opt != "psk" && opt != "vlanid") {
			return nil, invalid
		}
	}
	ids := indices(c, strings.TrimSuffix(p, "."))
	if len(ids) == 0 && (status == "" || status == "disabled") {
		return nil, ""
	}
	if status != "enabled" || enc != "psk2+ccmp" || c[a+"dynamic_vlan"] != "1" || len(ids) == 0 {
		return nil, invalid
	}
	if f.RequiresPSKFile {
		return nil, "netifd requires an explicit PSK file for a keyless PPSK WLAN"
	}
	// Guest filters only cover the parent VAP.
	for _, prefix := range []string{a, w} {
		switch c[prefix+"is_guest"] {
		case "true", "enabled", "1":
			return nil, "guest policy is unsupported with PPSK"
		}
	}
	seen := map[string]bool{}
	var keys []privateKey
	for _, i := range ids {
		n, e := strconv.Atoi(i)
		k := c[p+i+".psk"]
		v, tagged := c[p+i+".vlanid"]
		if e != nil || n < 1 || strconv.Itoa(n) != i || tagged && (!validVLANID(v) || v == "1") || len(k) < 8 || len(k) > 64 || strings.TrimSpace(k) != k || strings.ContainsAny(k, "\x00\r\n'\\") {
			return nil, invalid
		}
		if !tagged && network != "" {
			return nil, "PPSK without vlanid on a tagged WLAN is ambiguous"
		}
		if len(k) == 64 {
			if _, err := hex.DecodeString(k); err != nil {
				return nil, invalid
			}
			k = strings.ToLower(k)
		}
		if seen[k] {
			return nil, invalid
		}
		seen[k] = true
		keys = append(keys, privateKey{i, k, v})
	}
	// A nil map means the AP could not be read just now: Not a reason to
	// switch a working WLAN off.
	if hasTaggedKey(keys) && f.APVLAN != nil && !f.APVLAN[c[w+"parent"]] {
		return nil, "tagged PPSK requires AP/VLAN support, not confirmed by iw phy for this radio"
	}
	return keys, ""
}

func hasTaggedKey(keys []privateKey) bool {
	for _, k := range keys {
		if k.vid != "" {
			return true
		}
	}
	return false
}

// Let netifd generate the per-BSS PSK file and attach AP/VLAN interfaces.
// All changes travel in the same UCI batch as the WLAN and its bridges.
func (r *Result) planPrivateKeys(cur UCI, iface string, keys []privateKey, keep map[string]bool) {
	base := "wireless." + iface + "."
	section := func(name, kind string, opts map[string]string) {
		s := "wireless.uowppsk_" + iface + "_" + name
		if keep[s] {
			return
		}
		keep[s] = true
		if cur[s] != kind {
			r.Ops = append(r.Ops, Op{Key: s, Value: kind})
		}
		opts["iface"] = iface
		for key, val := range opts {
			if cur[s+"."+key] != val {
				r.Ops = append(r.Ops, Op{Key: s + "." + key, Value: val, Old: cur[s+"."+key], Secret: key == "key"})
			}
		}
		if opts["vid"] == "" && cur[s+".vid"] != "" {
			r.Ops = append(r.Ops, Op{Key: s + ".vid", Del: true})
		}
	}
	for _, opt := range []string{"key", "wpa_psk_file", "vlan_file"} {
		if _, ok := cur[base+opt]; ok {
			r.Ops = append(r.Ops, Op{Key: base + opt, Del: true, Secret: true})
		}
	}
	for _, p := range keys {
		opts := map[string]string{"key": p.key}
		if p.vid != "" {
			opts["vid"] = p.vid
			section("v"+p.vid, "wifi-vlan", map[string]string{"vid": p.vid, "name": "v" + p.vid, "network": "uow" + p.vid})
		}
		section("s"+p.index, "wifi-station", opts)
	}
}

func removePrivateKeys(cur UCI, keep map[string]bool) []Op {
	var ops []Op
	for s, kind := range cur {
		if !strings.HasPrefix(s, "wireless.uowppsk_") || strings.Count(s, ".") != 1 || keep[s] || (kind != "wifi-station" && kind != "wifi-vlan") {
			continue
		}
		ops = append(ops, Op{Key: s, Del: true})
		iface := cur[s+".iface"]
		if iface != "" && !keep["wireless."+iface] && cur["wireless."+iface+".dynamic_vlan"] == "1" {
			ops = append(ops, Op{Key: "wireless." + iface + ".dynamic_vlan", Del: true})
			keep["wireless."+iface] = true
		}
	}
	return ops
}
