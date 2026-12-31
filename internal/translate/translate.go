// SPDX-License-Identifier: GPL-2.0-or-later

// Package translate turns a UniFi AP system_cfg into OpenWrt UCI wireless
// settings and diffs them against the AP's current UCI.
//
// Log-only first: Plan returns the changes; nothing here applies them.
// Secrets (passphrases) are never printed, nor anything worked out from them.
package translate

import (
	"cmp"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Cfg is system_cfg as key -> value.
type Cfg map[string]string

func ParseCfg(text string) Cfg {
	c := Cfg{}
	for _, line := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(k, "#") {
			c[strings.TrimSpace(k)] = v
		}
	}
	return c
}

// UCI is `uci show wireless` as key -> value (quotes stripped).
type UCI map[string]string

func ParseUCI(text string) UCI {
	u := UCI{}
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.Count(v, "'") > 2 {
			u[k] = v // a list: keep `'a' 'b'` as printed
		} else {
			u[k] = strings.Trim(v, "'")
		}
	}
	return u
}

// Op is one UCI change.
type Op struct {
	List   []string // set a list option: replaces all values (Value unused)
	Del    bool
	Key    string // e.g. wireless.radio1.htmode
	Value  string
	Old    string
	Secret bool
}

func (o Op) String() string {
	// Root can put any hostapd option there, a RADIUS secret too
	if strings.HasSuffix(o.Key, ".hostapd_bss_options") && o.Old != "" {
		o.Old = "<hidden>"
	}
	if o.List != nil {
		if o.Secret {
			return fmt.Sprintf("uci set list %s=<hidden>   (%d value(s))", o.Key, len(o.List))
		}
		return fmt.Sprintf("uci set list %s=%q   (was %q)", o.Key, o.List, o.Old)
	}
	if o.Del {
		return fmt.Sprintf("uci delete %s   (was %s)", o.Key, mask(o.Old, o.Secret))
	}
	if o.Old == "" {
		return fmt.Sprintf("uci set %s=%s   (new)", o.Key, mask(o.Value, o.Secret))
	}
	return fmt.Sprintf("uci set %s=%s   (was %s)", o.Key, mask(o.Value, o.Secret), mask(o.Old, o.Secret))
}

func mask(v string, secret bool) string {
	if !secret || v == "" {
		return "'" + v + "'"
	}
	// nothing derived from the value: Even a short hash lets whoever reads
	// the log test guesses against it
	return "<secret>"
}

// Result is the plan plus what was deliberately not translated.
type Result struct {
	Ops       []Op
	Notes     []string   // decisions and clamps worth reading
	Skipped   []string   // system_cfg sections not handled (yet)
	Schedules []Schedule // WLAN broadcast schedules (the AP enforces them)
	// ACLs: the wanted MAC filter of every planned WLAN section, changed or
	// not (openwrt.LiveACL decides from it whether a plan can be applied
	// without a Wi-Fi reload).
	ACLs []ACL
	// EnterpriseDeferred: an Enterprise WLAN was kept as it is or left off
	// only because the AP's capabilities could not be read, and why. Empty
	// when no WLAN is waiting for them.
	EnterpriseDeferred string
	NoRadios           bool // no plan, including schedules and ACLs
	WiredOnly          bool // system and management IP settings only
}

// ACL is the MAC filter a WLAN section should have.
type ACL struct {
	Section string   // UCI wifi-iface section, e.g. "unifi_radio0_4"
	Policy  string   // "deny", "allow", or "" (no filter: no macfilter option)
	MACs    []string // lower case; empty for ""
}

// AutoChannel is a channel chosen by the daemon for a radio on "auto".
type AutoChannel struct {
	Channel int    `json:"channel"`
	HTMode  string `json:"htmode"` // the UCI htmode the channel was chosen for
}

// handled lists system_cfg top-level sections the translator reads.
var handled = map[string]bool{"qos": true, "bandsteering": true, "radio": true, "aaa": true, "wireless": true, "system": true, "locale": true, "ntpclient": true, "macacl": true, "users": true, "netconf": true, "dhcpc": true, "route": true, "resolv": true, "syslog": true, "ledbar": true, "snmp": true, "stamgr": true, "vlan": true, "bridge": true, "switch": true}

// Handled reports whether a system_cfg section (the part of a key before
// the first dot) is translated.
func Handled(section string) bool { return handled[section] }

// Features is what the AP's software supports (see openwrt.Client.Features).
type Features struct {
	APAddr       string         // address the daemon reaches the AP on (static IPs must keep it)
	UplinkPort   string         // explicit uplink port (-uplink-port) for tagged VLAN bridges; empty = first br-lan port
	SwitchUplink string         // trusted uplink port (-uplink-port or gateway FDB) for switch-port / bridge-vlan management
	SwitchPorts  map[int]string // UniFi port_idx -> OpenWrt netdev name for downlink Ethernet ports (switch section)
	K, V, R      bool
	// Force11k: 802.11k on for every WLAN, whatever the controller sends
	// (-force-11k). The controller's WLAN field rrm_enabled has no switch
	// in its UI, so system_cfg says 11k.status=disabled unless it was set
	// through the API. Still needs K.
	Force11k bool
	// Phys: the radio names we report to the controller and their band
	// ("wifi0" -> "2g"). When set, system_cfg radios with other names are
	// ignored (the controller can remember radios that do not exist).
	Phys map[string]string
	// Sections: the UCI wifi-device behind each reported radio name. With
	// two radios in one band (5 GHz low and high) each name keeps its own
	// device; without it a band maps to its first wifi-device.
	Sections map[string]string
	// AllowWiredOnly after the daemon has waited for radio discovery.
	AllowWiredOnly bool
	// TxPower: the {min, max} dBm the hardware offers per reported radio
	// name for the current country; the controller's medium/low modes are
	// relative to the max. Unknown radios keep the maximum (and a note).
	TxPower map[string][2]int
	// AutoChannel: per UCI wifi-device, the channel the daemon chose after
	// hostapd's automatic selection failed on that radio (openwrt/acs.go).
	// Used while the controller asks for "auto" with the same htmode.
	AutoChannel map[string]AutoChannel
	// FTRelay: the daemon can relay 802.11r key-exchange frames between
	// hostapd and UniFi APs on this AP (internal/ftrelay). Only then a WLAN
	// with fast roaming gets the controller's mobility domain and key;
	// without, it keeps OpenWrt's own, and clients do a full login when
	// they move between this AP and a UniFi AP.
	FTRelay    bool
	FTVLANSSID string // opt in one dynamic RADIUS WLAN to FT-EAP
	// FTEAPOff: -ft-eap is not given. Enterprise WLANs keep the full
	// RADIUS login on every roam, as before FT-EAP existed.
	FTEAPOff bool
	// A configured peer offers the base key type without its fast-roaming
	// variant. Leave that variant off too (see openwrt.RoamingPeers).
	NoFTPSK, NoFTSAE, NoFTEAP map[string]bool
	// SplitBSSOptions: The AP's Wi-Fi scripts cut a hostapd_bss_options
	// entry at every space (the shell scripts, OpenWrt up to 24.10), so an
	// entry may hold one word only.
	SplitBSSOptions bool

	// RequiresPSKFile: legacy netifd rejects keyless BSSes before it
	// sets the default path for the generated station key file.
	RequiresPSKFile bool

	// APVLAN maps controller radio names to advertised AP/VLAN support.
	// If the radios could not be read, PPSK skips the check. Dynamic
	// RADIUS VLANs need confirmed AP/VLAN support.
	APVLAN map[string]bool

	// EAPSHA256 and FTEAP need support in both hostapd and netifd.
	RADIUS, EAPSHA256, FTEAP, DynamicVLAN bool
	EnterpriseUnknown                     bool            // a failed probe says nothing about Enterprise support
	ProbeError                            string          // why EnterpriseUnknown is set, for the log
	NoRadios                              bool            // the AP was read but showed no radio, not even one switched off
	CCMP, CMAC                            map[string]bool // per radio, like APVLAN
}

// Plan computes the UCI changes that make the AP match system_cfg. Settings
// the AP cannot honour are clamped (left off) and noted.
func Plan(cfg Cfg, cur UCI, f Features) Result {
	// During a netifd restart no radio may be visible. An empty wanted
	// set would disable every WLAN and remove its managed RADIUS options.
	if f.NoRadios {
		if f.AllowWiredOnly && !hasWireless(cur) {
			r := Result{WiredOnly: true}
			r.Ops = append(r.Ops, planSystem(cfg, cur, &r)...)
			r.Ops = append(r.Ops, planNetwork(cfg, cur, f.APAddr, &r)...)
			sort.SliceStable(r.Ops, func(i, j int) bool { return r.Ops[i].Key < r.Ops[j].Key })
			return r
		}
		return Result{NoRadios: true, Notes: []string{"AP reported no radios, skipping plan"}}
	}
	var r Result
	radios := apRadios(cur) // band -> uci radio section
	phyBand := map[string]string{}

	// --- radios ---
	for _, n := range indices(cfg, "radio") {
		p := "radio." + n + "."
		phy := cfg[p+"phyname"]
		mode := cfg[p+"ieee_mode"]
		band := "5g"
		if strings.Contains(mode, "ng") || phy == "wifi0" && !strings.Contains(mode, "na") {
			band = "2g"
		}
		if f.Phys != nil {
			b, ok := f.Phys[phy]
			if !ok {
				r.Notes = append(r.Notes, fmt.Sprintf("radio.%s (%s): not a radio this AP reports, ignored", n, phy))
				continue
			}
			band = b
		}
		phyBand[phy] = band
		sec, ok := radios[band]
		if s := f.Sections[phy]; s != "" {
			sec, ok = s, true
		}
		if !ok {
			r.Notes = append(r.Notes, fmt.Sprintf("radio.%s (%s, %s): no %s radio on this AP, skipped", n, phy, mode, band))
			continue
		}
		k := "wireless." + sec + "."
		want := map[string]string{}
		if cfg[p+"status"] == "disabled" {
			want["disabled"] = "1"
		} else {
			want["disabled"] = "0"
		}
		if ch := cfg[p+"channel"]; ch != "" {
			want["channel"] = ch // "auto" or a number
		}
		if ht := htmode(mode, cur[k+"htmode"]); ht != "" {
			want["htmode"] = ht
		}
		// Automatic channel on 2.4 GHz: 1, 6 or 11, as a UniFi AP chooses. hostapd
		// left alone also takes 12 and 13 where the country allows them.
		const auto24 = "1 6 11"
		if band == "2g" && want["channel"] == "auto" {
			want["channels"] = auto24
		} else if cur[k+"channels"] == auto24 && want["channel"] != "" {
			r.Ops = append(r.Ops, Op{Del: true, Key: k + "channels", Old: auto24})
		}
		if a, has := f.AutoChannel[sec]; has && a.Channel > 0 && want["channel"] == "auto" {
			ht := want["htmode"]
			if ht == "" {
				ht = cur[k+"htmode"]
			}
			if ht == a.HTMode {
				want["channel"] = strconv.Itoa(a.Channel)
				r.Notes = append(r.Notes, fmt.Sprintf("radio %s: automatic channel asked for, but hostapd's channel selection failed on this radio: channel %d, chosen by the daemon", sec, a.Channel))
			}
		}
		if cc, raw := countryCode(cfg[p+"countrycode"], cfg["radio.countrycode"]); cc != "" {
			want["country"] = cc
		} else if raw != "" {
			r.Notes = append(r.Notes, fmt.Sprintf("radio %s: unknown country code %q from the controller: country left as it is", sec, raw))
		}
		tp, tpMode := cfg[p+"txpower"], cfg[p+"txpower_mode"]
		// txpower keeps a stale number in the auto/high/medium/low modes;
		// only "custom" (or an older controller sending no mode) uses it.
		// Medium and low are maximum minus 6 / 12 dB: Ubiquiti does not
		// publish its values, this approximates the range genuine APs use.
		offset := map[string]int{"medium": 6, "low": 12}[tpMode]
		switch {
		case offset > 0:
			if rng, ok := f.TxPower[phy]; ok && rng[1] > 0 {
				want["txpower"] = strconv.Itoa(max(rng[1]-offset, rng[0], 1))
			} else {
				r.Notes = append(r.Notes, fmt.Sprintf("radio %s: txpower mode %s needs the radio's maximum power, which is unknown: left at maximum", sec, tpMode))
			}
		case tpMode == "custom" || tpMode == "":
			if _, err := strconv.Atoi(tp); err == nil {
				want["txpower"] = tp
			}
		}
		if _, ok := want["txpower"]; !ok {
			// auto, high, unusable values and unknown maximum: maximum power
			if cur[k+"txpower"] != "" {
				r.Ops = append(r.Ops, Op{Del: true, Key: k + "txpower", Old: cur[k+"txpower"]})
			}
		}
		r.Ops = append(r.Ops, diff(k, want, cur, nil)...)
	}

	// --- WLANs: aaa.N (security) + wireless.N (vap) per radio ---
	type iface struct{ ssid, device string }
	type wlan struct {
		n, band, ssid, sec string
		enc, note, ifs     string // ifs: its section now, "" = none
		keys               []privateKey
		radius             map[string]string // Enterprise only
		unknown            bool              // Enterprise, and the capabilities could not be read
	}
	var wlans []wlan
	wanted := map[iface]int{} // -> index in wlans
	held := map[string]bool{} // sections taken by a wanted WLAN
	reused := map[string]bool{}
	unplaced := map[string]bool{} // SSIDs listed for a radio that is not here now
	conflict := map[string]bool{} // sections with local settings that keep a WLAN off
	keepSections := map[string]bool{}
	vlanNet, requested := vlanNetworks(cfg, f)
	var vlanPlan Result
	vlanOps, vids := planVLANs(cfg, cur, f, &vlanPlan, requested)
	radioRates := map[string][]wlanRate{}
	for _, n := range indices(cfg, "wireless") {
		w := "wireless." + n + "."
		if meshVAP(cfg, w) {
			r.Notes = append(r.Notes, fmt.Sprintf("wireless.%s: mesh/uplink vap, not translated (serving mesh children is not supported; the wireless uplink is the mesh_uplink watcher)", n))
			continue
		}
		if cfg[w+"element_adopt"] == "enabled" {
			// UniFi's hidden adoption SSID (new UniFi devices join it to be
			// adopted over Wi-Fi). Translated like any WLAN; it is hidden.
			r.Notes = append(r.Notes, fmt.Sprintf("wireless.%s: element-adopt hidden SSID %q", n, wlanSSID(cfg, n)))
		}
		band, known := phyBand[cfg[w+"parent"]]
		sec, ok := radios[band]
		if s := f.Sections[cfg[w+"parent"]]; s != "" {
			sec, ok = s, true
		}
		if !known || !ok {
			r.Notes = append(r.Notes, fmt.Sprintf("wireless.%s (%q on %s): radio not on this AP, ignored", n, wlanSSID(cfg, n), cfg[w+"parent"]))
			unplaced[wlanSSID(cfg, n)] = true
			continue
		}
		ssid := wlanSSID(cfg, n)
		// One WLAN per SSID and radio: The rest of the daemon tells WLANs
		// apart by these two.
		wl := wlan{n: n, band: band, ssid: ssid, sec: sec}
		if i, dup := wanted[iface{ssid, sec}]; dup {
			if preferWLAN(cfg, vlanNet, wlans[i].n, n) == n {
				wl, wlans[i] = wlans[i], wl
			}
			r.Notes = append(r.Notes, fmt.Sprintf("wireless.%s (%q on %s): same SSID and radio as wireless.%s, ignored", wl.n, ssid, sec, wlans[i].n))
			continue
		}
		wanted[iface{ssid, sec}] = len(wlans)
		wlans = append(wlans, wl)
	}
	for i := range wlans {
		wl := &wlans[i]
		w, a := "wireless."+wl.n+".", "aaa."+wl.n+"."
		disabled := cfg[w+"status"] == "disabled" || cfg[a+"status"] == "disabled"
		network := vlanNet[cfg[w+"devname"]]
		wl.enc, wl.note = encryption(cfg, a)
		if enterpriseRequested(cfg, a) {
			if f.EnterpriseUnknown && cfg[a+"wpa.key.1.mgmt"] == "WPA-EAP" && !disabled {
				wl.unknown = true
				wl.enc, wl.note = "", "Enterprise capabilities unknown, off until they are known"
			} else {
				wl.enc, wl.radius, wl.note = enterprise(cfg, wl.n, wl.band, network, vids, f)
				if wl.radius != nil && network != "" && !slices.Contains(vids, strings.TrimPrefix(network, "uow")) {
					wl.enc, wl.note = "", "Enterprise VLAN has no usable uplink"
				}
			}
		}
		var problem string
		wl.keys, problem = privateKeys(cfg, wl.n, wl.enc, network, f)
		if problem != "" {
			wl.enc, wl.note = "", problem
		}
		off := wl.enc == "" && !wl.unknown || disabled
		wl.ifs = findIface(cur, wl.sec, wl.ssid, !off && cfg[w+"schedule_enabled"] != "enabled")
		if wl.ifs != "" {
			held[wl.ifs] = true
		}
	}
	// Every WLAN that already has a section is known now, so a new one can
	// not take the section of another.
	for _, wl := range wlans {
		n, band, ssid, sec := wl.n, wl.band, wl.ssid, wl.sec
		enc, note, ifs, keys := wl.enc, wl.note, wl.ifs, wl.keys
		w, a := "wireless."+n+".", "aaa."+n+"."
		radius, network := wl.radius, vlanNet[cfg[w+"devname"]]
		if wl.unknown {
			r.EnterpriseDeferred = cmp.Or(f.ProbeError, "unknown cause")
			if keepEnterprise(cur, ifs, keepSections) {
				k := "wireless." + ifs + "."
				if cur[k+"uow_radius"] != "" && cur[k+"ieee80211r"] == "1" && !keepEnterpriseFT(cfg, a, ssid, f, cur, k) {
					r.clearEnterpriseFT(cur, k)
					r.Notes = append(r.Notes, fmt.Sprintf("wireless.%s: Enterprise capabilities unknown, removing FT-EAP only", n))
				} else {
					r.Notes = append(r.Notes, fmt.Sprintf("wireless.%s: Enterprise capabilities unknown, leaving WLAN unchanged", n))
				}
				// The WLAN still counts for what is planned outside its
				// section. A disabled one without uow_radius was left off
				// by an earlier plan: A schedule must not turn it on.
				if k := "wireless." + ifs; cur[k+".disabled"] != "1" || cur[k+".uow_radius"] != "" {
					if sched := wlanSchedule(cfg, w, ifs); sched != nil {
						r.Schedules = append(r.Schedules, *sched)
					}
					sup, basic := wlanRates(cfg, w, band)
					radioRates[sec] = append(radioRates[sec], wlanRate{ssid, sup, basic, band})
					r.ACLs = append(r.ACLs, ACLsFromUCI(cur, []string{ifs})...)
				}
				continue
			}
		}
		target := ifs // the section it gets
		if target == "" {
			// A WLAN's number can change between configs, so another WLAN
			// may live in the section of this number. The names after it
			// (unifi_radio0_2x2, x3, ...) are never the first choice of any
			// WLAN.
			base := fmt.Sprintf("unifi_%s_%s", sec, n)
			target = base
			taken := func(s string) bool { // also a duplicate of another WLAN
				_, dup := wanted[iface{cur["wireless."+s+".ssid"], cur["wireless."+s+".device"]}]
				return held[s] || dup
			}
			// The schedule script may switch a section on before its new
			// settings are written: No old extra section for such a WLAN.
			old := func(s string) bool {
				return s != base && cfg[w+"schedule_enabled"] == "enabled" && cur["wireless."+s+".disabled"] == "1"
			}
			for i := 2; taken(target) || old(target); i++ {
				target = fmt.Sprintf("%sx%d", base, i)
			}
		}
		// A renamed WLAN may reuse the section for the same wireless.N.
		if radius != nil && radiusConflict(cur, target, radius) {
			enc, note = "", "local authentication settings conflict with external RADIUS"
			conflict[target] = true
		}
		if enc == "" {
			// Never broadcast a WLAN with a different security type than
			// the one configured: leave it off (and do not create it).
			r.Notes = append(r.Notes, fmt.Sprintf("wireless.%s (%q on %s): %s: left off", n, ssid, sec, note))
			if ifs != "" && cur["wireless."+ifs+".uow_radius"] != "" {
				r.clearEnterpriseFT(cur, "wireless."+ifs+".")
				r.radiusOptions(cur, "wireless."+ifs+".", nil)
			}
			if ifs != "" && cur["wireless."+ifs+".disabled"] != "1" {
				r.Ops = append(r.Ops, Op{Key: "wireless." + ifs + ".disabled", Value: "1", Old: cur["wireless."+ifs+".disabled"]})
			}
			continue
		}
		if ifs == "" {
			ifs = target
			held[ifs] = true
			if cur["wireless."+ifs] == "wifi-iface" {
				// A rename can keep the same wireless.N. Cleanup below
				// still sees the old SSID on the section we just chose.
				reused[ifs] = true
			} else {
				r.Notes = append(r.Notes, fmt.Sprintf("new wifi-iface %s for %q on %s", ifs, ssid, sec))
				r.Ops = append(r.Ops, Op{Key: "wireless." + ifs, Value: "wifi-iface"})
			}
		}
		k := "wireless." + ifs + "."
		if old, has := cur[k+duplicateOpt]; has {
			r.Ops = append(r.Ops, Op{Del: true, Key: k + duplicateOpt, Old: old})
		}
		sched := wlanSchedule(cfg, w, ifs)
		want := map[string]string{
			"device": sec, "mode": "ap", "network": "lan", "ssid": ssid,
			"disabled": boolStr(cfg[w+"status"] == "disabled" || cfg[a+"status"] == "disabled"),
			"hidden":   boolStr(cfg[w+"hide_ssid"] == "true" || cfg[a+"hide_ssid"] == "true"),
			"isolate":  boolStr(cfg[w+"l2_isolation"] == "enabled"),
			"uapsd":    boolStr(cfg[w+"uapsd"] == "enabled"), // OpenWrt default 1, UniFi default off
		}
		if network != "" {
			want["network"] = network
		}
		if sched != nil && want["disabled"] == "0" {
			// the AP's schedule script owns "disabled" for this WLAN
			delete(want, "disabled")
			r.Schedules = append(r.Schedules, *sched)
		}
		want["encryption"] = enc
		if note != "" && !strings.Contains(cur[k+"encryption"], "sae") && strings.Contains(note, "WPA3") {
			note = "" // nothing to lose: the interface had no WPA3
		}
		if note != "" {
			r.Notes = append(r.Notes, fmt.Sprintf("%s (%q on %s): %s", ifs, ssid, sec, note))
		}
		if enc != "none" {
			want["ieee80211w"] = pmf(cfg[a+"pmf.status"], cfg[a+"pmf.mode"])
		}
		ft := cfg[a+"ft.status"] == "enabled"
		if radius != nil && want["disabled"] == "1" {
			ft = false
		}
		if ft && radius != nil && f.R {
			if reason := enterpriseFTProblem(cfg, a, ssid, f); reason != "" {
				ft = false
				r.Notes = append(r.Notes, fmt.Sprintf("%s: FT-EAP left off: %s", ifs, reason))
			}
		}
		for _, x := range []struct {
			opt, what string
			on, ok    bool
		}{
			{"ieee80211r", "802.11r (fast roaming)", ft, f.R},
			{"ieee80211k", "802.11k", cfg[a+"11k.status"] == "enabled" || f.Force11k, f.K},
			{"bss_transition", "802.11v (BSS transition)", cfg[a+"bss_transition"] == "enabled", f.V},
		} {
			if x.on && !x.ok {
				r.Notes = append(r.Notes, fmt.Sprintf("%s: %s requested but this AP's hostapd lacks it: left off (needs full wpad)", ifs, x.what))
				x.on = false
			}
			if !x.ok {
				// not even "0": a hostapd without the feature rejects the
				// key itself (bss_transition without CONFIG_WNM_AP)
				if old, has := cur[k+x.opt]; has {
					r.Ops = append(r.Ops, Op{Del: true, Key: k + x.opt, Old: old})
				}
				continue
			}
			want[x.opt] = boolStr(x.on)
		}
		if d := cfg[w+"dtim_period"]; d != "" {
			want["dtim_period"] = d
		}
		// min data rate: OpenWrt applies rates per radio only (the iface
		// options are not passed to hostapd); collect per radio
		if cfg[w+"status"] != "disabled" && cfg[a+"status"] != "disabled" {
			sup, basic := wlanRates(cfg, w, band)
			radioRates[sec] = append(radioRates[sec], wlanRate{ssid, sup, basic, band})
		}
		for _, o := range []string{"supported_rates", "basic_rate"} {
			if old, has := cur[k+o]; has {
				r.Ops = append(r.Ops, Op{Del: true, Key: k + o, Old: old})
			}
		}
		ftLists := planFT(cfg, a, ssid, ifs, want, cur, k, f, &r)
		policy, macs := macACL(cfg, cfg[w+"devname"])
		if policy != "disable" {
			want["macfilter"] = policy
		}
		// a section with a macfile option gets that file's MACs added to
		// the maclist by OpenWrt, which the live path would drop: it
		// stays out of ACLs and takes the normal reload path
		if cur[k+"macfile"] == "" {
			acl := ACL{Section: ifs}
			if policy != "disable" {
				acl.Policy, acl.MACs = policy, macs
			}
			r.ACLs = append(r.ACLs, acl)
		}
		r.Ops = append(r.Ops, diff(k, want, cur, nil)...)
		if policy == "disable" {
			// OpenWrt accepts only macfilter allow|deny ("disable" breaks the
			// radio): no filter = no macfilter option.
			for _, o := range []string{"macfilter", "maclist"} {
				if old, ok := cur[k+o]; ok {
					r.Ops = append(r.Ops, Op{Del: true, Key: k + o, Old: old})
				}
			}
		} else if !listEq(cur[k+"maclist"], macs) {
			r.Ops = append(r.Ops, Op{Key: k + "maclist", List: macs, Old: cur[k+"maclist"]})
		}
		r.Ops = append(r.Ops, ftLists...)
		// Key management as a UAP advertises it. OpenWrt adds WPA-PSK-SHA256
		// whenever PMF is optional; a UAP does not (it advertises "PSK SAE"),
		// and some older Macs ignore a BSS that offers it: seen in testing,
		// a laptop never tried the OpenWrt AP even at -30 dBm (docs/internals.md).
		var bssOpts []string
		noFT := map[string]bool{}
		if _, relayed := want["mobility_domain"]; relayed && radius == nil {
			noFT["WPA-PSK"], noFT["SAE"] = f.NoFTPSK[ssid], f.NoFTSAE[ssid]
			for m, what := range map[string]string{"WPA-PSK": "WPA2", "SAE": "WPA3"} {
				if noFT[m] {
					r.Notes = append(r.Notes, fmt.Sprintf("%s: fast roaming for %s clients left off: another AP of this WLAN does not offer it", ifs, what))
				}
			}
		}
		if km := keyMgmt(cfg, a, enc, want["ieee80211r"] == "1", noFT); km != "" {
			if f.SplitBSSOptions && strings.Contains(km, " ") {
				// The second word would become a config line of its own,
				// and hostapd then refuses the whole radio. No override
				// (a stale one is removed below): OpenWrt's own list works.
				r.Notes = append(r.Notes, fmt.Sprintf("%s: key management left to OpenWrt (this OpenWrt version cannot take %q)", ifs, km))
			} else {
				bssOpts = []string{"wpa_key_mgmt=" + km}
			}
		}
		if !listEq(cur[k+"hostapd_bss_options"], bssOpts) {
			if len(bssOpts) == 0 {
				r.Ops = append(r.Ops, Op{Del: true, Key: k + "hostapd_bss_options", Old: cur[k+"hostapd_bss_options"]})
			} else {
				r.Ops = append(r.Ops, Op{Key: k + "hostapd_bss_options", List: bssOpts, Old: cur[k+"hostapd_bss_options"]})
			}
		}
		if hasTaggedKey(keys) {
			for _, limit := range QoSLimits(cfg) {
				if limit.Devname == cfg[w+"devname"] || limit.Devname == cfg[a+"devname"] {
					r.Notes = append(r.Notes, fmt.Sprintf("%s (%q on %s): rate limit does not cover clients on tagged PPSK keys", ifs, ssid, sec))
					break
				}
			}
		}
		if radius != nil || cur[k+"uow_radius"] != "" {
			r.radiusOptions(cur, k, radius)
		}
		if radius != nil {
			// For CCMP, netifd defaults to AES-128-CMAC unless a local
			// ieee80211w_mgmt_cipher overrides it.
			if opt := k + "ieee80211w_mgmt_cipher"; want["ieee80211w"] != "0" && cur[opt] != "" && cur[opt] != "AES-128-CMAC" {
				r.Ops = append(r.Ops, Op{Key: opt, Del: true, Old: cur[opt]})
			}
			var vlans []string
			if v := radius["dynamic_vlan"]; v != "" {
				keepSections["wireless."+ifs] = true
				r.Ops = append(r.Ops, diff(k, map[string]string{"dynamic_vlan": v}, cur, nil)...)
				vlans = vids
			} else if _, ok := cur[k+"dynamic_vlan"]; ok {
				keepSections["wireless."+ifs] = true
				r.Ops = append(r.Ops, Op{Key: k + "dynamic_vlan", Del: true})
			}
			r.planStations(cur, ifs, nil, vlans, keepSections)
		} else if len(keys) > 0 {
			keepSections["wireless."+ifs] = true
			r.Ops = append(r.Ops, diff(k, map[string]string{"dynamic_vlan": "1"}, cur, nil)...)
			r.planStations(cur, ifs, keys, nil, keepSections)
		} else if psk := cfg[a+"wpa.psk"]; psk != "" && enc != "none" {
			if cur[k+"key"] != psk {
				r.Ops = append(r.Ops, Op{Key: k + "key", Value: psk, Old: cur[k+"key"], Secret: true})
			}
		}
	}
	r.Ops = append(r.Ops, removePrivateKeys(cur, keepSections)...)
	r.Ops = append(r.Ops, radioRateOps(radioRates, cur, &r)...)
	r.Ops = append(r.Ops, planStamgr(cfg, cur, &r)...)
	r.Ops = append(r.Ops, planOutdoor(cfg, cur, &r)...)

	// AP interfaces the controller no longer wants: The daemon's own sections
	// are deleted, as they hold the WLAN's key. Those of the user are disabled.
	// So are those of a radio that is not reported now: The names wifiN are
	// positions, so its WLANs can count for another radio.
	reported := map[string]bool{}
	for _, dev := range f.Sections {
		reported[dev] = true
	}
	removed := map[string]bool{}
	for key, v := range cur {
		if v != "wifi-iface" {
			continue
		}
		s := strings.TrimPrefix(key, "wireless.")
		if cur[key+".mode"] != "ap" || reused[s] {
			continue
		}
		i, ok := wanted[iface{cur[key+".ssid"], cur[key+".device"]}]
		why := "is not in the controller's config"
		if !ok && ownSection(s, cur[key+".device"]) && reported[cur[key+".device"]] && !unplaced[cur[key+".ssid"]] && !conflict[s] {
			removed[s] = true
			r.Notes = append(r.Notes, fmt.Sprintf("%s (%q) %s: would be deleted", s, cur[key+".ssid"], why))
			continue
		}
		if !ok && cur[key+".uow_radius"] != "" {
			r.clearEnterpriseFT(cur, key+".")
			r.radiusOptions(cur, key+".", nil)
		}
		if ok && !held[s] {
			// It would keep its own password and security on air.
			ok, why = false, "has the SSID and radio of the managed section "+wlans[i].ifs
			// One that is off already needs the mark only if findIface could
			// take it by name.
			if cur[key+"."+duplicateOpt] == "" && (cur[key+".disabled"] != "1" || s < wlans[i].ifs) {
				r.Ops = append(r.Ops, Op{Key: key + "." + duplicateOpt, Value: "1"})
			}
		}
		if !ok && cur[key+".disabled"] != "1" {
			r.Ops = append(r.Ops, Op{Key: key + ".disabled", Value: "1", Old: cur[key+".disabled"]})
			r.Notes = append(r.Notes, fmt.Sprintf("%s (%q) %s: would be disabled", s, cur[key+".ssid"], why))
		}
	}

	// uci refuses an option of a section that is gone.
	r.Ops = slices.DeleteFunc(r.Ops, func(op Op) bool {
		s, _, _ := strings.Cut(strings.TrimPrefix(op.Key, "wireless."), ".")
		return removed[s]
	})
	for s := range removed {
		r.Ops = append(r.Ops, Op{Del: true, Key: "wireless." + s, Old: "wifi-iface"})
	}

	r.Ops = append(r.Ops, planSystem(cfg, cur, &r)...)
	r.Ops = append(r.Ops, planNetwork(cfg, cur, f.APAddr, &r)...)
	// A deferred Enterprise WLAN still needs its current VLAN bridges.
	for _, op := range vlanOps {
		if !op.Del || !keepSections[op.Key] {
			r.Ops = append(r.Ops, op)
		}
	}
	r.Notes = append(r.Notes, vlanPlan.Notes...)

	seen := map[string]bool{}
	for k := range cfg {
		top, _, _ := strings.Cut(k, ".")
		if !handled[top] && !seen[top] {
			seen[top] = true
			r.Skipped = append(r.Skipped, top)
		}
	}
	sort.Strings(r.Skipped)
	SortOps(r.Ops)
	return r
}

func hasWireless(cur UCI) bool {
	for key, kind := range cur {
		if strings.HasPrefix(key, "wireless.") && (kind == "wifi-device" || kind == "wifi-iface") {
			return true
		}
	}
	return false
}

// SortOps puts a new section before its options, and the sections without a
// name (@wifi-iface[0]) before the named ones: Deleting a section changes the
// numbers of those behind it.
func SortOps(ops []Op) {
	sort.SliceStable(ops, func(i, j int) bool { return ops[i].Key < ops[j].Key })
}

var ownNumber = regexp.MustCompile(`^[0-9]+(x[0-9]+)?$`)

// ownSection: Plan made this section, unifi_<radio>_<N> or
// unifi_<radio>_<N>x<M>.
func ownSection(s, device string) bool {
	n, ok := strings.CutPrefix(s, "unifi_"+device+"_")
	return ok && device != "" && ownNumber.MatchString(n)
}

// defaultOn: wifi-iface boolean options that OpenWrt treats as 1 when absent.
var defaultOn = map[string]bool{"uapsd": true, "wmm": true, "ft_psk_generate_local": true}

func diff(prefix string, want map[string]string, cur UCI, _ []Op) []Op {
	var ops []Op
	for opt, v := range want {
		k := prefix + opt
		old, has := cur[k]
		if has && old == v {
			continue
		}
		// UCI defaults: an absent boolean option means 0 (except the few
		// OpenWrt defaults to 1).
		if !has && v == "0" && opt != "disabled" && !defaultOn[opt] {
			continue
		}
		if !has && opt == "disabled" && v == "0" {
			continue
		}
		ops = append(ops, Op{Key: k, Value: v, Old: old})
	}
	return ops
}

// apRadios maps band ("2g", "5g") to the first wifi-device of that band.
// A second radio in the same band (the OnHub's radio2) is left alone.
func apRadios(cur UCI) map[string]string {
	var secs []string
	for k, v := range cur {
		if v == "wifi-device" {
			secs = append(secs, strings.TrimPrefix(k, "wireless."))
		}
	}
	sort.Strings(secs)
	out := map[string]string{}
	for _, s := range secs {
		b := cur["wireless."+s+".band"]
		if _, ok := out[b]; !ok && b != "" {
			out[b] = s
		}
	}
	return out
}

// duplicateOpt marks a section that Plan switched off because another one has
// the SSID and radio of its WLAN. OpenWrt does not know the option.
const duplicateOpt = "uow_duplicate"

// findIface is the AP section with this SSID on this radio, "" when there is
// none. A marked duplicate has old settings, so it counts only when all are
// marked. Of several the one in use counts for a WLAN that should be on air
// now (on): A section that is enabled, a unifi_ one before one of the user's
// own. When that says nothing (all are disabled, or the WLAN is off or on a
// schedule, which sets "disabled" too) it is the first by name.
func findIface(cur UCI, device, ssid string, on bool) string {
	var keys []string
	for k, v := range cur {
		if v == "wifi-iface" && cur[k+".device"] == device && cur[k+".ssid"] == ssid && cur[k+".mode"] == "ap" {
			keys = append(keys, strings.TrimPrefix(k, "wireless."))
		}
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return ""
	}
	marked := func(s string) bool { return cur["wireless."+s+"."+duplicateOpt] != "" }
	if rest := slices.DeleteFunc(slices.Clone(keys), marked); len(rest) > 0 {
		keys = rest
	}
	best := keys[0]
	if on {
		enabled := slices.DeleteFunc(slices.Clone(keys), func(s string) bool { return cur["wireless."+s+".disabled"] == "1" })
		if len(enabled) > 0 {
			best = enabled[0]
		}
		if i := slices.IndexFunc(enabled, func(s string) bool { return strings.HasPrefix(s, "unifi_") }); i >= 0 {
			best = enabled[i]
		}
	}
	return best
}

func indices(cfg Cfg, top string) []string {
	set := map[string]bool{}
	for k := range cfg {
		rest, ok := strings.CutPrefix(k, top+".")
		if !ok {
			continue
		}
		if n, _, ok := strings.Cut(rest, "."); ok {
			if _, err := strconv.Atoi(n); err == nil {
				set[n] = true
			}
		}
	}
	var out []string
	for k := range set {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { a, _ := strconv.Atoi(out[i]); b, _ := strconv.Atoi(out[j]); return a < b })
	return out
}

// htmode maps UniFi ieee_mode (11nght20, 11naht40, 11acvht80, ...) to
// OpenWrt htmode. On a 5 GHz radio that already runs VHT, HE or EHT, n-mode
// widths keep that mode at the new width (the UniFi names a U7PG2's AC radio
// "na"). HT has no 80 or 160 MHz, so those widths are at least VHT.
func htmode(mode, cur string) string {
	if mode == "" {
		return ""
	}
	width := "20"
	for _, w := range []string{"160", "80", "40"} {
		if strings.HasSuffix(mode, w) {
			width = w
			break
		}
	}
	switch {
	case strings.Contains(mode, "he"):
		return "HE" + width
	case strings.Contains(mode, "vht"):
		return "VHT" + width
	}
	if strings.Contains(mode, "na") {
		for _, fam := range []string{"EHT", "HE", "VHT"} {
			if strings.HasPrefix(cur, fam) {
				return fam + width
			}
		}
	}
	if width == "80" || width == "160" {
		return "VHT" + width
	}
	return "HT" + width
}

// countryCode: the alpha-2 country for a radio (its own code, else the
// global one); raw is the controller's numeric code, "" when none was sent.
func countryCode(per, global string) (cc, raw string) {
	raw = per
	if raw == "" {
		raw = global
	}
	if t := strings.TrimLeft(raw, "0"); t != "" {
		cc = countryAlpha2[t]
	}
	return cc, raw
}

// encryption maps aaa.N.wpa* to an OpenWrt encryption value and a note;
// "" means the security type is not supported and the WLAN must stay off.
func encryption(cfg Cfg, a string) (string, string) {
	if cfg[a+"wpa"] == "" && cfg[a+"wpa.psk"] == "" {
		// The controller's open branch also carries WEP (security=wep64,
		// wep128, aes128) and Enhanced Open (wpa3.support): neither is
		// built, and neither may come up as an open network.
		if s := cfg[a+"security"]; s != "" && s != "none" && s != "open" {
			return "", fmt.Sprintf("security %q (WEP) is not supported", s)
		}
		if cfg[a+"wpa3.support"] == "enabled" {
			return "", "Enhanced Open (OWE) is not supported"
		}
		return "none", ""
	}
	var mgmt []string
	for i := 1; i <= 4; i++ {
		if m := cfg[fmt.Sprintf("%swpa.key.%d.mgmt", a, i)]; m != "" {
			mgmt = append(mgmt, strings.Fields(m)...)
		}
	}
	has := func(s string) bool {
		for _, m := range mgmt {
			if m == s {
				return true
			}
		}
		return false
	}
	psk, sae := has("WPA-PSK") || has("WPA-PSK-SHA256"), has("SAE")
	// UniFi lists only SAE for a WPA2/WPA3 network and marks the mix with
	// wpa3.transition (seen live on Network 10.6).
	if sae && cfg[a+"wpa3.transition"] == "enabled" {
		psk = true
	}
	switch {
	case sae && psk:
		return "sae-mixed", ""
	case sae:
		return "sae", ""
	case psk:
		return "psk2+ccmp", "WPA2-only from the controller (no SAE): this interface would lose WPA3"
	case len(mgmt) == 0 && cfg[a+"wpa"] == "2" && len(indices(cfg, a+"radius.auth")) > 0:
		return "", "WPA with a RADIUS server but no key management"
	case len(mgmt) == 0:
		return "psk2+ccmp", "no key mgmt listed, assumed WPA2-PSK"
	default:
		// Enterprise settings are validated separately by Plan.
		return "", fmt.Sprintf("key mgmt %v is not supported", mgmt)
	}
}

// keyMgmt: hostapd's wpa_key_mgmt for a WPA network, built like a UAP does
// from the controller's list (aaa.N.wpa.key.M.mgmt; "SAE" plus
// wpa3.transition means WPA-PSK too), with FT variants when 802.11r is on,
// except those in noFT (keyed "WPA-PSK", "SAE").
// "" = leave it to OpenWrt (open networks, or nothing recognised).
func keyMgmt(cfg Cfg, a, enc string, ft bool, noFT map[string]bool) string {
	if enc == "none" {
		return ""
	}
	var mgmt []string
	for i := 1; i <= 4; i++ {
		mgmt = append(mgmt, strings.Fields(cfg[fmt.Sprintf("%swpa.key.%d.mgmt", a, i)])...)
	}
	if enc == "sae-mixed" && cfg[a+"wpa3.transition"] == "enabled" {
		mgmt = append(mgmt, "WPA-PSK")
	}
	order := []string{"SAE", "WPA-PSK", "WPA-PSK-SHA256"}
	fts := map[string]string{"SAE": "FT-SAE", "WPA-PSK": "FT-PSK"}
	var out []string
	for _, m := range order {
		if !slices.Contains(mgmt, m) {
			continue
		}
		out = append(out, m)
		if ft && fts[m] != "" && !noFT[m] {
			out = append(out, fts[m])
		}
	}
	return strings.Join(out, " ")
}

func pmf(status, mode string) string {
	if status != "enabled" {
		return "0"
	}
	switch mode {
	case "2":
		return "2"
	default:
		return "1"
	}
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// planSystem: timezone (POSIX TZ string, as OpenWrt's system.timezone) and
// NTP servers. cur must include `uci show system`.
func planSystem(cfg Cfg, cur UCI, r *Result) []Op {
	var ops []Op
	if _, ok := cur["system.@system[0]"]; !ok {
		return nil
	}
	tz := cfg["system.timezone"]
	if tz == "" {
		tz = cfg["locale.timezone"]
	}
	if tz != "" && cur["system.@system[0].timezone"] != tz {
		ops = append(ops, Op{Key: "system.@system[0].timezone", Value: tz, Old: cur["system.@system[0].timezone"]})
		if z := cur["system.@system[0].zonename"]; z != "" {
			// zonename would override timezone where zoneinfo is installed
			ops = append(ops, Op{Del: true, Key: "system.@system[0].zonename", Old: z})
		}
	}
	ops = append(ops, planSyslog(cfg, cur, r)...)
	if cfg["ntpclient.status"] == "enabled" {
		var servers []string
		for _, n := range indices(cfg, "ntpclient") {
			if cfg["ntpclient."+n+".status"] != "disabled" && cfg["ntpclient."+n+".server"] != "" {
				servers = append(servers, cfg["ntpclient."+n+".server"])
			}
		}
		if len(servers) > 0 {
			if _, ok := cur["system.ntp"]; !ok {
				r.Notes = append(r.Notes, "no system.ntp section on the AP: NTP servers not set")
			} else if old := cur["system.ntp.server"]; !listEq(old, servers) {
				ops = append(ops, Op{Key: "system.ntp.server", List: servers, Old: old})
			}
		}
	}
	return ops
}

// quoteEach renders list values the way `uci show` prints them: 'a' 'b'.
func quoteEach(v []string) []string {
	out := make([]string, len(v))
	for i, s := range v {
		out[i] = "'" + s + "'"
	}
	return out
}

// macACL returns the OpenWrt macfilter policy ("allow", "deny", "disable")
// and MAC list for the VAP devname, from system_cfg's macacl section. An
// empty deny list (the controller's default) is "disable".
func macACL(cfg Cfg, devname string) (string, []string) {
	if cfg["macacl.status"] != "enabled" || devname == "" {
		return "disable", nil
	}
	for _, n := range indices(cfg, "macacl") {
		p := "macacl." + n + "."
		if cfg[p+"devname"] != devname {
			continue
		}
		if cfg[p+"status"] != "enabled" || cfg[p+"acl.status"] != "enabled" {
			return "disable", nil
		}
		var macs []string
		for _, m := range indices(cfg, "macacl."+n+".acl") {
			q := p + "acl." + m + "."
			if cfg[q+"status"] != "disabled" && cfg[q+"mac"] != "" {
				macs = append(macs, strings.ToLower(cfg[q+"mac"]))
			}
		}
		pol := cfg[p+"acl.policy"]
		if pol != "allow" && pol != "deny" {
			return "disable", nil
		}
		if pol == "deny" && len(macs) == 0 {
			return "disable", nil
		}
		return pol, macs
	}
	return "disable", nil
}

// listEq compares a list option as `uci show` prints it (one value: a; more:
// 'a' 'b') with the wanted values.
func listEq(cur string, want []string) bool {
	if len(want) == 1 {
		return cur == want[0] || cur == "'"+want[0]+"'"
	}
	return cur == strings.Join(quoteEach(want), " ")
}

// MobilityDomain is the 802.11r mobility domain UniFi firmware gives a WLAN:
// the first two bytes of SHA-1("salt" + the SSID padded with zeros to 32
// bytes), as hostapd's four hex digits. (OpenWrt's own default is the start
// of MD5(SSID), so the two never match by themselves.)
func MobilityDomain(ssid string) string {
	b := make([]byte, 4+32)
	copy(b, "salt")
	copy(b[4:], ssid)
	s := sha1.Sum(b)
	return hex.EncodeToString(s[:2])
}

var ftKey = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// ftOptions are the wifi-iface options planFT owns.
var ftOptions = []string{"mobility_domain", "pmk_r1_push", "ft_psk_generate_local"}

// planFT makes a WLAN's 802.11r settings those of a UniFi AP, so clients can
// fast-roam between this AP and UniFi APs: the same mobility domain, keys
// fetched from the AP of the client's first login (not computed from the
// password, which UniFi APs do not do), and the wildcard key holders with
// the controller's key (aaa.N.iapp_key), as UniFi firmware writes them.
// The frames themselves need the daemon's relay (Features.FTRelay). Without
// it, or with fast roaming off, the options go back to OpenWrt's defaults.
// It fills want and returns the ops for the two list options.
func planFT(cfg Cfg, a, ssid, ifs string, want map[string]string, cur UCI, k string, f Features, r *Result) []Op {
	key := cfg[a+"iapp_key"]
	on := want["ieee80211r"] == "1" && ftKey.MatchString(key)
	if on && !f.FTRelay {
		r.Notes = append(r.Notes, fmt.Sprintf("%s: fast roaming to and from UniFi APs is not possible here (it needs the kernel's veth driver, package kmod-veth, and the daemon running on the AP): clients do a full login when they move between this AP and a UniFi AP", ifs))
		on = false
	}
	if !on {
		return clearFT(cur, k)
	}
	want["mobility_domain"] = MobilityDomain(ssid)
	want["pmk_r1_push"] = "1"
	want["ft_psk_generate_local"] = "0"
	lists := ftHolders(key)
	var ops []Op
	for _, o := range []string{"r0kh", "r1kh"} {
		old, has := cur[k+o]
		if !has || !listEq(old, lists[o]) {
			ops = append(ops, Op{Key: k + o, List: lists[o], Old: old, Secret: true})
		}
	}
	return ops
}

func ftHolders(key string) map[string][]string {
	key = strings.ToLower(key)
	return map[string][]string{
		"r0kh": {"ff:ff:ff:ff:ff:ff,*," + key},
		"r1kh": {"00:00:00:00:00:00,00:00:00:00:00:00," + key},
	}
}

func clearFT(cur UCI, k string) []Op {
	var ops []Op
	for _, o := range ftOptions {
		if old, ok := cur[k+o]; ok {
			ops = append(ops, Op{Del: true, Key: k + o, Old: old})
		}
	}
	for _, o := range []string{"r0kh", "r1kh"} {
		if old, ok := cur[k+o]; ok {
			ops = append(ops, Op{Del: true, Key: k + o, Old: old, Secret: true})
		}
	}
	return ops
}
