// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
)

// 802.11k neighbour reports (docs/internals.md). A UAP lists its sibling APs
// in the neighbour report it gives clients (with the UniFi's 802.11k on), so
// they find the other AP before the link gets bad. OpenWrt's hostapd only
// knows itself. Supply local radios and administrator-configured peers.
// hostapd forgets the list when it restarts: Sync repeats it.

// Neighbor is one sibling BSS.
type Neighbor struct {
	BSSID, SSID string
	Freq        int
	Channel     int
	Band        string // ng / na
}

// opClass: the global operating class for a 20 MHz channel (IEEE 802.11
// Annex E, table E-4).
func opClass(freq, ch int) int {
	switch {
	case freq < 3000:
		return 81
	case ch >= 36 && ch <= 48:
		return 115
	case ch >= 52 && ch <= 64:
		return 118
	case ch >= 100 && ch <= 144:
		return 121
	case ch >= 149 && ch <= 177:
		return 125
	}
	return 0
}

// NeighborElement: the Neighbor Report element body hostapd wants as hex:
// BSSID, BSSID information (reachable, security, key scope, QoS/APSD/RRM,
// HT, VHT for 5 GHz), operating class, channel, PHY type (HT 7, VHT 9).
func NeighborElement(n Neighbor) (string, error) {
	mac := strings.ReplaceAll(n.BSSID, ":", "")
	b, err := hex.DecodeString(mac)
	if err != nil || len(b) != 6 {
		return "", fmt.Errorf("bad bssid %q", n.BSSID)
	}
	oc := opClass(n.Freq, n.Channel)
	if oc == 0 || n.Channel <= 0 || n.Channel > 255 {
		return "", fmt.Errorf("no operating class for %d MHz ch %d", n.Freq, n.Channel)
	}
	info := uint32(0x3 | 0x4 | 0x8 | 0x20 | 0x80 | 0x800) // reachable, security, key scope, QoS, RRM, HT
	phy := byte(7)
	if n.Freq > 5000 {
		info |= 0x1000 // VHT
		phy = 9
	}
	el := append(b, byte(info), byte(info>>8), byte(info>>16), byte(info>>24), byte(oc), byte(n.Channel), phy)
	return hex.EncodeToString(el), nil
}

// SyncNeighbors sets the neighbour list of an AP interface to its own entry
// plus nbrs (only when it differs). Returns whether it changed.
func (cl *Client) SyncNeighbors(iface string, nbrs []Neighbor) (bool, error) {
	if !ifaceSafe(iface) {
		return false, fmt.Errorf("rrm: bad interface %q", iface)
	}
	out, err := cl.Run("ubus call hostapd." + iface + " rrm_nr_get_own; echo @@; ubus call hostapd." + iface + " rrm_nr_list")
	if err != nil {
		return false, fmt.Errorf("rrm %s: %v", iface, err)
	}
	ownJS, curJS, _ := strings.Cut(string(out), "@@")
	var own struct{ Value []string }
	if json.Unmarshal([]byte(ownJS), &own) != nil || len(own.Value) != 3 {
		return false, fmt.Errorf("rrm %s: no own neighbour entry (802.11k off in hostapd?)", iface)
	}
	want := [][]string{own.Value}
	for _, n := range nbrs {
		el, err := NeighborElement(n)
		if err != nil {
			continue
		}
		want = append(want, []string{strings.ToLower(n.BSSID), n.SSID, el})
	}
	sort.Slice(want[1:], func(i, j int) bool { return want[1+i][0] < want[1+j][0] })
	var cur struct{ List [][]string }
	_ = json.Unmarshal([]byte(curJS), &cur)
	// rrm_nr_list leaves out the own entry
	var curOthers [][]string
	for _, e := range cur.List {
		if len(e) > 0 && !strings.EqualFold(e[0], own.Value[0]) {
			curOthers = append(curOthers, e)
		}
	}
	if sameNR(curOthers, want[1:]) {
		return false, nil
	}
	js, _ := json.Marshal(map[string]any{"list": want})
	if out, err := cl.Run("ubus call hostapd." + iface + " rrm_nr_set " + shQuote(string(js))); err != nil {
		return false, fmt.Errorf("rrm_nr_set %s: %v (%s)", iface, err, firstLine(string(out)))
	}
	return true, nil
}

func sameNR(a, b [][]string) bool {
	if len(a) != len(b) {
		return false
	}
	key := func(l [][]string) []string {
		var k []string
		for _, e := range l {
			k = append(k, strings.ToLower(strings.Join(e, "|")))
		}
		sort.Strings(k)
		return k
	}
	ka, kb := key(a), key(b)
	for i := range ka {
		if ka[i] != kb[i] {
			return false
		}
	}
	return true
}

// RoamingPeers is local configuration. A BSSID inferred from a beacon or
// matched to a LAN address is suitable for telemetry only.
type RoamingPeers []RoamingPeer

type RoamingPeer struct {
	SSID  string
	BSSID string
	Freq  int
	AKMs  []string
}

// ParseRoamingPeers reads the JSON array of roaming_peers.json. An entry
// without an SSID or with unusable akms is skipped. One with a bad BSSID or
// frequency still limits fast roaming but is no neighbour. notes tells both.
func ParseRoamingPeers(b []byte) (peers RoamingPeers, notes []string, err error) {
	var entries []json.RawMessage
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, nil, err
	}
	for i, e := range entries {
		var raw struct{ SSID, BSSID, Freq, AKMs json.RawMessage }
		var p RoamingPeer
		if json.Unmarshal(e, &raw) != nil || json.Unmarshal(raw.SSID, &p.SSID) != nil || p.SSID == "" {
			notes = append(notes, fmt.Sprintf("Skipping entry %d: No ssid", i+1))
			continue
		}
		if raw.AKMs != nil && json.Unmarshal(raw.AKMs, &p.AKMs) != nil {
			notes = append(notes, fmt.Sprintf("Skipping entry %d: Bad akms %s", i+1, raw.AKMs))
			continue
		}
		for j, a := range p.AKMs {
			p.AKMs[j] = akmName(a)
		}
		if json.Unmarshal(raw.BSSID, &p.BSSID) != nil || !stationMAC(p.BSSID) {
			notes = append(notes, fmt.Sprintf("Entry %d is no neighbour: Bad or missing bssid %s", i+1, raw.BSSID))
			p.BSSID = ""
		}
		// Without a freq there is no neighbour entry either, by choice.
		if raw.Freq != nil && (json.Unmarshal(raw.Freq, &p.Freq) != nil || p.Freq != 0 && !primaryFreq(p.Freq)) {
			notes = append(notes, fmt.Sprintf("Entry %d is no neighbour: Bad freq %s", i+1, raw.Freq))
			p.Freq = 0
		}
		peers = append(peers, p)
	}
	return peers, notes, nil
}

func stationMAC(s string) bool {
	mac, err := net.ParseMAC(s)
	return err == nil && len(mac) == 6 && mac[0]&1 == 0
}

// akmName accepts hostapd's names (WPA-PSK, FT-PSK, FT-SAE) next to iw's
// (PSK, FT/PSK, FT/SAE). SAE is the same in both.
func akmName(a string) string {
	a = strings.ToUpper(strings.TrimSpace(a))
	if a == "WPA-PSK" {
		return "PSK"
	}
	if rest, ok := strings.CutPrefix(a, "FT-"); ok {
		return "FT/" + rest
	}
	return a
}

// primaryFreq: MHz of a channel that a neighbour report can name.
func primaryFreq(freq int) bool {
	ch := freqChannel(freq)
	return ch != 0 && channelFreq(ch, freq) == freq && opClass(freq, ch) != 0
}

func (peers RoamingPeers) Neighbors(s *Snapshot, ssid, iface string) []Neighbor {
	nb := OwnOtherBands(s, ssid, iface)
	seen := map[string]bool{}
	for _, radio := range s.Radios {
		for _, v := range radio.VAPs {
			seen[strings.ToLower(v.BSSID)] = true
		}
	}
	for _, p := range peers {
		if p.SSID != ssid || p.Freq == 0 {
			continue
		}
		mac, err := net.ParseMAC(p.BSSID)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || seen[mac.String()] {
			continue
		}
		ch := freqChannel(p.Freq)
		if ch == 0 || channelFreq(ch, p.Freq) != p.Freq || opClass(p.Freq, ch) == 0 {
			continue
		}
		seen[mac.String()] = true
		band := "ng"
		if p.Freq >= 5000 {
			band = "na"
		}
		nb = append(nb, Neighbor{BSSID: mac.String(), SSID: ssid, Freq: p.Freq, Channel: ch, Band: band})
	}
	return nb
}

// OwnOtherBands: this AP's own BSSes with the same SSID on its other radios
// (a client on 2.4 GHz learns about the 5 GHz BSS of the same AP).
func OwnOtherBands(s *Snapshot, ssid, iface string) []Neighbor {
	var nb []Neighbor
	for _, r := range s.Radios {
		mine := false
		for _, v := range r.VAPs {
			if v.Iface == iface {
				mine = true
			}
		}
		if mine || r.Channel <= 0 {
			continue
		}
		for _, v := range r.VAPs {
			if v.Mode == "Master" && v.SSID == ssid && v.BSSID != "" {
				ref := 2412
				if r.Band == "na" {
					ref = 5180
				}
				nb = append(nb, Neighbor{BSSID: v.BSSID, SSID: ssid, Freq: channelFreq(r.Channel, ref), Channel: r.Channel, Band: r.Band})
			}
		}
	}
	return nb
}

// FTLimits restricts mixed deployments only when a configured peer
// explicitly lists a base key type without its fast transition variant.
func (peers RoamingPeers) FTLimits() (noPSK, noSAE map[string]bool) {
	noPSK, noSAE = map[string]bool{}, map[string]bool{}
	for _, p := range peers {
		if slices.Contains(p.AKMs, "PSK") && !slices.Contains(p.AKMs, "FT/PSK") {
			noPSK[p.SSID] = true
		}
		if slices.Contains(p.AKMs, "SAE") && !slices.Contains(p.AKMs, "FT/SAE") {
			noSAE[p.SSID] = true
		}
	}
	return
}

// EnterpriseFTLimits uses only explicitly configured peers. A scan
// cannot establish whether a peer belongs to this mobility domain.
func (peers RoamingPeers) EnterpriseFTLimits() map[string]bool {
	off := map[string]bool{}
	for _, p := range peers {
		var base, ft bool
		for _, a := range p.AKMs {
			switch a {
			case "WPA-EAP", "WPA-EAP-SHA256", "EAP", "IEEE 802.1X", "802.1X", "802.1X/SHA-256", "IEEE 802.1X/SHA-256":
				base = true
			case "FT/EAP", "FT/802.1X", "FT/IEEE 802.1X":
				ft = true
			}
		}
		if base && !ft {
			off[p.SSID] = true
		}
	}
	return off
}
