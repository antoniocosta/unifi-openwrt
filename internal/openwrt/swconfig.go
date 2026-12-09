// SPDX-License-Identifier: GPL-2.0-or-later

package openwrt

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

type switchBoardPort struct {
	Num    int    `json:"num"`
	Device string `json:"device"`
	Role   string `json:"role"`
	Index  int    `json:"index"`
}

type switchReading struct {
	ports map[int]Port
	pvid  map[int]int
	vlans map[int][]int // memberships, keyed by port; negative means tagged
}

// withLegacySwitches substitutes external jacks for the Linux CPU interface
// only when board metadata and live switch readings agree. DSA and boards
// without swconfig keep the original interface list.
func withLegacySwitches(native []Port, secs *secMap) []Port {
	var boards map[string]struct {
		Ports []switchBoardPort `json:"ports"`
	}
	if json.Unmarshal(secs.get("switchmeta"), &boards) != nil {
		return native
	}
	names := make([]string, 0, len(boards))
	for name := range boards {
		names = append(names, name)
	}
	sort.Strings(names)
	var hardware []Port
	cpus := map[string]bool{}
	for _, name := range names {
		b := boards[name]
		r := parseSwitchReading(secs.get("swconfig " + name))
		var cpu []string
		var cpuNums []int
		var external []switchBoardPort
		for _, p := range b.Ports {
			if p.Device != "" {
				cpu = append(cpu, p.Device)
				cpuNums = append(cpuNums, p.Num)
			} else if p.Role == "lan" || p.Role == "wan" {
				external = append(external, p)
			}
		}
		if len(cpu) == 0 || len(external) == 0 {
			continue
		}
		// Board index is the printed LAN number, not the switch's port
		// number. Keep the order stable when cables move.
		sort.Slice(external, func(i, j int) bool {
			a, z := external[i], external[j]
			if a.Role != z.Role {
				return a.Role < z.Role
			}
			if a.Index != z.Index {
				return a.Index < z.Index
			}
			return a.Num < z.Num
		})
		learned := bridgeVLANs(secs, cpu, cpuUntagged(r, cpuNums))
		var ports []Port
		used := map[int]bool{}
		for _, bport := range external {
			p, ok := r.ports[bport.Num]
			if !ok || used[bport.Num] {
				ports = nil // incomplete/ambiguous driver output: keep native
				break
			}
			used[bport.Num] = true
			p.Switch, p.SwitchPort, p.SwitchCPU = name, bport.Num, cpu
			p.Name = bport.Role
			if bport.Index > 0 {
				p.Name += strconv.Itoa(bport.Index)
			} else if bport.Role == "lan" {
				p.Name += strconv.Itoa(bport.Num)
			}
			// ARL has no per-address VLAN. A jack that belongs solely to
			// its untagged PVID gives every address that VLAN. On a trunk an
			// address gets the VLAN of the bridge port <cpu>.<vid> it was
			// learned on, if the jack is a member of that VLAN.
			vs := r.vlans[bport.Num]
			if len(vs) == 1 && vs[0] > 0 && vs[0] == r.pvid[bport.Num] {
				p.SwitchVLAN = vs[0]
			}
			member := map[int]bool{}
			for _, v := range vs {
				member[abs(v)] = true
			}
			for _, mac := range p.SwitchMACs {
				if e, ok := learned[mac]; ok && member[e.vid] {
					if p.SwitchMACVLAN == nil {
						p.SwitchMACVLAN = map[string]int{}
					}
					p.SwitchMACVLAN[mac] = e.vid
				}
			}
			ports = append(ports, p)
		}
		if len(ports) == 0 {
			continue
		}
		for _, c := range cpu {
			cpus[c] = true
		}
		hardware = append(hardware, ports...)
	}
	if len(hardware) == 0 {
		return native
	}
	var result []Port
	counts := map[string]int{}
	for _, p := range native {
		if !cpus[p.Name] {
			result = append(result, p)
			counts[p.Name]++
		}
	}
	for _, p := range hardware {
		counts[p.Name]++
	}
	for _, p := range hardware {
		if counts[p.Name] > 1 {
			p.Name = fmt.Sprintf("%s/%s/%d", p.Switch, p.Name, p.SwitchPort)
		}
		result = append(result, p)
	}
	return result
}

type bridgeVLAN struct {
	vid int
	age int64
}

// bridgeVLANs: the VLAN of each address the Linux bridges learned on a CPU
// facing VLAN device (<cpu>.<vid>, or <cpu> itself for the CPU's untagged
// VLAN). The youngest entry wins when an address is on more than one VLAN.
func bridgeVLANs(secs *secMap, cpu []string, untagged int) map[string]bridgeVLAN {
	out := map[string]bridgeVLAN{}
	for _, name := range secs.order {
		br, ok := strings.CutPrefix(name, "brif ")
		if !ok {
			continue
		}
		vid := map[int]int{} // bridge port number -> VLAN
		for _, line := range strings.Split(string(secs.get(name)), "\n") {
			f := strings.Fields(line)
			if len(f) != 2 {
				continue
			}
			n, err := strconv.ParseInt(f[0], 0, 32)
			if err != nil {
				continue
			}
			for _, c := range cpu {
				if f[1] == c && untagged > 0 {
					vid[int(n)] = untagged
				} else if v, ok := strings.CutPrefix(f[1], c+"."); ok {
					if id, err := strconv.Atoi(v); err == nil && id > 0 && id < 4095 {
						vid[int(n)] = id
					}
				}
			}
		}
		for _, e := range parseFDB(secs.get("brfdb " + br)) {
			v := vid[e.Port]
			if v == 0 || e.Local {
				continue
			}
			if old, ok := out[e.MAC]; ok && old.age <= e.Age {
				continue
			}
			out[e.MAC] = bridgeVLAN{v, e.Age}
		}
	}
	return out
}

// cpuUntagged: the one VLAN in which a CPU port is untagged, zero otherwise.
func cpuUntagged(r switchReading, nums []int) int {
	found := 0
	for _, n := range nums {
		for _, v := range r.vlans[n] {
			if v > 0 {
				if found != 0 && found != v {
					return 0
				}
				found = v
			}
		}
	}
	return found
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func parseSwitchReading(b []byte) switchReading {
	out := switchReading{ports: map[int]Port{}, pvid: map[int]int{}, vlans: map[int][]int{}}
	macs := map[int][]string{}
	port, vlan := -1, -1
	links := map[int]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if (f[0] == "Port" || f[0] == "VLAN") && strings.HasSuffix(f[1], ":") {
			id, err := strconv.Atoi(strings.TrimSuffix(f[1], ":"))
			if err != nil || id < 0 {
				continue
			}
			if f[0] == "Port" && len(f) == 4 && f[2] == "MAC" {
				mac, err := net.ParseMAC(f[3])
				if err == nil && len(mac) == 6 && mac[0]&1 == 0 {
					macs[id] = append(macs[id], mac.String())
				}
				continue
			}
			if f[0] == "Port" {
				port, vlan = id, -1
			} else {
				port, vlan = -1, id
			}
			continue
		}
		if port >= 0 {
			p := out.ports[port]
			switch f[0] {
			case "link:":
				for _, field := range f[1:] {
					switch {
					case field == "link:up":
						p.Up, links[port] = true, true
					case field == "link:down":
						p.Up, links[port] = false, true
					case field == "full-duplex":
						p.FullDuplex = true
					case strings.HasPrefix(field, "speed:"):
						n := strings.TrimPrefix(field, "speed:")
						n, _, _ = strings.Cut(n, "base")
						p.Speed, _ = strconv.Atoi(n)
					}
				}
			case "pvid:":
				out.pvid[port], _ = strconv.Atoi(f[1])
			case "RxGoodByte":
				if len(f) >= 3 && f[1] == ":" {
					p.RxBytes = atoi(f[2])
				}
			case "TxByte":
				if len(f) >= 3 && f[1] == ":" {
					p.TxBytes = atoi(f[2])
				}
			}
			out.ports[port] = p
		} else if vlan >= 0 {
			switch f[0] {
			case "vid:":
				vlan, _ = strconv.Atoi(f[1])
			case "ports:":
				for _, v := range f[1:] {
					n, err := strconv.Atoi(strings.TrimRight(v, "tu"))
					if err != nil {
						continue
					}
					vid := vlan
					if strings.HasSuffix(v, "t") {
						vid = -vid
					}
					out.vlans[n] = append(out.vlans[n], vid)
				}
			}
		}
	}
	for id, p := range out.ports {
		if !links[id] {
			delete(out.ports, id)
			continue
		}
		p.SwitchMACs = macs[id]
		out.ports[id] = p
	}
	return out
}

// switchMACPort finds an unambiguous currently connected hardware jack.
// The CPU and unused ports are never in the discovered external port list.
func (s *Snapshot) switchMACPort(mac string) *Port {
	var found *Port
	for i := range s.Ports {
		p := &s.Ports[i]
		if p.Switch == "" || !p.Up {
			continue
		}
		for _, m := range p.SwitchMACs {
			if !strings.EqualFold(m, mac) {
				continue
			}
			if found != nil && found != p {
				return nil
			}
			found = p
		}
	}
	return found
}

func (s *Snapshot) switchMACRows(p Port) []map[string]any {
	rows := []map[string]any{}
	if !p.Up {
		return rows
	}
	seen := map[string]bool{}
	for _, mac := range p.SwitchMACs {
		if seen[mac] || mac == s.MAC || mac == "00:00:00:00:00:00" {
			continue
		}
		seen[mac] = true
		if s.station(mac) != nil {
			continue
		}
		vlan := p.SwitchMACVLAN[mac]
		if vlan == 0 {
			vlan = p.SwitchVLAN
		}
		if vlan <= 0 {
			continue // trunk address the bridges have not seen: VLAN unknown
		}
		q := s.switchMACPort(mac)
		if q == nil || q.Name != p.Name {
			continue
		}
		rows = append(rows, map[string]any{"mac": mac, "age": int64(0), "vlan": vlan, "static": false})
	}
	return rows
}

// switchUplinkKnown avoids assigning the whole upstream network to a
// downlink when the hardware table has not learned the gateway yet.
func (s *Snapshot) switchUplinkKnown() bool {
	for _, p := range s.Ports {
		if p.Name == s.UplinkName && p.Up {
			return true
		}
	}
	return s.gatewayPort() != nil
}

// switchLLDPPort resolves a neighbour on the switch's shared CPU-facing
// netdev by the neighbour's learned MAC, not by guessing a physical jack.
func (s *Snapshot) switchLLDPPort(n LLDPNeighbor) *Port {
	p := s.switchMACPort(n.ChassisID)
	if p == nil {
		return nil
	}
	for _, cpu := range p.SwitchCPU {
		if n.Port == cpu || strings.HasPrefix(n.Port, cpu+".") {
			return p
		}
	}
	return nil
}
