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
		var external []switchBoardPort
		for _, p := range b.Ports {
			if p.Device != "" {
				cpu = append(cpu, p.Device)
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
			// ARL has no per-address VLAN. Attribute addresses only when
			// the jack belongs solely to its untagged PVID.
			if vs := r.vlans[bport.Num]; len(vs) == 1 && vs[0] > 0 && vs[0] == r.pvid[bport.Num] {
				p.SwitchVLAN = vs[0]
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
	if !p.Up || p.SwitchVLAN <= 0 {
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
		q := s.switchMACPort(mac)
		if q == nil || q.Name != p.Name {
			continue
		}
		rows = append(rows, map[string]any{"mac": mac, "age": int64(0), "vlan": p.SwitchVLAN, "static": false})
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
