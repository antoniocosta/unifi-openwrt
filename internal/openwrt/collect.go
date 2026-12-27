// SPDX-License-Identifier: GPL-2.0-or-later

// Package openwrt reads an OpenWrt access point over SSH (ubus, iwinfo, iw,
// /proc, /sys) and turns it into the radio, VAP, station and system fields of
// a UniFi AP inform. Nothing here is specific to one device: radios and
// interfaces are discovered.
//
// Read-only: this package never changes the AP.
package openwrt

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"math/bits"
	"net"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Target is how to reach the AP.
type Target struct {
	Addr       string // host:port, e.g. 192.168.1.2:22, or "local" (run on this machine: the daemon on the AP itself)
	User       string
	KeyFile    string // private key (the daemon's own)
	KnownHosts string // known_hosts file with the AP's host key
}

type Client struct {
	t  Target
	mu sync.Mutex
	c  *ssh.Client
}

func NewClient(t Target) *Client { return &Client{t: t} }

func (cl *Client) conn() (*ssh.Client, error) {
	if cl.c != nil {
		return cl.c, nil
	}
	key, err := os.ReadFile(cl.t.KeyFile)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return nil, err
	}
	hk, err := knownhosts.New(cl.t.KnownHosts)
	if err != nil {
		return nil, err
	}
	c, err := ssh.Dial("tcp", cl.t.Addr, &ssh.ClientConfig{
		User: cl.t.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hk, Timeout: 8 * time.Second,
		// Match the key type recorded in known_hosts (OpenSSH stored ed25519).
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
	})
	if err != nil {
		return nil, err
	}
	cl.c = c
	return c, nil
}

// Run runs one command and returns stdout. The connection is reused and
// re-dialled after an error.
func (cl *Client) Run(cmd string) ([]byte, error) {
	if cl.t.Addr == "local" {
		return localRun(cmd, nil)
	}
	cl.mu.Lock()
	defer cl.mu.Unlock()
	for attempt := 0; attempt < 2; attempt++ {
		c, err := cl.conn()
		if err != nil {
			return nil, err
		}
		s, err := c.NewSession()
		if err != nil {
			c.Close()
			cl.c = nil
			continue
		}
		var out, errb bytes.Buffer
		s.Stdout, s.Stderr = &out, &errb
		err = s.Run(cmd)
		s.Close()
		if err != nil {
			return out.Bytes(), fmt.Errorf("%v: %s", err, strings.TrimSpace(errb.String()))
		}
		return out.Bytes(), nil
	}
	return nil, fmt.Errorf("ssh: could not open a session")
}

func (cl *Client) Close() {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	if cl.c != nil {
		cl.c.Close()
		cl.c = nil
	}
}

// Look at every PHY, including those without an interface. A 6 GHz
// frequency and HE or EHT AP support must belong to the same band.
// Even a channel marked disabled describes the hardware.
const wifi6eProbe = `echo "=== wifi6e"
iw phy 2>/dev/null | awk '
  $1 == "Wiphy" || $1 == "Band" { ap = six = 0 }
  ($1 == "HE" || $1 == "EHT") && $2 == "Iftypes:" && /[ ,]AP(,|$)/ { ap = 1 }
  $1 == "*" && $2 ~ /^[0-9]+([.]0+)?$/ && $3 == "MHz" && $2 >= 5935 && $2 <= 7115 { six = 1 }
  ap && six { print 1; exit }'`

// collectScript prints sections "=== name" followed by their content.
const collectScript = `
echo "=== board"; ubus call system board
echo "=== info"; ubus call system info
echo "=== route"; ip route show default
echo "=== cpu"; head -1 /proc/stat
echo "=== arp"; cat /proc/net/arp
` + wifi6eProbe + `
iwdev=$(iw dev 2>/dev/null)
stas=$(printf '%s\n' "$iwdev" | awk '$1=="Interface"{i=$2} $1=="type" && $2=="managed" && i!="" {print i}')
echo "=== apvlans"; printf '%s\n' "$iwdev" | awk '$1=="Interface"{i=$2} $1=="type" && $2=="AP/VLAN" && i!="" {print i}'
for i in $(ubus call iwinfo devices | jsonfilter -e '@.devices[*]'); do
  case $i in uowscan*) continue;; esac
  p=$(cat /sys/class/net/$i/phy80211/name 2>/dev/null)
  info=$(ubus call iwinfo info "{\"device\":\"$i\"}")
  echo "=== iface $i $p"; printf '%s\n' "$info"
  echo "=== assoc $i"; ubus call iwinfo assoclist "{\"device\":\"$i\"}"
  echo "=== hostapd $i"; ubus call hostapd.$i get_clients 2>/dev/null
  echo "=== txpw $i"; ubus call iwinfo txpowerlist "{\"device\":\"$i\"}"
  freq=$(printf '%s\n' "$info" | jsonfilter -e '@.frequency' 2>/dev/null)
  echo "=== ant $i"
  iw phy "$p" info | awk -v freq="$freq" -v iface="$i" '
    /Available Antennas/ { print }
    $1 == "*" && $2 == freq && $3 == "MHz" { line = $0 }
    END { if (line != "") print "=== freqpower " iface "\n" line }'
  echo "=== survey $i"; iw dev $i survey dump | grep -A6 'in use'
  echo "=== stats $i"; for f in rx_bytes tx_bytes rx_packets tx_packets rx_errors tx_errors rx_dropped tx_dropped; do printf '%s=%s\n' $f $(cat /sys/class/net/$i/statistics/$f); done
done
echo "=== wstatus"; ubus call network.wireless status 2>/dev/null
echo "=== devphy"; for d in $(uci show wireless 2>/dev/null | sed -n "s/^wireless\.\([A-Za-z0-9_]*\)=wifi-device$/\1/p"); do echo "$d $(ubus call iwinfo info "{\"device\":\"$d\"}" 2>/dev/null | jsonfilter -e "@.phy" 2>/dev/null)"; done
for e in $(ls /sys/class/net); do
  [ -e /sys/class/net/$e/phy80211 ] && continue
  case $e in lo|br-*) continue;; esac
  [ -e /sys/class/net/$e/device ] || continue # virtual (miireg, tunnels, VLANs)
  [ -d /sys/class/net/$e/dsa ] && continue    # a switch's CPU port (DSA conduit), not a jack
  echo "=== port $e"; printf 'mac=%s\nspeed=%s\nduplex=%s\noper=%s\n' $(cat /sys/class/net/$e/address) $(cat /sys/class/net/$e/speed 2>/dev/null || echo 0) $(cat /sys/class/net/$e/duplex 2>/dev/null || echo unknown) $(cat /sys/class/net/$e/operstate)
  for f in rx_bytes tx_bytes rx_packets tx_packets; do printf '%s=%s\n' $f $(cat /sys/class/net/$e/statistics/$f); done
  b=$(readlink /sys/class/net/$e/brport/bridge 2>/dev/null)
  [ "${b##*/}" = br-lan ] && printf 'brport=%s\n' $(cat /sys/class/net/$e/brport/port_no)
done
echo "=== fdb"; hexdump -v -e '6/1 "%02x" 1/1 " %u" 1/1 " %u" 1/4 " %u" 1/1 " %u" 3/1 "" "\n"' /sys/class/net/br-lan/brforward 2>/dev/null
sws=$(command -v swconfig >/dev/null 2>&1 && swconfig list 2>/dev/null | awk '/^Found: / {print $2}')
if [ -n "$sws" ]; then
  echo "=== switchmeta"; jsonfilter -i /etc/board.json -e '@.switch' 2>/dev/null
  for sw in $sws; do
    echo "=== swconfig $sw"
    swconfig dev "$sw" show 2>/dev/null | awk '/^[[:space:]]*(Port [0-9]+:|VLAN [0-9]+:|link:|pvid:|vid:|ports:|RxGoodByte[[:space:]]*:|TxByte[[:space:]]*:|arl_table:)/'
  done
fi
# swconfig needs all bridges for wired client VLANs. Otherwise only
# collect extra bridges carrying a station, for mesh parent discovery.
if [ -n "$sws$stas" ]; then
  for f in /sys/class/net/*/brforward; do
    [ -e "$f" ] || continue
    b=${f%/brforward}; b=${b##*/}
    if [ -z "$sws" ]; then
      [ "$b" = br-lan ] && continue
      found=
      for sta in $stas; do
        if [ -e "/sys/class/net/$b/brif/$sta/port_no" ]; then found=1; break; fi
      done
      [ -n "$found" ] || continue
    fi
    echo "=== brif $b"; for i in /sys/class/net/$b/brif/*; do [ -e "$i/port_no" ] && printf '%s %s\n' "$(cat "$i/port_no")" "${i##*/}"; done
    [ "$b" = br-lan ] && continue
    echo "=== brfdb $b"; hexdump -v -e '6/1 "%02x" 1/1 " %u" 1/1 " %u" 1/4 " %u" 1/1 " %u" 3/1 "" "\n"' "$f" 2>/dev/null
  done
fi
echo "=== lldp"; lldpctl -f json0 2>/dev/null || true
echo "=== lan"; (ip -4 addr show br-lan.1 2>/dev/null; ip -4 addr show br-lan); cat /sys/class/net/br-lan/address
`

// Snapshot is one reading of the AP.
type Snapshot struct {
	Time     time.Time
	Model    string
	Hostname string
	Release  string
	Uptime   int64
	Load     [3]float64
	CPUTotal int64 // /proc/stat jiffies, all states
	CPUIdle  int64 // idle + iowait
	MemTotal int64
	MemFree  int64
	MemBuf   int64
	MemCache int64
	MAC      string // br-lan MAC (the AP's identity)
	IP       string
	Netmask  string
	Gateway  string
	Radios   []Radio
	Ports    []Port
	ARP      map[string]string // mac -> ip
	FDB      []FDBEntry        // br-lan forwarding database
	LLDP     []LLDPNeighbor    // what lldpd hears on the ports (empty without lldpd)
	WiFi6E   bool              // a PHY supports AP mode on 6 GHz
	// OffRadios: wifi-devices switched off in UCI (disabled '1') that have
	// no interface, so they are not in Radios and the controller never
	// hears of them. Left alone on purpose: it is how a radio is kept out.
	OffRadios []string
	// UplinkName: the port that is always the uplink (-uplink-port, not
	// read from the AP); empty = found from the gateway's FDB entry.
	UplinkName string
	// RearUplink: the port number the model gives its rear uplink jack
	// (models.Model.RearUplinkPort); 0 = the uplink is port 1.
	RearUplink int
}

// FDBEntry is one row of the br-lan forwarding database
// (/sys/class/net/br-lan/brforward, struct __fdb_entry).
type FDBEntry struct {
	MAC   string
	Port  int   // bridge port number (Port.BridgePort)
	Local bool  // one of the AP's own addresses
	Age   int64 // s since the MAC was last seen
}

type Radio struct {
	Iface, Phy  string
	Section     string // UCI wifi-device (radio0, ...) from network.wireless status
	Mode        string // iwinfo mode: "Master" (AP), "Client" (STA: mesh uplink), ...
	Band        string // "ng" (2.4 GHz) or "na" (5 GHz)
	SSID, BSSID string
	Channel     int
	Width       int // MHz
	TxPower     int
	TxMin       int
	TxMax       int
	Noise       int
	NSS         int
	HWName      string
	Encryption  string
	VHT, HE     bool // hardware supports 802.11ac / ax
	W160        bool // hardware supports 160 MHz (iwinfo htmodes)
	Survey      Survey
	Stats       map[string]int64
	Stations    []Station
	// uplinkMACs holds addresses learned on this station outside br-lan.
	uplinkMACs []string

	// VAPs: on a phy-level Radio, one entry per AP interface on that radio
	// (each carries its own SSID, BSSID, Stats, Stations).
	VAPs []Radio
}

type Survey struct {
	Active, Busy, Rx, Tx int64 // ms, cumulative since boot
}

type Station struct {
	MAC                  string
	Signal, SignalAvg    int
	Noise                int
	Inactive             int64 // ms
	Connected            int64 // s
	Authorized           bool
	RxBytes, TxBytes     int64
	RxPackets, TxPackets int64
	RxRate, TxRate       int // kbit/s
	TxRetries, TxFailed  int64
	// HT, VHT, HE: 802.11n/ac/ax as hostapd negotiated them at association
	// or as the current rates show them, whichever says yes
	HT, VHT, HE bool
	MHz         int
	NSS         int // spatial streams of the current rates (the more of rx/tx), 0 = legacy rates
	TxMCS       int // MCS index of the tx rate, -1 = a legacy rate
}

type Port struct {
	Name, MAC        string
	Speed            int
	FullDuplex, Up   bool
	RxBytes, TxBytes int64
	RxPkts, TxPkts   int64
	BridgePort       int    // port number in br-lan, 0 = not a br-lan member
	Switch           string // swconfig switch, empty for Linux interfaces
	SwitchPort       int
	SwitchMACs       []string // learned addresses; age and VLAN are not exported by all drivers
	SwitchVLAN       int      // sole untagged VLAN, zero if ambiguous
	SwitchCPU        []string // Linux interfaces facing the hardware switch
	// SwitchMACVLAN: the VLAN of a learned address, from the bridge FDB of <cpu>.<vid>
	SwitchMACVLAN map[string]int
}

// sortVAPs puts a radio's AP interfaces before its uplink (client)
// interface, each group by name. The controller takes a radio's width from
// the first vap_table row of that radio, and the uplink row carries none.
// OpenWrt's own names sort that way by themselves (phy1-ap0 before
// phy1-sta0); a name set by hand (option ifname) may not.
func sortVAPs(v []Radio) {
	sort.SliceStable(v, func(a, b int) bool {
		if ca, cb := v[a].Mode == "Client", v[b].Mode == "Client"; ca != cb {
			return cb
		}
		return v[a].Iface < v[b].Iface
	})
}

// Collect reads the AP once.
func (cl *Client) Collect() (*Snapshot, error) {
	out, err := cl.Run(collectScript)
	if err != nil {
		return nil, err
	}
	return Parse(out, time.Now())
}

// Parse turns collectScript output into a Snapshot (separate for tests).
func Parse(out []byte, now time.Time) (*Snapshot, error) {
	secs := sections(out)
	s := &Snapshot{Time: now, ARP: map[string]string{}}
	s.WiFi6E = string(bytes.TrimSpace(secs.get("wifi6e"))) == "1"

	var board struct {
		Hostname string                       `json:"hostname"`
		Model    string                       `json:"model"`
		Release  struct{ Description string } `json:"release"`
	}
	if err := json.Unmarshal(secs.get("board"), &board); err != nil {
		return nil, fmt.Errorf("board: %w", err)
	}
	s.Model, s.Hostname, s.Release = board.Model, board.Hostname, board.Release.Description

	var info struct {
		Uptime int64    `json:"uptime"`
		Load   [3]int64 `json:"load"`
		Memory struct {
			Total, Free, Buffered, Cached int64
		} `json:"memory"`
	}
	if err := json.Unmarshal(secs.get("info"), &info); err == nil {
		s.Uptime = info.Uptime
		for i, l := range info.Load {
			s.Load[i] = float64(l) / 65536
		}
		s.MemTotal, s.MemFree, s.MemBuf, s.MemCache = info.Memory.Total, info.Memory.Free, info.Memory.Buffered, info.Memory.Cached
	}
	if f := strings.Fields(string(secs.get("cpu"))); len(f) >= 5 && f[0] == "cpu" {
		for i, v := range f[1:] {
			n := atoi(v)
			s.CPUTotal += n
			if i == 3 || i == 4 { // idle, iowait
				s.CPUIdle += n
			}
		}
	}
	if f := strings.Fields(string(secs.get("route"))); len(f) >= 3 && f[0] == "default" {
		s.Gateway = f[2]
	}
	for _, line := range strings.Split(string(secs.get("arp")), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) >= 4 && f[3] != "00:00:00:00:00:00" {
			s.ARP[strings.ToLower(f[3])] = f[0]
		}
	}
	lan := string(secs.get("lan"))
	for _, line := range strings.Split(lan, "\n") {
		f := strings.Fields(line)
		if s.IP == "" && len(f) >= 2 && f[0] == "inet" {
			if ip, n, err := net.ParseCIDR(f[1]); err == nil {
				s.IP = ip.String()
				s.Netmask = net.IP(n.Mask).String()
			}
		}
		if len(f) == 1 && strings.Count(f[0], ":") == 5 {
			s.MAC = strings.ToLower(f[0])
		}
	}

	for _, name := range secs.order {
		f := strings.Fields(name)
		switch f[0] {
		case "iface":
			if len(f) < 3 {
				continue
			}
			r, err := parseRadio(f[1], f[2], secs)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f[1], err)
			}
			s.Radios = append(s.Radios, r)
		case "port":
			kv := keyvals(secs.get(name))
			p := Port{Name: f[1], MAC: kv["mac"], Up: kv["oper"] == "up", FullDuplex: kv["duplex"] == "full"}
			p.Speed = int(atoi(kv["speed"]))
			p.RxBytes, p.TxBytes = atoi(kv["rx_bytes"]), atoi(kv["tx_bytes"])
			p.RxPkts, p.TxPkts = atoi(kv["rx_packets"]), atoi(kv["tx_packets"])
			if n, err := strconv.ParseInt(kv["brport"], 0, 32); err == nil {
				p.BridgePort = int(n)
			}
			s.Ports = append(s.Ports, p)
		}
	}
	s.Radios = mergeVLANStations(s.Radios, secs)
	s.FDB = parseFDB(secs.get("fdb"))
	s.Ports = withLegacySwitches(s.Ports, secs)
	s.LLDP = parseLLDP(secs.get("lldp"))
	// Group interfaces into radios: one radio per wifi-device when the
	// status names the interface's wifi-device, else one per phy. A
	// multi-radio wiphy (ath12k on ipq95xx: one phy "wl0" for 2.4, 5 and 6
	// GHz) has several wifi-devices on one phy; grouping by phy alone made
	// it one radio, and the controller's WLANs on the other bands were
	// dropped as "radio not on this AP".
	devs := parseWirelessStatus(secs.get("wstatus"))
	devPhy := parseDevPhy(secs.get("devphy"))
	devs = ifacesByPhy(devs, devPhy, s.Radios)
	var radios []Radio
	idx := map[string]int{}
	for _, r := range s.Radios {
		key := radioKey(r, devs)
		i, ok := idx[key]
		if !ok {
			base := r
			base.SSID, base.BSSID, base.Stats, base.Stations = "", "", nil, nil
			radios = append(radios, base)
			i = len(radios) - 1
			idx[key] = i
		}
		radios[i].VAPs = append(radios[i].VAPs, r)
	}
	for i := range radios {
		sortVAPs(radios[i].VAPs)
	}
	s.Radios = withDevices(radios, devs)
	// An idle radio has no VAP from which to read its wiphy.
	for i := range s.Radios {
		if s.Radios[i].Phy == "" {
			s.Radios[i].Phy = devPhy[s.Radios[i].Section]
		}
	}
	if off := offDevices(secs.get("wstatus")); len(s.Radios) < len(devs)+len(off) {
		s.OffRadios = off // (fewer radios than wifi-devices: none of them is seen through a leftover interface)
	}
	// ng before na; within a band by wifi-device, so the names we report
	// (wifiN) stay put when an idle radio comes up
	sort.SliceStable(s.Radios, func(i, j int) bool {
		a, b := s.Radios[i], s.Radios[j]
		if a.Band != b.Band {
			return a.Band > b.Band
		}
		return a.Section != "" && b.Section != "" && a.Section < b.Section
	})
	return s, nil
}

// stationMACs keeps port numbers scoped to their bridge. br-lan is
// already included in Snapshot.Neighbours. Do not mix other bridges
// into the global neighbour set used for RF scans.
func stationMACs(secs *secMap, iface string) []string {
	for _, name := range secs.order {
		br, ok := strings.CutPrefix(name, "brif ")
		if !ok || br == "br-lan" {
			continue
		}
		for _, line := range strings.Split(string(secs.get(name)), "\n") {
			f := strings.Fields(line)
			if len(f) != 2 || f[1] != iface {
				continue
			}
			port, err := strconv.ParseUint(f[0], 0, 16)
			if err != nil || port == 0 {
				continue
			}
			var macs []string
			for _, e := range parseFDB(secs.get("brfdb " + br)) {
				if !e.Local && e.Port == int(port) {
					macs = append(macs, strings.ToLower(e.MAC))
				}
			}
			return macs
		}
	}
	return nil
}

// parseFDB reads the hexdump of brforward: "mac port_no is_local ageing
// port_hi" per line, the ageing timer in clock ticks (USER_HZ, 100/s).
func parseFDB(b []byte) []FDBEntry {
	var out []FDBEntry
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) != 5 || len(f[0]) != 12 {
			continue
		}
		var mac []string
		for i := 0; i < 12; i += 2 {
			mac = append(mac, f[0][i:i+2])
		}
		out = append(out, FDBEntry{
			MAC: strings.Join(mac, ":"), Port: int(atoi(f[4])<<8 | atoi(f[1])),
			Local: f[2] != "0", Age: atoi(f[3]) / 100,
		})
	}
	return out
}

// wifiDevice is one radio of "ubus call network.wireless status".
type wifiDevice struct {
	Section, Band string // band in UniFi names: ng, na, 6e
	Channel       int    // 0 = auto
	Width         int    // MHz, from htmode
	Ifaces        []string
}

func parseWirelessStatus(b []byte) []wifiDevice {
	var st map[string]struct {
		Disabled bool `json:"disabled"`
		Config   struct {
			Band, Channel, HTMode string
		} `json:"config"`
		Interfaces []struct {
			Ifname string `json:"ifname"`
		} `json:"interfaces"`
	}
	if json.Unmarshal(b, &st) != nil {
		return nil
	}
	name := map[string]string{"2g": "ng", "5g": "na", "6g": "6e"}
	var out []wifiDevice
	for sec, r := range st {
		band := name[r.Config.Band]
		if r.Disabled || band == "" {
			continue
		}
		d := wifiDevice{Section: sec, Band: band, Channel: int(atoi(r.Config.Channel)), Width: 20}
		if w := atoi(strings.Trim(r.Config.HTMode, "EHTV+-")); w > 20 {
			d.Width = int(w)
		}
		for _, i := range r.Interfaces {
			if i.Ifname != "" {
				d.Ifaces = append(d.Ifaces, i.Ifname)
			}
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Section < out[j].Section })
	return out
}

// parseDevPhy reads the "section phy" lines of the collection: the wiphy
// behind each wifi-device, as iwinfo resolves it.
func parseDevPhy(b []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			out[f[0]] = f[1]
		}
	}
	return out
}

// ifacesByPhy gives each interface the wireless status does not name to the
// wifi-device of its wiphy, when exactly one wifi-device is on that wiphy.
// While netifd sets a radio up (after a Wi-Fi reload, at boot) the status
// lists the radio's interfaces without their names for some seconds, and the
// interfaces already exist. Without this such an interface was a radio of
// its own, with frequency 0 taken for 2.4 GHz: the radios we report changed
// names for that moment, and a plan made then put the controller's 5 GHz
// settings on the 2.4 GHz device and switched the 5 GHz WLANs off. Seen on a
// Linksys E4200 v2 that boots on a cable with a wireless uplink still in its
// config (the watcher removes the uplink and reloads the Wi-Fi as the daemon
// starts).
func ifacesByPhy(devs []wifiDevice, devPhy map[string]string, ifaces []Radio) []wifiDevice {
	count := map[string]int{}
	for _, d := range devs {
		if p := devPhy[d.Section]; p != "" {
			count[p]++
		}
	}
	for _, r := range ifaces {
		if r.Phy == "" || count[r.Phy] != 1 {
			continue
		}
		named := false
		for _, d := range devs {
			named = named || slices.Contains(d.Ifaces, r.Iface)
		}
		if named {
			continue
		}
		for i := range devs {
			if devPhy[devs[i].Section] == r.Phy {
				devs[i].Ifaces = append(devs[i].Ifaces, r.Iface)
			}
		}
	}
	return devs
}

// offDevices lists the wifi-devices the wireless status marks disabled.
func offDevices(b []byte) []string {
	var st map[string]struct {
		Disabled bool `json:"disabled"`
	}
	if json.Unmarshal(b, &st) != nil {
		return nil
	}
	var out []string
	for sec, r := range st {
		if r.Disabled {
			out = append(out, sec)
		}
	}
	sort.Strings(out)
	return out
}

// radioKey is the radio an interface belongs to: its wifi-device section
// when the wireless status lists the interface, else its phy.
func radioKey(r Radio, devs []wifiDevice) string {
	for _, d := range devs {
		if slices.Contains(d.Ifaces, r.Iface) {
			return "dev " + d.Section
		}
	}
	return "phy " + r.Phy
}

// withDevices takes each radio's band from its wifi-device (an interface
// waiting on DFS or failed to start has frequency 0, which read as 2.4 GHz)
// and adds the enabled wifi-devices that have no interface up, so the
// controller sees every band, as a UniFi AP reports its radios with or
// without WLANs. Without the status the radios stay as read from iwinfo.
func withDevices(radios []Radio, devs []wifiDevice) []Radio {
	for _, d := range devs {
		found := false
		for i := range radios {
			for _, v := range radios[i].VAPs {
				if slices.Contains(d.Ifaces, v.Iface) {
					radios[i].Section, radios[i].Band, found = d.Section, d.Band, true
				}
			}
		}
		if !found {
			radios = append(radios, Radio{Section: d.Section, Band: d.Band, Channel: d.Channel, Width: d.Width})
		}
	}
	for i := range radios {
		if radios[i].Band == "" {
			radios[i].Band = "ng" // no frequency and no wifi-device: the old guess
		}
	}
	return radios
}

// netifd names our PPSK AP/VLAN interfaces <BSS>-v<vid>. iwinfo
// enumerates them separately, but the controller knows only the parent BSS.
// Merge before grouping by phy so an extra VAP cannot shift the radio names.
func mergeVLANStations(radios []Radio, secs *secMap) []Radio {
	vlans := strings.Fields(string(secs.get("apvlans")))
	if len(vlans) == 0 {
		return radios
	}
	byName := make(map[string]*Radio)
	for i := range radios {
		byName[radios[i].Iface] = &radios[i]
	}
	merged := map[string]bool{}
	for _, child := range radios {
		j := strings.LastIndex(child.Iface, "-v")
		if j < 1 {
			continue
		}
		suffix := child.Iface[j+2:]
		vid, err := strconv.Atoi(suffix)
		if err != nil || vid < 1 || vid > 4094 || strconv.Itoa(vid) != suffix {
			continue
		}
		parent := byName[child.Iface[:j]]
		if parent == nil || parent.Phy != child.Phy || parent.Mode != "Master" || child.Mode == "Client" {
			continue
		}
		// Require the kernel AP/VLAN type so a similarly named BSS stays separate.
		if !slices.Contains(vlans, child.Iface) {
			continue
		}
		var hc struct {
			Clients map[string]struct{ HT, VHT, HE bool }
		}
		_ = json.Unmarshal(secs.get("hostapd "+parent.Iface), &hc)
		seen := map[string]int{}
		for i, st := range parent.Stations {
			seen[st.MAC] = i
		}
		for _, st := range child.Stations {
			if c, ok := hc.Clients[st.MAC]; ok {
				st.HT, st.VHT, st.HE = c.HT, c.VHT, c.HE
			}
			if i, ok := seen[st.MAC]; ok {
				if st.Authorized && !parent.Stations[i].Authorized {
					parent.Stations[i] = st
				}
				continue
			}
			seen[st.MAC] = len(parent.Stations)
			parent.Stations = append(parent.Stations, st)
		}
		merged[child.Iface] = true
	}
	return slices.DeleteFunc(radios, func(r Radio) bool { return merged[r.Iface] })
}

func parseRadio(iface, phy string, secs *secMap) (Radio, error) {
	r := Radio{Iface: iface, Phy: phy}
	var info struct {
		SSID, BSSID string
		Mode        string                `json:"mode"`
		Channel     int                   `json:"channel"`
		Frequency   int                   `json:"frequency"`
		TxPower     int                   `json:"txpower"`
		Noise       int                   `json:"noise"`
		HTMode      string                `json:"htmode"`
		HWModes     []string              `json:"hwmodes"`
		HTModes     []string              `json:"htmodes"`
		Hardware    struct{ Name string } `json:"hardware"`
		Encryption  struct {
			WPA            []int    `json:"wpa"`
			Authentication []string `json:"authentication"`
		} `json:"encryption"`
	}
	if err := json.Unmarshal(secs.get("iface "+iface+" "+phy), &info); err != nil {
		return r, err
	}
	r.SSID, r.BSSID, r.Mode = info.SSID, strings.ToLower(info.BSSID), info.Mode
	if r.Mode == "Client" {
		r.uplinkMACs = stationMACs(secs, iface)
	}
	r.Channel, r.TxPower, r.Noise, r.HWName = info.Channel, info.TxPower, info.Noise, info.Hardware.Name
	r.Band = "na"
	switch {
	case info.Frequency == 0:
		r.Band = "" // not on a channel (DFS wait, failed start): see withDevices
	case info.Frequency < 3000:
		r.Band = "ng"
	case info.Frequency > 5925:
		r.Band = "6e" // 6 GHz (UniFi's name for the band)
	}
	r.Width = 20
	for _, w := range []int{160, 80, 40} {
		if strings.HasSuffix(info.HTMode, strconv.Itoa(w)) {
			r.Width = w
			break
		}
	}
	r.Encryption = strings.Join(info.Encryption.Authentication, "+")
	for _, m := range info.HWModes {
		r.VHT = r.VHT || m == "ac"
		r.HE = r.HE || m == "ax"
	}
	for _, m := range info.HTModes {
		r.W160 = r.W160 || strings.HasSuffix(m, "160")
	}

	var tp struct {
		Results []struct{ Dbm int } `json:"results"`
	}
	if json.Unmarshal(secs.get("txpw "+iface), &tp) == nil && len(tp.Results) > 0 {
		// On some ath12k radios iwinfo lists only 255 on 6 GHz.
		found := false
		for _, p := range tp.Results {
			if p.Dbm == 255 {
				continue
			}
			if !found || p.Dbm < r.TxMin {
				r.TxMin = p.Dbm
			}
			if !found || p.Dbm > r.TxMax {
				r.TxMax = p.Dbm
			}
			found = true
		}
		if !found && info.Frequency > 0 {
			// iw phy lists the maximum per frequency. Leave the unknown
			// minimum at zero and keep the current power from iwinfo.
			line := strings.TrimSpace(string(secs.get("freqpower " + iface)))
			var mhz, dbm float64
			var channel int
			_, err := fmt.Sscanf(line, "* %f MHz [%d] (%f dBm)", &mhz, &channel, &dbm)
			if err == nil && mhz == float64(info.Frequency) && dbm > 0 && dbm < 255 {
				r.TxMax = int(dbm)
			}
		}
	}
	r.NSS = 1
	if f := strings.Fields(string(secs.get("ant " + iface))); len(f) >= 4 {
		if m, err := strconv.ParseUint(strings.TrimPrefix(f[3], "0x"), 16, 32); err == nil && m > 0 {
			r.NSS = bits.OnesCount64(m)
		}
	}
	for _, line := range strings.Split(string(secs.get("survey "+iface)), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		n := atoi(strings.TrimSuffix(strings.TrimSpace(v), " ms"))
		switch strings.TrimSpace(k) {
		case "channel active time":
			r.Survey.Active = n
		case "channel busy time":
			r.Survey.Busy = n
		case "channel receive time":
			r.Survey.Rx = n
		case "channel transmit time":
			r.Survey.Tx = n
		}
	}
	r.Stats = map[string]int64{}
	for k, v := range keyvals(secs.get("stats " + iface)) {
		r.Stats[k] = atoi(v)
	}

	var al struct {
		Results []struct {
			MAC        string `json:"mac"`
			Signal     int    `json:"signal"`
			SignalAvg  int    `json:"signal_avg"`
			Noise      int    `json:"noise"`
			Inactive   int64  `json:"inactive"`
			Connected  int64  `json:"connected_time"`
			Authorized bool   `json:"authorized"`
			Rx, Tx     iwRate
		} `json:"results"`
	}
	if err := json.Unmarshal(secs.get("assoc "+iface), &al); err != nil {
		return r, fmt.Errorf("assoclist: %w", err)
	}
	// hostapd's flags per client, by lower-case MAC (no output for a STA
	// interface: it has no hostapd object)
	var hc struct {
		Clients map[string]struct{ HT, VHT, HE bool } `json:"clients"`
	}
	_ = json.Unmarshal(secs.get("hostapd "+iface), &hc)
	for _, a := range al.Results {
		st := Station{
			MAC: strings.ToLower(a.MAC), Signal: a.Signal, SignalAvg: a.SignalAvg, Noise: a.Noise,
			Inactive: a.Inactive, Connected: a.Connected, Authorized: a.Authorized,
			RxBytes: a.Rx.Bytes, TxBytes: a.Tx.Bytes, RxPackets: a.Rx.Packets, TxPackets: a.Tx.Packets,
			RxRate: a.Rx.Rate, TxRate: a.Tx.Rate, TxRetries: a.Tx.Retries, TxFailed: a.Tx.Failed,
			HT: a.Rx.HT || a.Tx.HT, VHT: a.Rx.VHT || a.Tx.VHT, HE: a.Rx.HE || a.Tx.HE, MHz: max(a.Rx.MHz, a.Tx.MHz), // rx alone is 20 after a legacy-rate keep-alive
			NSS: max(a.Rx.streams(), a.Tx.streams()), TxMCS: a.Tx.mcs(),
		}
		// the rates show what the last frames used (a Wi-Fi 4 client's
		// keep-alives go at legacy rates); hostapd what it associated with.
		// Either one saying yes counts: a hostapd that does not report a
		// flag must not take away what the rates show.
		if c, ok := hc.Clients[st.MAC]; ok {
			st.HT, st.VHT, st.HE = st.HT || c.HT, st.VHT || c.VHT, st.HE || c.HE
		}
		r.Stations = append(r.Stations, st)
	}
	return r, nil
}

// iwRate is the rx or tx side of an iwinfo assoclist entry: mcs is there
// for HT and later rates, nss for VHT and later.
type iwRate struct {
	Packets, Bytes   int64
	Rate, MHz        int
	MCS, NSS         int
	HT, VHT, HE, EHT bool
	Retries, Failed  int64
}

// streams: the rate's spatial streams, 0 for a legacy rate. An HT MCS
// index carries them: 0-7 is one stream, 8-15 two, up to 31.
func (r iwRate) streams() int {
	if r.NSS > 0 {
		return r.NSS
	}
	if r.HT && r.MCS >= 0 && r.MCS < 32 {
		return r.MCS/8 + 1
	}
	return 0
}

// mcs: the rate's MCS index, -1 for a legacy rate.
func (r iwRate) mcs() int {
	if r.HT || r.VHT || r.HE || r.EHT {
		return r.MCS
	}
	return -1
}

type secMap struct {
	order []string
	data  map[string][]byte
}

func (m *secMap) get(name string) []byte { return m.data[name] }

func sections(out []byte) *secMap {
	m := &secMap{data: map[string][]byte{}}
	var cur string
	var buf bytes.Buffer
	flush := func() {
		if cur != "" {
			m.data[cur] = append([]byte(nil), buf.Bytes()...)
			m.order = append(m.order, cur)
		}
		buf.Reset()
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		line := sc.Text()
		if name, ok := strings.CutPrefix(line, "=== "); ok {
			flush()
			cur = name
			continue
		}
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	flush()
	return m
}

func keyvals(b []byte) map[string]string {
	kv := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return kv
}

func atoi(s string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n
}

// CollectScript returns the read-only shell script Collect runs.
func CollectScript() string { return collectScript }

// localRun runs a command with sh on this machine (Target.Addr "local").
func localRun(cmd string, stdin []byte) ([]byte, error) {
	c := exec.Command("/bin/sh", "-c", cmd)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if stdin != nil {
		c.Stdin = bytes.NewReader(stdin)
	}
	if err := c.Run(); err != nil {
		return out.Bytes(), fmt.Errorf("%v: %s", err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}
