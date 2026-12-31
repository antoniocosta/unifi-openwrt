// SPDX-License-Identifier: GPL-2.0-or-later

package ftrelay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// BSS is one hostapd BSS the relay serves: an AP interface with 802.11r
// whose key holders are the wildcard pair with the controller's key.
type BSS struct {
	Iface  string
	BSSID  MAC
	Bridge string  // hostapd's ft_iface: where it sends and hears RRB frames
	WLAN   [2]byte // mobility domain
	Key    []byte  // the WLAN's 802.11r key, 16 bytes
}

// Relay moves RRB frames between hostapd and the UniFi APs on the LAN.
//
// hostapd keeps its normal interface for these frames, the bridge of the
// WLAN's network, so the Wi-Fi configuration never names anything the relay
// makes: without the relay (daemon stopped, package gone after a firmware
// upgrade) the Wi-Fi still starts, only the key exchange with UniFi APs
// stops.
//
// Out: hostapd's frames are read from the bridge as they leave, and sent
// again in UniFi's layout from the bridge's own address. (The originals
// leave too; UniFi APs drop them as too short.)
//
// In: a frame in UniFi's layout is rebuilt in upstream's and handed to
// hostapd through a veth pair of which one end is a port of the bridge:
// what the relay sends into the other end arrives at the bridge like a
// frame from the network, addressed to the BSSID, and goes up to hostapd's
// socket. That needs the kernel's veth driver (kmod-veth).
type Relay struct {
	Logf    func(format string, a ...any)
	Verbose bool
	// Kick removes a client that a UniFi AP announced as its own.
	Kick func(iface string, client MAC)
	// HostapdDir contains the per-BSS control sockets for station events.
	HostapdDir string

	syncing  sync.Mutex // one Sync or Close at a time, taken before mu
	mu       sync.Mutex
	links    map[string]*link // by bridge
	bss      []BSS
	seen     map[MAC]arrival // clients that joined here
	monitors map[string]*stationMonitor
	dropped  map[MAC]int64 // the announcement (its time) that last dropped a client

	walkTime time.Duration // for tests, 0: walkTimeout

	logMu sync.Mutex
	once  map[string]time.Time // bounded cache of log lines said once in a while
}

type arrival struct {
	iface string
	at    time.Time
}

// link is the relay's plumbing on one bridge (or bridge VLAN subinterface such
// as br-lan.1, where master is the parent bridge br-lan and vlan is 1).
type link struct {
	bridge      string // hostapd's ft_iface (tap + outgoing socket, e.g. br-lan or br-lan.1)
	master      string // actual Linux bridge that owns port (e.g. br-lan)
	vlan        uint16 // >0 when bridge is <master>.<vlan> under vlan_filtering=1
	bridgeIndex int    // ifindex of bridge when opened (detects recreated VLAN subinterfaces)
	bridgeMAC   MAC
	port, peer  string // veth: port is in master, the relay writes into peer
	tap, inj    int    // sockets: on bridge, on peer
	peerIndex   int
	stop        chan struct{}
}

const (
	packetOutgoing    = 4
	ethPAll           = 0x0003
	logOnceInterval   = 10 * time.Minute
	logOnceMaxEntries = 64
	maxAssociations   = 2048
)

// vethNames are the names of the n-th pair.
func vethNames(n int) (port, peer string) {
	return fmt.Sprintf("uowft%d", n), fmt.Sprintf("uowfp%d", n)
}

// Probe reports whether this kernel can make a veth pair.
func Probe() error {
	a, b := "uowftprobe", "uowfpprobe"
	delLink(a)
	if err := addVeth(a, b); err != nil {
		if errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOTSUP) {
			return errors.New("the kernel has no veth driver (package kmod-veth)")
		}
		return fmt.Errorf("making a veth pair: %w", err)
	}
	return delLink(a)
}

func (r *Relay) logf(format string, a ...any) {
	if r.Logf != nil {
		r.Logf(format, a...)
	}
}

// logOnce says a line at most once in ten minutes per key.
func (r *Relay) logOnce(key, format string, a ...any) {
	r.logOnceAt(time.Now(), key, format, a...)
}

func (r *Relay) logOnceAt(now time.Time, key, format string, a ...any) {
	r.logMu.Lock()
	if t, ok := r.once[key]; ok {
		if now.Sub(t) < logOnceInterval {
			r.logMu.Unlock()
			return
		}
	} else if len(r.once) >= logOnceMaxEntries {
		for k, t := range r.once {
			if now.Sub(t) >= logOnceInterval {
				delete(r.once, k)
			}
		}
		if len(r.once) >= logOnceMaxEntries {
			r.logMu.Unlock()
			return
		}
	}
	if r.once == nil {
		r.once = map[string]time.Time{}
	}
	r.once[key] = now
	r.logMu.Unlock()
	r.logf(format, a...)
}

// Sync makes the relay serve exactly these BSSes: it opens the plumbing on
// their bridges, repairs it where something took it apart (a network
// reload removes foreign bridge ports), and closes what is no longer used.
// Call it at start, after every Wi-Fi change, and every now and then.
func (r *Relay) Sync(bss []BSS) error {
	r.syncing.Lock()
	defer r.syncing.Unlock()
	err := r.syncLinks(bss)
	r.syncMonitors()
	return err
}

func (r *Relay) syncLinks(bss []BSS) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.links == nil {
		r.links, r.seen = map[string]*link{}, map[MAC]arrival{}
	}
	want := map[string]bool{}
	for _, b := range bss {
		want[b.Bridge] = true
	}
	for name, l := range r.links {
		if !want[name] || !l.healthy() {
			l.close()
			delete(r.links, name)
		}
	}
	var names []string
	for name := range want {
		names = append(names, name)
	}
	sort.Strings(names)
	var firstErr error
	for _, name := range names {
		if r.links[name] != nil {
			continue
		}
		l, err := r.open(name)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("bridge %s: %w", name, err)
			}
			continue
		}
		r.links[name] = l
		go r.read(l)
	}
	r.bss = nil
	for _, b := range bss {
		if r.links[b.Bridge] != nil {
			r.bss = append(r.bss, b)
		}
	}
	return firstErr
}

// Serving returns the BSSes the relay works for right now.
func (r *Relay) Serving() []BSS {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]BSS(nil), r.bss...)
}

// Close takes everything down.
func (r *Relay) Close() {
	r.syncing.Lock()
	defer r.syncing.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	for name, l := range r.links {
		l.close()
		delete(r.links, name)
	}
	r.bss = nil
	for _, m := range r.monitors {
		r.stopMonitor(m)
	}
	clear(r.seen)
}

func (l *link) healthy() bool {
	if masterOf(l.port) != l.master {
		return false
	}
	br, err := net.InterfaceByName(l.bridge)
	if err != nil || br.Index != l.bridgeIndex {
		return false
	}
	return true
}

// parseBridgeVLANIface splits "<bridge>.<vid>" (vid 1..4094) into its parent
// bridge name and VLAN ID.
func parseBridgeVLANIface(name string) (string, uint16, bool) {
	base, vidStr, ok := strings.Cut(name, ".")
	if !ok || base == "" {
		return "", 0, false
	}
	v, err := strconv.Atoi(vidStr)
	if err != nil || v < 1 || v > 4094 || strconv.Itoa(v) != vidStr {
		return "", 0, false
	}
	return base, uint16(v), true
}

// resolveBridgeMaster returns the Linux bridge that owns the relay's veth port
// and the VLAN ID to mark PVID+untagged (0 for a plain bridge). When hostapd
// sets ft_iface=br-lan.1 on a vlan_filtering=1 bridge, the veth port attaches
// to parent bridge br-lan with VLAN 1 while the tap socket stays on br-lan.1.
func resolveBridgeMaster(iface string) (string, uint16) {
	if _, err := os.Stat("/sys/class/net/" + iface + "/bridge"); err == nil {
		return iface, 0
	}
	if base, vid, ok := parseBridgeVLANIface(iface); ok {
		if _, err := os.Stat("/sys/class/net/" + base + "/bridge"); err == nil {
			return base, vid
		}
	}
	return iface, 0
}

func (l *link) close() {
	close(l.stop)
	syscall.Close(l.tap)
	syscall.Close(l.inj)
	delLink(l.port)
}

// open builds the plumbing on one bridge (or bridge VLAN subinterface).
func (r *Relay) open(bridge string) (*link, error) {
	br, err := net.InterfaceByName(bridge)
	if err != nil {
		return nil, err
	}
	if len(br.HardwareAddr) != 6 {
		return nil, errors.New("not an Ethernet interface")
	}
	masterName, vlanID := resolveBridgeMaster(bridge)
	master := br
	if masterName != bridge {
		master, err = net.InterfaceByName(masterName)
		if err != nil {
			return nil, fmt.Errorf("parent bridge %s: %w", masterName, err)
		}
	}
	// a free pair number: one pair per bridge
	used := map[string]bool{}
	for _, l := range r.links {
		used[l.port] = true
	}
	n := 0
	for ; ; n++ {
		if p, _ := vethNames(n); !used[p] {
			break
		}
	}
	l := &link{bridge: bridge, master: masterName, vlan: vlanID, bridgeIndex: br.Index, stop: make(chan struct{}), tap: -1, inj: -1}
	copy(l.bridgeMAC[:], br.HardwareAddr)
	l.port, l.peer = vethNames(n)
	delLink(l.port) // left over from a daemon that was killed
	if err := addVeth(l.port, l.peer); err != nil {
		return nil, fmt.Errorf("veth pair: %w", err)
	}
	fail := func(err error) (*link, error) {
		if l.tap >= 0 {
			syscall.Close(l.tap)
		}
		if l.inj >= 0 {
			syscall.Close(l.inj)
		}
		delLink(l.port)
		return nil, err
	}
	// Nothing but the relay's frames belongs on the pair: no addresses, and
	// the bridge floods nothing into its port.
	for _, n := range []string{l.port, l.peer} {
		os.WriteFile("/proc/sys/net/ipv6/conf/"+n+"/disable_ipv6", []byte("1"), 0)
	}
	port, err := net.InterfaceByName(l.port)
	if err != nil {
		return fail(err)
	}
	peer, err := net.InterfaceByName(l.peer)
	if err != nil {
		return fail(err)
	}
	l.peerIndex = peer.Index
	if err := setLink(port.Index, master.Index); err != nil {
		return fail(fmt.Errorf("adding %s to %s: %w", l.port, masterName, err))
	}
	if vlanID > 0 {
		if err := setBridgeVLAN(port.Index, vlanID); err != nil {
			return fail(fmt.Errorf("setting VLAN %d on %s: %w", vlanID, l.port, err))
		}
	}
	if err := setLink(peer.Index, 0); err != nil {
		return fail(err)
	}
	for _, f := range []string{"unicast_flood", "multicast_flood", "broadcast_flood"} {
		os.WriteFile("/sys/class/net/"+l.port+"/brport/"+f, []byte("0"), 0)
	}
	if l.tap, err = packetSocket(br.Index, ethPAll, true); err != nil {
		return fail(err)
	}
	if l.inj, err = packetSocket(peer.Index, 0, false); err != nil {
		return fail(err)
	}
	return l, nil
}

// packetSocket opens a raw socket on one interface. proto 0 = send only.
// With filter, it hears only the two EtherTypes the relay reads.
func packetSocket(ifindex int, proto uint16, filter bool) (int, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if filter {
		// EtherType at offset 12: accept 0x88b7 and 0x890d only
		f := []syscall.SockFilter{
			{Code: 0x28, K: 12},
			{Code: 0x15, Jt: 1, K: EtherRRB},
			{Code: 0x15, Jf: 1, K: EtherRoam},
			{Code: 0x06, K: 0xffff},
			{Code: 0x06, K: 0},
		}
		if err := syscall.AttachLsf(fd, f); err != nil {
			syscall.Close(fd)
			return -1, err
		}
	}
	tv := syscall.Timeval{Sec: 1}
	syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(proto), Ifindex: ifindex}); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

// read is the loop on a bridge's socket.
func (r *Relay) read(l *link) {
	buf := make([]byte, 2048)
	for {
		select {
		case <-l.stop:
			return
		default:
		}
		n, from, err := syscall.Recvfrom(l.tap, buf, 0)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EINTR {
				continue
			}
			select {
			case <-l.stop:
			default:
				r.logf("FT: reading %s: %v", l.bridge, err)
				time.Sleep(time.Second)
			}
			continue
		}
		ll, ok := from.(*syscall.SockaddrLinklayer)
		if !ok || n < 14 {
			continue
		}
		for _, out := range r.handle(l.bridge, l.bridgeMAC, buf[:n], ll.Pkttype == packetOutgoing, time.Now()) {
			fd, idx := l.tap, 0
			if out.inject {
				fd, idx = l.inj, l.peerIndex
			} else if ifi, err := net.InterfaceByName(l.bridge); err == nil {
				idx = ifi.Index
			}
			if err := syscall.Sendto(fd, out.frame, 0, &syscall.SockaddrLinklayer{Ifindex: idx, Halen: 6}); err != nil {
				r.logOnce("send "+l.bridge, "FT: sending on %s: %v", l.bridge, err)
			}
		}
	}
}

// output is a frame to send: into hostapd (inject) or to the LAN.
type output struct {
	frame  []byte
	inject bool
}

func (r *Relay) local(bridge string) map[MAC]BSS {
	m := map[MAC]BSS{}
	for _, b := range r.bss {
		if b.Bridge == bridge {
			m[b.BSSID] = b
		}
	}
	return m
}

// handle decides what to do with one frame seen on a bridge. It holds all
// of the relay's logic and touches no socket.
func (r *Relay) handle(bridge string, bridgeMAC MAC, f []byte, outgoing bool, now time.Time) []output {
	var dst, src MAC
	copy(dst[:], f)
	copy(src[:], f[6:])
	p := f[14:]
	r.mu.Lock()
	defer r.mu.Unlock()
	local := r.local(bridge)
	switch binary.BigEndian.Uint16(f[12:]) {
	case EtherRRB:
		// Other protocols share the OUI Extended EtherType with RRB.
		if !bytes.HasPrefix(p, rrbPrefix) {
			return nil
		}
		if outgoing {
			// hostapd -> UniFi APs
			if _, mine := local[src]; !mine {
				return nil // the relay's own frames, or a BSS it does not serve
			}
			if _, mine := local[dst]; mine {
				return nil
			}
			u, ok := ToUniFi(p, src, dst)
			if !ok {
				if r.Verbose {
					r.logOnceAt(now, "rrb out "+bridge, "FT: RRB skipped on %s: unexpected outgoing layout", bridge)
				}
				return nil
			}
			if r.Verbose {
				r.logf("FT: type %d %s -> %s: to the LAN (%s)", p[5], src, dst, Broadcast)
			}
			return []output{{frame: Frame(Broadcast, bridgeMAC, EtherRRB, u)}}
		}
		// UniFi AP -> hostapd
		up, isrc, idst, ok := FromUniFi(p)
		if !ok {
			if r.Verbose && !IsUpstream(p) {
				r.logOnceAt(now, "rrb in "+bridge, "FT: RRB skipped on %s: unexpected incoming layout", bridge)
			}
			if _, mine := local[dst]; !mine && IsUpstream(p) && src != bridgeMAC {
				r.logOnce("upstream "+src.String(), "FT: %s sends key-exchange frames in upstream hostapd's layout (an OpenWrt AP without this relay): hostapd talks to it directly", src)
			}
			return nil
		}
		if _, mine := local[isrc]; mine {
			return nil
		}
		var outs []output
		for bssid := range local {
			if idst == Broadcast || idst == bssid {
				outs = append(outs, output{frame: Frame(bssid, isrc, EtherRRB, up), inject: true})
			}
		}
		if r.Verbose {
			r.logf("FT: type %d %s -> %s: to hostapd (%d BSS)", up[5], isrc, idst, len(outs))
		}
		return outs
	case EtherRoam:
		if outgoing {
			return nil
		}
		r.roamed(local, p, now)
	}
	return nil
}

// roamed handles a UniFi AP's roam announcement: the client is on that AP
// now, so it is dropped here unless it came back since.
func (r *Relay) roamed(local map[MAC]BSS, p []byte, now time.Time) {
	sender, wlan, ok := RoamHeader(p)
	if !ok {
		return
	}
	if _, mine := local[sender]; mine {
		return
	}
	// A mobility domain can span BSSes with different keys. Map order
	// must not decide which of them can process a legitimate move.
	tried := make(map[[16]byte]bool)
	for _, b := range local {
		if b.WLAN != wlan || len(b.Key) != 16 {
			continue
		}
		key := [16]byte(b.Key)
		if tried[key] {
			continue
		}
		tried[key] = true
		ro, err := ParseRoam(p, b.Key)
		if err != nil {
			continue
		}
		if d := now.Sub(ro.Time); d > RoamMaxAge || d < -RoamMaxAhead {
			r.logOnce("roamclock", "ROAM: announcement from %s ignored: its time differs from this AP's clock by %s", sender, d.Round(time.Second))
			return
		}
		// The announcement that last dropped a client cannot drop it again:
		// A copy of one stamped ahead could otherwise drop a client that has
		// come back since. A lower stamp counts, as clocks differ.
		if t, ok := r.dropped[ro.Client]; ok && t == ro.Time.Unix() {
			return
		}
		a, here := r.seen[ro.Client]
		// Only the wrapped client and whole-second timestamp establish
		// ordering. A local join generates an announcement in that same
		// second. Ambiguous ties must keep the local association.
		if !here || ro.Time.Unix() <= a.at.Unix() {
			return
		}
		// The outer WLAN and sender are hints. Require the association
		// to belong to this bridge, mobility domain and key.
		matched := false
		for _, current := range local {
			if current.Iface == a.iface && current.WLAN == b.WLAN && bytes.Equal(current.Key, b.Key) {
				matched = true
				break
			}
		}
		if !matched {
			return
		}
		delete(r.seen, ro.Client)
		if r.dropped == nil {
			r.dropped = map[MAC]int64{}
		}
		for mac, t := range r.dropped {
			if now.Sub(time.Unix(t, 0)) > RoamMaxAge {
				delete(r.dropped, mac) // the age check refuses it by now
			}
		}
		r.dropped[ro.Client] = ro.Time.Unix()
		r.logf("ROAM: %s moved to %s: dropped from %s", ro.Client, sender, a.iface)
		if r.Kick != nil {
			go r.Kick(a.iface, ro.Client)
		}
		return
	}
	if len(tried) != 0 {
		r.logOnce("roamkey "+sender.String(), "ROAM: an announcement from %s for this WLAN does not decrypt with its 802.11r key", sender)
	}
}

// record bounds memory even when disconnect events go missing. Caller
// holds r.mu.
func (r *Relay) record(client MAC, a arrival) {
	if _, known := r.seen[client]; !known && len(r.seen) >= maxAssociations {
		var oldest MAC
		for mac, a := range r.seen {
			if oldest == (MAC{}) || a.at.Before(r.seen[oldest].at) {
				oldest = mac
			}
		}
		delete(r.seen, oldest)
	}
	r.seen[client] = a
}

// joined records a hostapd authorization and tells the UniFi APs so the one
// the client left drops it. Caller holds r.mu.
func (r *Relay) joined(iface string, client MAC, now time.Time) {
	for _, b := range r.bss {
		if b.Iface != iface {
			continue
		}
		r.record(client, arrival{iface: iface, at: now})
		l := r.links[b.Bridge]
		if l == nil || len(b.Key) != 16 {
			return
		}
		p, err := Roam{BSSID: b.BSSID, WLAN: b.WLAN, Client: client, Time: now}.Bytes(b.Key)
		if err != nil {
			return
		}
		idx := 0
		if ifi, err := net.InterfaceByName(l.bridge); err == nil {
			idx = ifi.Index
		}
		if err := syscall.Sendto(l.tap, Frame(RoamGroup, l.bridgeMAC, EtherRoam, p), 0, &syscall.SockaddrLinklayer{Ifindex: idx, Halen: 6}); err != nil {
			r.logOnce("roamsend", "ROAM: sending the announcement: %v", err)
		} else if r.Verbose {
			r.logf("ROAM: %s joined %s: announced", client, iface)
		}
		return
	}
}
