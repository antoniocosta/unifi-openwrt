// SPDX-License-Identifier: GPL-2.0-or-later

package ftrelay

import (
	"bytes"
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"
)

func mac(t *testing.T, s string) MAC {
	t.Helper()
	m, err := ParseMAC(s)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func testRelay(t *testing.T) (*Relay, *[]string) {
	var logs []string
	r := &Relay{seen: map[MAC]arrival{}, Verbose: true}
	r.Logf = func(f string, a ...any) { logs = append(logs, f) }
	key := unhex(t, "00112233445566778899aabbccddeeff")
	r.bss = []BSS{
		{Iface: "phy0-ap0", BSSID: mac(t, "02:aa:aa:aa:aa:01"), Bridge: "br-lan", WLAN: [2]byte{0xa1, 0xb2}, Key: key},
		{Iface: "phy1-ap0", BSSID: mac(t, "02:aa:aa:aa:aa:02"), Bridge: "br-lan", WLAN: [2]byte{0xa1, 0xb2}, Key: key},
		{Iface: "phy0-ap1", BSSID: mac(t, "02:aa:aa:aa:aa:03"), Bridge: "br-iot", WLAN: [2]byte{0xc3, 0xd4}, Key: key},
	}
	return r, &logs
}

func TestHandleRRB(t *testing.T) {
	r, _ := testRelay(t)
	brMAC := mac(t, "02:bb:bb:bb:bb:00")
	unifiEth := mac(t, "02:11:11:11:11:00")
	unifiBSS := mac(t, "02:11:11:11:11:05")
	u := unhex(t, unifiSeqReq)
	now := time.Now()

	// in: a UniFi AP's broadcast goes to each BSS on that bridge, one copy
	// each, addressed to the BSSID, from the UniFi BSSID, in upstream's layout
	outs := r.handle("br-lan", brMAC, Frame(Broadcast, unifiEth, EtherRRB, u), false, now)
	if len(outs) != 2 {
		t.Fatalf("broadcast in: %d frames", len(outs))
	}
	for _, o := range outs {
		var dst, src MAC
		copy(dst[:], o.frame)
		copy(src[:], o.frame[6:])
		if !o.inject || src != unifiBSS || (dst != r.bss[0].BSSID && dst != r.bss[1].BSSID) || !IsUpstream(o.frame[14:]) {
			t.Errorf("in: inject=%v %s -> %s", o.inject, src, dst)
		}
	}
	// out: hostapd answers the UniFi BSS: translated, from the bridge's
	// address, to everyone; the inner address still selects the UniFi BSS
	up := outs[0].frame[14:]
	outs = r.handle("br-lan", brMAC, Frame(unifiBSS, r.bss[0].BSSID, EtherRRB, up), true, now)
	if len(outs) != 1 || outs[0].inject {
		t.Fatalf("out: %+v", outs)
	}
	f := outs[0].frame
	if !bytes.Equal(f[:6], Broadcast[:]) || !bytes.Equal(f[6:12], brMAC[:]) {
		t.Errorf("out addresses: % x", f[:12])
	}
	_, isrc, idst, ok := FromUniFi(f[14:])
	if !ok || isrc != r.bss[0].BSSID || idst != unifiBSS {
		t.Errorf("out: %v %s -> %s", ok, isrc, idst)
	}

	// out: a broadcast, or a BSS not heard yet, goes to everyone
	other := mac(t, "02:22:22:22:22:05")
	for _, dst := range []MAC{Broadcast, other} {
		outs = r.handle("br-lan", brMAC, Frame(dst, r.bss[1].BSSID, EtherRRB, up), true, now)
		if len(outs) != 1 || !bytes.Equal(outs[0].frame[:6], Broadcast[:]) {
			t.Errorf("out to %s: %+v", dst, outs)
		}
	}

	// nothing happens for: the relay's own frames leaving, hostapd's frames
	// to another BSS on this AP, frames of a BSS on another bridge, upstream
	// frames coming in (hostapd hears those itself), the injected frame
	// coming up the bridge, and a unicast for somebody else
	for name, c := range map[string]struct {
		f   []byte
		out bool
	}{
		"own translated frame":  {Frame(unifiEth, brMAC, EtherRRB, f[14:]), true},
		"between own BSSes":     {Frame(r.bss[1].BSSID, r.bss[0].BSSID, EtherRRB, up), true},
		"BSS of another bridge": {Frame(Broadcast, r.bss[2].BSSID, EtherRRB, up), true},
		"upstream frame in":     {Frame(Broadcast, other, EtherRRB, up), false},
		"injected frame":        {Frame(r.bss[0].BSSID, unifiBSS, EtherRRB, up), false},
		"UniFi unicast for another AP": {Frame(other, unifiEth, EtherRRB,
			append(append(append([]byte{}, u[:12]...), other[:]...), u[18:]...)), false},
	} {
		if outs := r.handle("br-lan", brMAC, c.f, c.out, now); len(outs) != 0 {
			t.Errorf("%s: %d frames", name, len(outs))
		}
	}
}

func TestLogOnceBounded(t *testing.T) {
	r, logs := testRelay(t)
	now := time.Unix(1700000100, 0)
	for i := 0; i < logOnceMaxEntries+10; i++ {
		r.logOnceAt(now, fmt.Sprintf("peer-%d", i), "unknown peer")
	}
	if got := len(r.once); got != logOnceMaxEntries {
		t.Fatalf("log cache has %d entries, want %d", got, logOnceMaxEntries)
	}
	if got := len(*logs); got != logOnceMaxEntries {
		t.Fatalf("wrote %d logs, want %d", got, logOnceMaxEntries)
	}

	r.logOnceAt(now.Add(logOnceInterval), "new-peer", "unknown peer")
	if got := len(r.once); got != 1 {
		t.Fatalf("log cache has %d entries after expiry, want 1", got)
	}
	if got := len(*logs); got != logOnceMaxEntries+1 {
		t.Fatalf("wrote %d logs after expiry, want %d", got, logOnceMaxEntries+1)
	}
}

func TestHandleRoam(t *testing.T) {
	r, logs := testRelay(t)
	brMAC := mac(t, "02:bb:bb:bb:bb:00")
	unifiEth := mac(t, "02:11:11:11:11:00")
	unifiBSS := mac(t, "02:11:11:11:11:05")
	client := mac(t, "02:33:33:33:33:01")
	now := time.Unix(1700000100, 0)
	kicked := make(chan string, 4)
	r.Kick = func(iface string, c MAC) { kicked <- iface + " " + c.String() }
	announce := func(wlan [2]byte, key []byte, at time.Time) []byte {
		p, err := Roam{BSSID: unifiBSS, WLAN: wlan, Client: client, Time: at}.Bytes(key)
		if err != nil {
			t.Fatal(err)
		}
		return Frame(RoamGroup, unifiEth, EtherRoam, p)
	}
	wait := func() string {
		select {
		case s := <-kicked:
			return s
		case <-time.After(200 * time.Millisecond):
			return ""
		}
	}
	key, wlan := r.bss[0].Key, r.bss[0].WLAN

	// a client that is not here: nothing
	r.handle("br-lan", brMAC, announce(wlan, key, now), false, now)
	if s := wait(); s != "" {
		t.Errorf("unknown client kicked: %s", s)
	}
	// joined here a minute ago, announced by the UniFi AP now: dropped
	r.seen[client] = arrival{"phy1-ap0", now.Add(-time.Minute)}
	r.handle("br-lan", brMAC, announce(wlan, key, now), false, now)
	if s := wait(); s != "phy1-ap0 "+client.String() {
		t.Errorf("kick: %q", s)
	}
	// came back here after the announcement: kept
	r.seen[client] = arrival{"phy0-ap0", now.Add(2 * time.Second)}
	r.handle("br-lan", brMAC, announce(wlan, key, now), false, now.Add(3*time.Second))
	if s := wait(); s != "" {
		t.Errorf("client that came back was kicked: %s", s)
	}
	// stale announcement, another WLAN, wrong key: kept
	r.seen[client] = arrival{"phy0-ap0", now.Add(-time.Hour)}
	r.handle("br-lan", brMAC, announce(wlan, key, now.Add(-2*time.Minute)), false, now)
	r.handle("br-lan", brMAC, announce([2]byte{9, 9}, key, now), false, now)
	r.handle("br-lan", brMAC, announce(wlan, unhex(t, "ff112233445566778899aabbccddeeff"), now), false, now)
	if s := wait(); s != "" {
		t.Errorf("kicked on a bad announcement: %s", s)
	}
	joined := strings.Join(*logs, "\n")
	if !strings.Contains(joined, "clock") || !strings.Contains(joined, "does not decrypt") {
		t.Errorf("no log about the clock or the key:\n%s", joined)
	}
}

func TestParseHostapd(t *testing.T) {
	conf := `interface=phy0-ap0
bssid=02:aa:aa:aa:aa:01
ssid2="home"
bridge=br-lan
r0kh=ff:ff:ff:ff:ff:ff * 00112233445566778899aabbccddeeff
r1kh=00:00:00:00:00:00 00:00:00:00:00:00 00112233445566778899aabbccddeeff
mobility_domain=a1b2
ft_iface=br-lan

bss=phy0-ap1
bssid=02:aa:aa:aa:aa:02
bridge=br-lan
wpa_key_mgmt=WPA-PSK
interface=phy1-ap0
bssid=02:aa:aa:aa:aa:03
bridge=br-iot
r0kh=02:11:11:11:11:05 021111111105 00112233445566778899aabbccddeeff
mobility_domain=c3d4
`
	got := ParseHostapd(conf)
	if len(got) != 1 {
		t.Fatalf("%d BSSes: %+v", len(got), got)
	}
	b := got[0]
	if b.Iface != "phy0-ap0" || b.Bridge != "br-lan" || b.BSSID.String() != "02:aa:aa:aa:aa:01" || b.WLAN != [2]byte{0xa1, 0xb2} || len(b.Key) != 16 {
		t.Errorf("%+v", b)
	}
}

func TestParseEvent(t *testing.T) {
	c, joined, ok := parseEvent("<3>AP-STA-CONNECTED 02:33:33:33:33:01 auth_alg=ft")
	if !ok || !joined || c.String() != "02:33:33:33:33:01" {
		t.Errorf("connected: %v %v %s", ok, joined, c)
	}
	c, joined, ok = parseEvent("<3>AP-STA-DISCONNECTED 02:33:33:33:33:01\n")
	if !ok || joined || c.String() != "02:33:33:33:33:01" {
		t.Errorf("disconnected: %v %v %s", ok, joined, c)
	}
	for _, l := range []string{"", "hostapd: phy0-ap0: STA 02:33:33:33:33:01 IEEE 802.11: authenticated", "x: AP-STA-CONNECTED nonsense",
		"daemon.notice hostapd: phy0-ap0: AP-STA-CONNECTED 02:33:33:33:33:01",
		"<3>notice: AP-STA-CONNECTED 02:33:33:33:33:01",
		"<3>AP-STA-CONNECTED 02:33:33:33:33:01 auth_alg=ft\nother",
		"<3>AP-STA-CONNECTED invalid", "<3>AP-STA-CONNECTED ff:ff:ff:ff:ff:ff",
		"<3>AP-STA-DISCONNECTED 00:00:00:00:00:00",
	} {
		if _, _, ok := parseEvent(l); ok {
			t.Errorf("accepted %q", l)
		}
	}
}

func TestParseBridgeVLANIface(t *testing.T) {
	for _, tc := range []struct {
		in   string
		base string
		vid  uint16
		ok   bool
	}{
		{"br-lan.1", "br-lan", 1, true},
		{"br-lan.4094", "br-lan", 4094, true},
		{"br-lan", "", 0, false},
		{"br-lan.0", "", 0, false},
		{"br-lan.4095", "", 0, false},
		{"br-lan.01", "", 0, false},
		{"br-lan.foo", "", 0, false},
		{".1", "", 0, false},
	} {
		base, vid, ok := parseBridgeVLANIface(tc.in)
		if base != tc.base || vid != tc.vid || ok != tc.ok {
			t.Errorf("parseBridgeVLANIface(%q) = (%q, %d, %v), want (%q, %d, %v)", tc.in, base, vid, ok, tc.base, tc.vid, tc.ok)
		}
	}
}

func TestParseHostapdBridgeVLANFTIface(t *testing.T) {
	conf := `interface=phy0-ap0
bssid=02:aa:aa:aa:aa:01
bridge=br-lan
ft_iface=br-lan.1
r0kh=ff:ff:ff:ff:ff:ff * 00112233445566778899aabbccddeeff
r1kh=00:00:00:00:00:00 00:00:00:00:00:00 00112233445566778899aabbccddeeff
mobility_domain=a1b2
`
	got := ParseHostapd(conf)
	if len(got) != 1 || got[0].Bridge != "br-lan.1" {
		t.Fatalf("ParseHostapd(ft_iface=br-lan.1) = %+v, want Bridge=br-lan.1", got)
	}
}

func TestBridgeVLANBody(t *testing.T) {
	body := bridgeVLANBody(7, 1)
	// 16-byte ifinfomsg + 4-byte IFLA_AF_SPEC header + 8-byte IFLA_BRIDGE_FLAGS + 8-byte IFLA_BRIDGE_VLAN_INFO = 36 bytes.
	if len(body) != 36 {
		t.Fatalf("len(bridgeVLANBody) = %d, want 36", len(body))
	}
	if body[0] != syscall.AF_BRIDGE {
		t.Errorf("ifi_family = %d, want AF_BRIDGE (%d)", body[0], syscall.AF_BRIDGE)
	}
	if got := ne.Uint32(body[4:8]); got != 7 {
		t.Errorf("ifi_index = %d, want 7", got)
	}
	if got := ne.Uint16(body[18:20]); got != iflaAfSpec|nlaNested {
		t.Errorf("outer attr type = %#x, want %#x", got, iflaAfSpec|nlaNested)
	}
	if got := ne.Uint16(body[22:24]); got != iflaBridgeFlags {
		t.Errorf("flags attr type = %d, want %d", got, iflaBridgeFlags)
	}
	if got := ne.Uint16(body[24:26]); got != bridgeFlagsMaster {
		t.Errorf("bridge flags = %d, want %d", got, bridgeFlagsMaster)
	}
	if got := ne.Uint16(body[30:32]); got != iflaBridgeVlanInfo {
		t.Errorf("vlan attr type = %d, want %d", got, iflaBridgeVlanInfo)
	}
	if got := ne.Uint16(body[32:34]); got != bridgeVlanInfoPVID|bridgeVlanInfoUntag {
		t.Errorf("vlan flags = %#x, want %#x", got, bridgeVlanInfoPVID|bridgeVlanInfoUntag)
	}
	if got := ne.Uint16(body[34:36]); got != 1 {
		t.Errorf("vid = %d, want 1", got)
	}
}

// Exercise ordering and scope entirely in memory, with the normal wire format.
func TestRoamAssociationOrder(t *testing.T) {
	now := time.Unix(1800000000, 750000000)
	client := mac(t, "02:00:00:00:00:01")
	peer := mac(t, "02:00:00:00:00:02")
	for _, tc := range []struct {
		name, iface string
		join, move  time.Duration
	}{
		{"same second", "phy0-ap0", -500 * time.Millisecond, 0},
		{"earlier", "phy0-ap0", 0, -time.Second},
		// Further ahead than any clock the daemon accepts. A stamp only a
		// little ahead is a genuine move from an AP whose clock is fast.
		{"future", "phy0-ap0", -time.Second, 32 * time.Second},
		{"ahead, same second as the join", "phy0-ap0", 5 * time.Second, 5 * time.Second},
		{"different bridge", "phy0-ap1", -time.Second, 0},
		{"different domain", "phy0-ap2", -time.Second, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := testRelay(t)
			b := r.bss[0]
			r.bss = append(r.bss, BSS{Iface: "phy0-ap2", Bridge: b.Bridge, BSSID: MAC{2, 0, 0, 0, 0, 4}, WLAN: [2]byte{9, 9}, Key: b.Key})
			r.joined(tc.iface, client, now.Add(tc.join))
			p, err := (Roam{BSSID: peer, WLAN: b.WLAN, Client: client, Time: now.Add(tc.move)}).Bytes(b.Key)
			if err != nil {
				t.Fatal(err)
			}
			r.roamed(r.local(b.Bridge), p, now)
			if r.seen[client].iface != tc.iface {
				t.Fatal("local association removed")
			}
		})
	}
	r, _ := testRelay(t)
	b := r.bss[0]
	r.joined(b.Iface, client, now.Add(-time.Second))
	p, err := (Roam{BSSID: peer, WLAN: b.WLAN, Client: client, Time: now}).Bytes(b.Key)
	if err != nil {
		t.Fatal(err)
	}
	r.roamed(r.local(b.Bridge), p, now)
	if _, ok := r.seen[client]; ok {
		t.Fatal("later move ignored")
	}
	r.joined(b.Iface, client, now.Add(-time.Second))
	ahead, err := (Roam{BSSID: peer, WLAN: b.WLAN, Client: client, Time: now.Add(30 * time.Second)}).Bytes(b.Key)
	if err != nil {
		t.Fatal(err)
	}
	r.roamed(r.local(b.Bridge), ahead, now)
	if _, ok := r.seen[client]; ok {
		t.Fatal("move from an AP whose clock is ahead within the tolerance ignored")
	}
	r.joined(b.Iface, client, now)
	r.roamed(r.local(b.Bridge), p, now.Add(time.Second))
	if r.seen[client].iface != b.Iface {
		t.Fatal("duplicate removed new association")
	}
}

// Two BSSes on a bridge can share a mobility domain while using different
// keys. Each should accept moves only for its own clients regardless of
// the order in which the relay visits the BSSes.
func TestRoamSharedDomain(t *testing.T) {
	r, _ := testRelay(t)
	r.bss = r.bss[:2]
	r.bss[1].Key = unhex(t, "ffeeddccbbaa99887766554433221100")
	now := time.Unix(1800000000, 0)
	peer := mac(t, "02:00:00:00:00:03")
	for i, b := range r.bss {
		client := MAC{2, 0, 0, 0, 0, byte(i + 1)}
		r.joined(b.Iface, client, now.Add(-time.Second))
		move := Roam{BSSID: peer, WLAN: b.WLAN, Client: client, Time: now}
		for _, from := range []BSS{r.bss[1-i], b} {
			p, err := move.Bytes(from.Key)
			if err != nil {
				t.Fatal(err)
			}
			r.roamed(r.local(b.Bridge), p, now)
			_, here := r.seen[client]
			if here != (from.Iface != b.Iface) {
				t.Errorf("client on %s, key from %s: present=%t", b.Iface, from.Iface, here)
			}
		}
	}
}

// A copy of an announcement stamped ahead does not drop a client that came
// back, and a later genuine move still does.
func TestRoamReplay(t *testing.T) {
	r, _ := testRelay(t)
	b := r.bss[0]
	now := time.Unix(1800000000, 0)
	client, peer := MAC{2, 0, 0, 0, 0, 1}, MAC{2, 0, 0, 0, 0, 2}
	at := func(s int) time.Time { return now.Add(time.Duration(s) * time.Second) }
	move := func(stamp, heard int) {
		t.Helper()
		p, err := (Roam{BSSID: peer, WLAN: b.WLAN, Client: client, Time: at(stamp)}).Bytes(b.Key)
		if err != nil {
			t.Fatal(err)
		}
		r.roamed(r.local(b.Bridge), p, at(heard))
	}
	here := func() bool { _, ok := r.seen[client]; return ok }
	r.joined(b.Iface, client, at(-10))
	if move(20, 0); here() {
		t.Fatal("move ignored")
	}
	r.joined(b.Iface, client, at(5))
	if move(20, 6); !here() {
		t.Fatal("a copy dropped the client")
	}
	if move(30, 10); here() {
		t.Fatal("the next move was ignored")
	}
	// A move to an AP whose clock is behind that of the last one.
	r.joined(b.Iface, client, at(11))
	if move(15, 15); here() {
		t.Fatal("a move with a lower stamp was ignored")
	}
	r.joined(b.Iface, client, at(100))
	if move(101, 101); len(r.dropped) != 1 || r.dropped[client] != at(101).Unix() {
		t.Errorf("remembered: %v", r.dropped)
	}
	r.joined(b.Iface, peer, at(190))
	client = peer
	if move(200, 200); len(r.dropped) != 1 {
		t.Errorf("announcements past their age remembered: %v", r.dropped)
	}
}

func TestOtherOUIProtocols(t *testing.T) {
	r, logs := testRelay(t)
	for _, p := range [][]byte{{8, 0, 9, 0, 3}, {0, 0x13, 0x74, 0, 2}, rrbPrefix[:4], nil} {
		for _, outgoing := range []bool{false, true} {
			f := Frame(Broadcast, r.bss[0].BSSID, EtherRRB, p)
			if out := r.handle("br-lan", MAC{}, f, outgoing, time.Now()); len(out) != 0 || len(*logs) != 0 {
				t.Fatalf("treated %x as RRB (outgoing %v)", p, outgoing)
			}
		}
	}
}

func TestSkippedRRB(t *testing.T) {
	r, logs := testRelay(t)
	now := time.Unix(1000, 0)
	f := Frame(Broadcast, r.bss[0].BSSID, EtherRRB, rrbPrefix)
	send := func(outgoing bool) {
		if len(r.handle("br-lan", MAC{}, f, outgoing, now)) != 0 {
			t.Fatal("relayed a truncated RRB frame")
		}
	}
	r.Verbose = false
	send(false)
	send(true)
	if len(*logs) != 0 {
		t.Fatal(*logs)
	}
	r.Verbose = true
	for range 2 {
		send(false)
		send(true)
	}
	if len(*logs) != 2 || !strings.Contains((*logs)[0], "incoming") || !strings.Contains((*logs)[1], "outgoing") {
		t.Fatal(*logs)
	}
	now = now.Add(logOnceInterval + time.Second)
	send(false)
	if len(*logs) != 3 {
		t.Fatal(*logs)
	}
}
