# Internals

How unifi-openwrt works, for contributors. Everything here was worked out against
UniFi Network 10.6 and UAP firmware 6.8.2. Other versions may differ.

- [Security model](#security-model)
- [Protocol: Inform, adoption, keys](#protocol-inform-adoption-keys)
- [Config translation: System_cfg to UCI](#config-translation-system_cfg-to-uci)
- [Stats in the inform](#stats-in-the-inform)
- [Setup check: `uow -doctor`](#setup-check-uow--doctor)
- [UniFi AP "satisfaction" / WiFi Experience score: How it is computed](#unifi-ap-satisfaction--wifi-experience-score-how-it-is-computed)
- [Models and capability profiles](#models-and-capability-profiles)
- [Status LED](#status-led)
- [Mesh (wireless uplink)](#mesh-wireless-uplink)
- [VLANs](#vlans)
- [Guest WLANs and the guest portal](#guest-wlans-and-the-guest-portal)
- [RF scan and 802.11k neighbour list](#rf-scan-and-80211k-neighbour-list)
- [802.11r: Fast roaming with UniFi APs](#80211r-fast-roaming-with-unifi-aps)

## Security model

The daemon runs as root on the AP and changes its Wi-Fi, network and logins
on a controller's word. This is whom it believes, and the rules the code
keeps to. A change that breaks one of them is a bug, whatever else it does.

**Trusted**

- Root on the AP.
- The controller that adopted the AP. It is known by one thing only: The
  AP's own key, handed over at adoption. Not by its address, and not by the
  factory key.

**Not trusted**

- Other hosts of the AP's network, also when they use the controller's
  address.
- Guests, before and after they log in to a portal.
- Programs on the AP that do not run as root.
- Whatever is on the air: Beacons, neighbouring APs, client frames.
- Any packet that is not encrypted under the AP's own key, once it has one.

**What UniFi's protocol does not allow to fix**

- Before adoption every device uses the same public factory key, over plain
  HTTP. Whoever answers a new AP first can adopt it, as with a new UniFi AP.
  Adopt on a network you trust. Discovery widens this to the AP's subnet for
  its 15 minutes, which is why it is off by default.
- Replies carry no counter. A reply recorded on the way can be sent again
  while the key is the same. With AES-GCM it cannot be altered. The AP's
  own inform sent back to it is refused, as it has no reply type.
- AES-CBC, used until the controller switches GCM on, has no integrity
  check.
- The guest portal's cookie format is the controller's: AES-CBC without an
  integrity check. The AP can only parse it strictly and limit the tries.

**Rules**

1. After adoption, a reply counts only if it decodes under the AP's own key.
   A packet that is not encrypted is never taken. Once the controller has
   switched GCM on, only GCM replies count.
2. A new key for an adopted AP comes from the controller under the old key,
   or over SSH from a client with the site's device login. A source address
   alone is enough only until the controller has answered under the AP's
   key for the first time (a second try of an adoption), never after.
3. Text from the controller (replies, `system_cfg`) is data. Before it
   becomes part of a file name, a shell script, a `uci` batch or an `nft`
   ruleset it is checked against the characters that place allows, or
   quoted by the one function for that place (`shQuote`, the UCI batch
   writer). When in doubt the value is refused and the log says so.
4. A file that root writes and then runs, or reads back and believes, never
   sits in `/tmp` or another directory others can write to. The daemon's
   runtime directory is `/var/run/unifi-openwrt` (mode 700), its state
   directory `/etc/unifi-openwrt` (mode 700).
5. Secrets (keys, passphrases, password hashes) travel on stdin and are
   stored mode 600. They are never part of a command line, and a log line
   shows `<secret>` or `<hidden>` in their place, nothing worked out from them.
6. When a security setting cannot be applied as the controller asked, the
   WLAN or the feature stays off. It is never opened with weaker settings.
   A guest WLAN whose rules cannot be built or loaded is cut off: Its
   clients would otherwise be ordinary clients of the LAN. The rules are
   loaded before the apply that starts a guest WLAN, and a failure is tried
   again every 30 seconds. A guest WLAN that would come on the air, or get
   another interface name, while neither its rules nor the cut-off can be
   loaded is kept off. The rest of the apply goes on.
   Not closed:
   - After a restart of the AP the Wi-Fi is up before the daemon has loaded
     the rules. When the daemon's first reading fails then, it knows no
     interface to cut off until a try works, every 30 seconds. The same goes
     for a first reading that shows no radio. Rules of an earlier run of the
     daemon stay until the plan has run.
   - A guest WLAN whose name changes without an apply has no rules until the
     next look, up to 10 seconds: Its schedule gives it the name of an
     ordinary WLAN, or an ordinary WLAN's schedule moves it to a new one.
   - A schedule or a change by hand renames a guest interface while the AP
     reports no radios: That WLAN has no rules until the radios are back,
     and after a restart of the daemon until the plan that follows.
   - The controller makes an ordinary WLAN a guest WLAN while the AP reports no
     radios: It has no guest rules until the radios are back.
   - An interface name that could not be worked out has no rules for a second
     or two after it appears.
   - When the names cannot be read just before an apply, the apply goes on. A
     new guest WLAN then has no rules until a reading works again. That is
     tried every second during the apply once the radios are known, and
     otherwise every 30 seconds.
   - A guest WLAN that the controller takes away is remembered until it is off
     and 6 minutes have passed, because a rollback can bring it back. The
     daemon does not remember it over a restart of its own. A rollback can
     bring back a guest WLAN that its schedule has off. When the schedule
     switches it on after more than 6 minutes it has no rules until the next
     configuration from the controller.
   - Guests whose DHCP bindings were cleared are to be disconnected. When the AP
     then reports no radios for more than 2 minutes, they are not. They have no
     access until they renew their lease.
   - One apply makes an ordinary WLAN a guest WLAN and takes it off a radio.
     When it is rolled back, the WLAN has no rules on that radio until the
     next configuration from the controller.
   - The rollback that the AP does by itself, after the daemon has died, does
     not add the old names.
   - A guest WLAN that is on the air already stays there when nft fails and
     its name does not change. Without rules from before it is open.
   - An interface name of the user's own (`ifname`) with characters other than
     letters, digits, `.`, `_` and `-` is refused, and no guest rules load.
   - Without `kmod-nft-bridge` nothing can be cut off. The guest WLAN is on
     the air and the log says `GUEST FAILED`.
7. Every listener is named here with who may reach it. The adoption
   responder (TCP 2222 by default): The controller's addresses (the inform
   host, `option console`), the AP's own address, and with discovery the
   AP's subnet for its 15 minutes. `option console` counts only when it is
   set: The default of `-console` lets nobody in. Two commands, no shell.
   `snmpd` (UDP 161) runs only when the controller switches SNMP on, with
   its community. The portal callback (TCP 8882) accepts only IPv4 traffic
   marked by the guest redirect rules while the portal is active. Grants
   require a valid cookie and the current guest association. Every refused
   cookie gets the same answer, and refused tries are limited per guest and
   overall. The
   portal redirector (TCP 8085) and the guest DNS forwarder (5300) listen
   on the AP's address, so any host of the LAN can reach them: The first
   only answers with a redirect to the portal, the second only forwards
   DNS to the LAN's servers.

Tests that fail when a rule is broken: Rule 1 `TestInformOnceKey`,
`TestInformOnceGCMOnly`, `TestInformOnceReflected`. Rule 2
`TestApplyAdoptOnAdoptedAP`, `TestLoadOldState`, `TestKeysFromReplies`.
Rule 3 `TestHistoryNameFromVersion`, `TestGuestHostileSettings`,
`TestUCIBatchControlCharacters`. Rule 4 `TestNoSharedTempFiles`,
`TestRuntimeDirectory`. Rule 5 `TestSecretsInThePlanText`,
`TestUsersScriptUmask`. Rule 6 `TestGuestClosed`,
`TestGuestMissingGateway`, `TestGuestDHCPServer`,
`TestGuestUplinkIsNoGuest`, `TestGuestFrameTypes`,
`TestSetGuestGateway`, `TestGuestPortalVLAN`, `TestSetGuestReadFails`,
`TestGuestRulesBeforeApply`, `TestGuestRulesInSyncAP`, `TestGuestKeptOff`,
`TestGuestKeptOffRetry`, `TestGuestNeverOpen`, `TestGuestSequences`, `TestUncovered`,
`TestGuestIfnamesAfter`, `TestGuestFollowsReload`,
`TestGuestClosedWhenUnreadable`, `TestGuestLoadRetry`. Rule 7 `TestAdoptAllow`, `TestPortalFilter`,
`TestPortalFairCallback`, `TestPortalSameAnswer`, `TestPortalClient`,
`TestPortalLockout`, `TestPortalLimit`, `TestPortalLimitRestart`,
`TestPortalCookieStrict`, `TestStrictObjectRandom`. A
change near one of these places adds to them.

Found a hole? See `SECURITY.md`: Report it in private.

## Protocol: Inform, adoption, keys

How unifi-openwrt talks to a UniFi controller as a UniFi AP. Code:
`internal/inform` (packets, payload), `internal/device` (session, replies,
SSH adoption, syslog). Sources: The open-unifi `docs/PROTOCOL*.md`, unifi-emu
`docs/PROTOCOL.md`, and what UniFi Network 10.6 did on the wire. Class names
like `gliBtHTTrWRd` are obfuscated names in the controller's
`lib/internal/internal-dependencies.jar` (Network 10.6.109). They change
between releases.

### Inform packet

The device POSTs a binary frame to `http://<controller>:8080/inform` every
few seconds. The controller answers with a frame of the same format.

```
off size field
0   4    magic "TNBU"
4   4    packet version (big endian); devices send 0, nobody checks it
8   6    device MAC (must equal the payload's "mac", or HTTP 400)
14  2    flags: 0x01 encrypted, 0x02 zlib, 0x04 snappy, 0x08 AES-GCM
16  16   IV (also the GCM nonce: 16 bytes)
32  4    data version, must be 1
36  4    payload length (for GCM including the 16-byte tag)
40  n    payload
```

- CBC: AES-128-CBC with PKCS#7 padding. GCM: AES-128-GCM with a 16-byte
  nonce, the whole 40-byte header (length filled in) as additional data, tag
  appended.
- The key is the hex-decoded 32-hex-digit `authkey` (no key derivation).
  Before adoption every device uses the public factory key, MD5 of `ubnt`.
- A real UAP-AC-Pro sends flags `0x0003` (CBC + zlib) while pending and
  `0x000b` (GCM + zlib) once adopted. Replies come back uncompressed
  (`0x0001` or `0x0009`) with a fresh IV and the same key.
- Plain-text informs are rejected; bodies over 10 MB too.
- HTTP 404 to a pending device is normal: Keep informing.
- `inform_url` must have an IP literal as host. The controller answers
  `invalid inform_ip` to a host name.

`internal/inform/interop_test.go` checks the codec against open-unifi's
controller-side decoder and unifi-emu's device-side decoder (set
`INFORM_INTEROP_OUT` / `INFORM_INTEROP_IN`).

### Payload fields

JSON, one object. Sent on every inform, pending or adopted:

| Field | Value |
|---|---|
| `mac` | The AP's MAC, lowercase, colon hex |
| `serial` | MAC in upper hex without colons |
| `model`, `model_display`, `version` | From the chosen model (default `U7PG2`, `UniFi AP-AC-Pro`, `6.8.2.15592`) |
| `ip`, `hostname`, `netmask`, `gateway_ip` | The AP's |
| `inform_url`, `inform_ip` | The controller URL and its address (looked up when the URL carries a name: IPv4 first, IPv6 when the name has no IPv4 address). A link-local IPv6 address is reported without its interface: The controller answers HTTP 400 to `fe80::1%br-lan` |
| `uptime`, `time` | Seconds since boot, Unix seconds |
| `cfgversion` | `"0"` while pending, then the controller's. A mismatch makes the controller re-provision |
| `default`, `_default_key` | `true` until adopted |
| `state` | 1 pending, 4 adopted (not read by the controller) |
| `fw_caps` | `3` (nothing), or the model profile's value with `-profile-caps`, pending or adopted. Send it as an unsigned 32-bit number |
| `sshd_port` | Where the controller SSHes to adopt (see below) |
| `inform_min_interval` | `1`: The device supports live updates (see [Live updates](#live-updates)) |

Do not send `udapi_caps` without `udapi_version` (the controller then drops all
capabilities). A U7PG2 sends neither. Send no `_type` for a normal inform.

Once adopted the inform also carries `radio_table`, `vap_table` (with
`sta_table` per VAP), `if_table`, `port_table`, `sys_stats`, `system-stats`,
`stat`, `satisfaction`, `hash_id`, `guest_token` and the capability words.
`Session.Payload` keeps `sys_stats` and `radio_table_stats` from the OpenWrt
snapshot after adoption. Only the simulator (`Session.Extra == nil`) fills
these fields with sample values. See [Stats in the inform](#stats-in-the-inform).

### Adoption

Network 10.6 uses two paths. Handle both.

1. **SSH.** After the user clicks Adopt, the controller SSHes to the
   device's `ip` at `sshd_port` (read from the inform), logs in as `ubnt`
   and runs `syswrapper.sh set-adopt http://<controller>:8080/inform <authkey>`.
   Its SSH client offers only RSA host-key algorithms (`rsa-sha2-512`,
   `rsa-sha2-256`, `ssh-rsa`). unifi-openwrt runs a minimal SSH responder
   (`internal/device/sshadopt.go`, default port 2222) that accepts `set-adopt`
   and `set-inform` and nothing else. If the login fails the device lands in
   "adoption failed" and only Remove helps. The responder accepts
   connections only from the controller: The host of the configured inform
   URL, the host the device informs to now (the controller can move the
   inform URL at runtime, and a host name is looked up), the address in
   `option console` if it is set, and the AP's own address. Any other source
   is refused. A controller whose SSH arrives from another address than its
   inform host (one of its other addresses, or a router that rewrites the
   source) needs that address in `option console`.
2. **Inform reply.** A `setparam` whose `mgmt_cfg` holds `authkey=` and
   `use_aes_gcm=true`. Accept a new key from `mgmt_cfg` only while still on
   the factory key (otherwise a device can get stuck re-adopting).

**Once adopted**, the AP's key is what proves the controller:

- A reply counts only under the AP's own key. One under the factory key is
  ignored and logged: That key is public, so anyone who can answer in the
  controller's place could send it.
- Over SSH, a `set-adopt` with another key is taken only from a client that
  logged in with the site's device login (`users.N` in `system_cfg`, a
  SHA-512 crypt hash). The source address alone is not enough, as a host of
  the same network can borrow it. This holds from the controller's first
  answer under the AP's key. Until then a repeated `set-adopt` replaces the
  key, as after an adoption that did not complete.
- `set-inform` only moves the inform URL. It is taken as before.
- An AP whose controller is gone is made pending again by deleting
  `state.json` in the daemon's state directory and restarting the service.

After the key: A `setparam` with `mgmt_cfg` (cfgversion, LED, STUN and
management URLs) and then the full `system_cfg` (several KB of
`section.N.key=value` lines, with WLAN passphrases in them, so it is stored
mode 600 and never logged). The device echoes the new `cfgversion` and the
controller shows it as connected.

### Discovery

Off by default (`discovery '1'`, `internal/discovery`). A factory new UniFi
device announces itself on its LAN, and the controller lists it as pending
without the device knowing the controller's address. The announcement is a UDP
packet to port 10001, sent every 10 s to the broadcast address and to
`233.89.188.1`:

```
02 06 <length, 2 bytes>   then TLVs: <type, 1 byte> <length, 2 bytes> <value>
```

Version 2, command 6. UniFi Network lists a device only for command `0x06` or
`0x80` (not `0x00`, the usual answer to a `01 00 00 00` probe). A version 2
packet also needs the sequence number and the source MAC, and a repeat within
5 s is dropped unless its sequence number is higher. Integers are big-endian.

| TLV | Field | Sent |
|---|---|---|
| `0x01` | MAC | 6 bytes |
| `0x02` | MAC and IPv4 address | 10 bytes |
| `0x0A` | Uptime in seconds | 4 bytes |
| `0x0B` | Hostname | String |
| `0x0C` | Platform | The model code, e.g. `U7PG2` |
| `0x12` | Sequence number | 4 bytes, 1 or more, rising |
| `0x13` | Source MAC | 6 bytes |
| `0x15` | Model | The model code |
| `0x16` | Version | The model's firmware version |
| `0x17` | Factory state | 4 bytes, `1` |
| `0x1C` | `sshd_port` | 2 bytes, the adoption responder's port (`ssh_port`) |

The firmware string (`0x03`) and the system ID (`0x10`) are not sent: The
controller takes model and version from `0x15` and `0x16` when they are there.
On Adopt the controller logs in on the port in `0x1C` (on 22 only when that
TLV is missing) and runs `set-adopt`, as for a device it knows from an inform.
The device then shows in `stat/device` with `discovered_via: "l2"` and the
announced `sshd_port`, and it leaves the list about four minutes after the
last announcement.

An AP that announces itself does not know its controller yet, so the adoption
responder cannot limit logins to the inform host. While the AP announces
itself the responder also accepts connections from the hosts of the AP's own
subnet, or only from the addresses and networks in `discovery_from`
(`device.GuestGate`). Any of them can adopt the AP, as with a factory new
UniFi AP. What limits that:

- The window is 15 minutes after the service starts or after the AP is
  removed in the UniFi, never while the AP is adopted. It is measured on the
  monotonic clock, so a step of the wall clock (no RTC, NTP after boot)
  neither closes nor extends it. A restart of the service opens a new window
  while the AP is not adopted.
- The first `set-adopt` closes the window at once, whoever sends it. Such a
  connection is checked again for each command, because it can be held open:
  A later `set-adopt` on it is refused.
- Only `set-adopt` is taken from these hosts. `set-inform` is refused, because
  it would make the sender the inform host for good.
- At most 4 such connections at a time, each for 30 s.
- Every connection accepted this way is logged with its source address.

The daemon must run on the AP. The address and subnet are read from `br-lan`
each time, so a DHCP lease that comes late or changes is followed.

### Replies to handle

- `noop` with `interval` (seconds until the next inform).
- `setparam`: `mgmt_cfg`, `system_cfg`, `blocked_sta` (newline-separated MACs).
  From `mgmt_cfg` the daemon takes `cfgversion`, `authkey` (only while on the
  factory key), `use_aes_gcm`, `led_enabled` and `inform_url` ("Override
  inform host": The controller repeats the setparam until the device reports
  that address). The AP looks an inform host name up itself. While the name
  does not resolve there (OpenWrt's dnsmasq drops answers with private
  addresses), `inform_ip`, the POST and the reachability check after an
  apply use the controller address learned when the URL moved to that name:
  The SSH peer of `set-adopt`, else the previous URL's address
  (`inform_addr` in `state.json`; the log says once how to fix the AP's
  DNS). A failed lookup is tried again after a minute. A setparam repeated unchanged is answered at once three times, then
  at the normal interval.
- An empty reply means "nothing". After a bad answer the daemon keeps
  informing, up to a minute apart.
- `cmd`: `set-adopt`, `set-locate` / `unset-locate`, `kick-sta`,
  `block-sta` / `unblock-sta` (with `mac`), `authorize-guest` /
  `unauthorize-guest`, `scan`, `spectrum-scan`, `reboot`, `setdefault`.
- Top-level `_type` `reboot`, `setdefault`, `upgrade`.
- Refused on purpose, with a log line:
  - `get-support-file` (`token`, `pinned_pubkey`, `upload_url`): A UniFi AP
    packs logs and settings into a `tar.gz` and posts it to `upload_url` as
    a multipart form (`file`), with `Authorization: Bearer <token>` and the
    server's key pinned, expecting 204. The bundle is for Ubiquiti's
    support. For a report to this project there is `uow -dump`.
  - `build-ssh-session` (`uuid`, `stun`, `turn`, `username`, `password`,
    `ttl`), `ssh-sdp-answer`, `close-ssh-session`: The debug terminal. A
    UniFi AP offers a WebRTC data channel through the given STUN/TURN
    servers (a third party's) and runs a shell on it. OpenWrt has SSH.
  - `run` (`shellcmd`): UniFi firmware runs the command.
  The raw reply of an unknown request is logged without the values of
  secret-looking fields (tokens, passwords, keys).

**What nothing acts on is listed.** A reply `_type` or `cmd` the daemon
does not know, a reply field or `mgmt_cfg` key it does not read, and a
`system_cfg` section the translator does not handle are kept in
`unhandled.json` in the state directory (on the AP:
`/etc/unifi-openwrt/state/unhandled.json`, mode 600): Kind, name, count,
first and last seen, and the first one as a sample. The sample never holds a
configuration body or the value of anything named like a secret (key,
password, token, ...). The file is the to-do list for a new controller
version: At most 100 entries, a new one written at once and logged
(`unhandled ... (first time; listed in unhandled.json)`), repeat counts once an hour. Within a
handled `system_cfg` section single keys are not tracked.

**`upgrade` is never applied.** Ubiquiti firmware would brick an OpenWrt
device. The daemon downloads nothing. It reports the requested version and
resets its uptime (a faked reboot, as unifi-emu does), so the controller
does not loop on the upgrade.

**`setdefault`** (the user clicked Remove) means "forget the controller":
The daemon goes back to the factory key, `cfgversion` "0" and no
`mgmt_cfg`, i.e. pending. It never factory-resets OpenWrt and leaves the
AP's Wi-Fi as it is.
Removal closes the portal listener, rotates its token and clears guest
grants. The AP waits for a full configuration after adoption before
reopening the listener, even if the configuration version is unchanged.

### Encrypted remote syslog

With the site's syslog set to "this controller, encrypted only", the
`# syslog` section of system_cfg is only sent to devices whose `fw_caps` has
bit `0x1000000`. The controller's listener (UDP 5514) takes one datagram per
message (at most 4096 bytes):

```
AB CD DC BA | 01 | 00 00 00 01 | hash_id (8 bytes) | nonce (12 bytes) | AES-256-GCM(ciphertext || tag)
```

The additional data is bytes 0-28. The key is the device's `syslog_key`
(`syslog.remote.key`, 64 hex digits). The controller finds the device by
`hash_id` (16 hex digits, not all zero) that the device reports in its
informs. Lines are tagged `MODEL,mac12,version:` like a UAP's. Code:
`internal/device/syslog.go` (`SealSyslog`).

Unencrypted remote syslog (a syslog server set in the UniFi) is translated to
logd's `log_ip` / `log_port` instead.

## Config translation: System_cfg to UCI

The controller provisions a UniFi AP with `system_cfg`: Flat
`section.N.key=value` lines (several KB). `internal/translate` turns it into
OpenWrt UCI changes. `internal/openwrt` applies them and runs the parts that
are not UCI (nftables, tc, usteer, snmpd, hostapd runtime lists).

### How a change is applied

1. **Plan.** `translate.Plan(system_cfg, current UCI, features)` returns a
   list of UCI operations plus notes (clamps, skipped sections). Secrets
   (passphrases, 802.11r keys) are never printed. The old value of
   `hostapd_bss_options` is not printed either, as it can hold any hostapd option.
2. **Log-only without `-apply`** (UCI `option apply '0'`): The daemon only
   logs the plan. The packaged config has `apply '1'`.
3. **Apply with rollback.** Operations go to `uci batch` on stdin (never in
   a command line), then `uci commit` and a reload of the touched service
   (`wifi reload`, system reload, and a detached network reload). When
   `vlan_filtering` or `network.lan.device` changes, `wifi reload` runs after
   `netifd` settles, so AP interfaces re-attach to rebuilt bridges such as
   `br-lan` / `br-lan.1`. Before the commit the daemon backs up the touched
   packages and starts an on-AP timer that restores them after 5 minutes unless
   confirmed. The timer's script and the confirmation marker are in
   `/var/run/unifi-openwrt` (mode 700), like every file the daemon writes
   and then runs or trusts: In `/tmp` any local user could put a file of the
   same name there first.
4. **Health check.** 20 s later: Every enabled radio that has interfaces must
   be up (`ubus call network.wireless status`) and each of its AP interfaces
   must be on the air. netifd reports a radio as up once its setup has run,
   also when hostapd then failed to start the WLANs, so hostapd is asked for
   the state of every BSS (`ubus call hostapd.<ifname> get_status`, falling
   back to `/var/run/hostapd/<ifname>` via `hostapd_cli` or, in local mode, a
   direct `unixgram` `STATUS` query when OpenWrt has not registered the ubus
   object yet): `ENABLED` and `DFS` (the radar check before the first beacon,
   up to 10 minutes on some channels) pass. `ACS`, `HT_SCAN`, `COUNTRY_UPDATE`
   and an interface netifd has no name for yet are "still starting" and get up
   to 2.5 minutes more. Any other state fails. An interface hostapd has no
   answer for must be an AP on a channel in `iw dev`, unless another AP BSS on
   the same radio is in `ACS`/`HT_SCAN`/`COUNTRY_UPDATE` or `DFS` (sibling
   BSSes are marked still starting so the retry loop rides out a 60 s CAC and
   judges them once on the air. If only DFS-waiting siblings remain when the
   tries run out on a 10-minute weather-radar channel, DFS alone is accepted). A
   daemon on the AP must reach the inform host on its explicit port or the
   scheme default (80 for HTTP, 443 for HTTPS). HTTPS also requires a TLS
   handshake with a valid certificate for the URL host. The check sends no
   inform and uses the same address lookup as the POST. A failed check
   triggers rollback even with healthy radios. IP settings rolled back for that
   reason are remembered (`network-refused.txt` in the state directory) and
   left out of later plans, with a note in the log, until the controller
   asks for other IP settings: Without that, every later change would take
   the AP off the network for a minute and be rolled back with them. OK ->
   confirm (the timer exits, backups are removed); not OK -> roll back at
   once. A radio left with no interfaces (Disable device) is fine.

   The optional console API check verifies the certificate for the host
   given by `-console` and refuses redirects. For a private CA, pass
   `-console-ca file.pem` to use that bundle instead of the system roots.
   An IP address must match an IP address in the certificate. Without a
   certificate that verifies for that host, the daemon does not start. A
   console's own certificate usually names `unifi.local` and not its LAN
   address: Pass it with `-console-ca` and use `-console unifi.local`
   (the name must resolve on that machine), or switch the checks off with
   `-health-every 0`. The packaged service runs with `-health-every 0`.
   The inform connection uses its own trust settings.

When the controller no longer lists a WLAN, the translator deletes the
sections it made for it (`unifi_<radio>_<N>`), as they hold the WLAN's key. It
does so only while the AP reports the section's radio. Otherwise the section is
disabled, and deleted at the first plan after the radio is back. A section made
by hand is only disabled. So is one of the translator's own whose WLAN is
listed for a radio that the AP does not report, and one with local
authentication settings that keep an Enterprise WLAN off. A WLAN that is listed
but off, on a schedule or unsupported keeps its section. The key leaves
`/etc/config/wireless` only: The last versions of the controller's settings in
the state directory still hold it, and so does the backup of the apply for
about 5 minutes. A rollback brings the section back from that backup.
When a WLAN is renamed and keeps the same radio
and `wireless.N` index, the translator reuses its `unifi_<radio>_<N>`
section. Cleanup skips that section even though it still has the old SSID.
When another wanted WLAN already has that section (the controller renumbers
its WLANs after one is deleted), the new WLAN gets `unifi_<radio>_<N>x2`
(then `x3` and so on). Of two WLANs with one SSID on one radio only one is
set up: An enabled one, then one with supported security, then one with a
password, then the lower index.

Of several sections with one SSID on one radio only one is used. For a WLAN
that is on and has no schedule it is an enabled one, a `unifi_` one before one
made by hand. If none is enabled, or the WLAN is off, unsupported or on a
schedule, it is the first by name. The others are disabled, also those made by
hand. One that was on is named in the log and gets the option `uow_duplicate`.
One that was off already gets it, without a log line, only if its name sorts
before the used one. A section with this option (any value counts, also `0`)
is passed over while there is one without it, and is switched off at the next
plan if switched on by hand. The option is removed when the section is set up
again. To use the other section, delete `uow_duplicate` there, and delete the
used section or set the option on it. The next plan switches over.

Known limits:

- The schedule script runs before the settings are written: A scheduled WLAN
  whose security changes, or that comes back, can be on air with the previous
  settings of its section until the apply ends, as in earlier versions.
- After a downgrade to a version without `uow_duplicate` and an update again,
  a marked section can hold newer settings than the used one until the next
  apply.
- On the update from 0.5.2 with a `unifi_` section and one made by hand both
  enabled for one WLAN without a schedule, the `unifi_` one is used and gets
  the controller's settings. The other is switched off, and clients reconnect
  once.
- A plan runs when the daemon starts, when the controller sends a new config,
  and when the daemon plans again by itself (automatic channel, changes left
  after an apply, Enterprise capabilities that could not be read, guest WLANs
  that were kept off). A duplicate switched on by hand stays on air until then.

**Automatic channel that hostapd cannot choose.** `channel 'auto'` leaves
the choice to hostapd (ACS). On `mwl8k` (Linksys E4200 v2) hostapd chose
channel 48 for HT40 on 5 GHz every time, a channel without an upper
neighbour on that radio, and gave up (`ACS: Could not (err: -3) select hw_mode for freq=5240 channel=48`).
The WLANs of that radio stay off, and netifd still reports the radio as up.
The health check looks at each BSS and fails. Before it rolls the change
back, the daemon takes a channel for that radio as described below and tries
the same config once more with it. With a wireless uplink on the radio the channel
is the parent's and ACS never runs: It shows once the AP is on a cable.
Once a minute the daemon looks for an enabled radio on `auto` whose
interfaces are all AP interfaces without a channel. One that is still so a
minute later gets a channel from the daemon: Among the channels the radio
may use at once (not disabled, no radar detection, no "No IR" in
`iw phy <phy> channels`) and that fit the configured width as a whole
block, the block with the fewest networks in the last scans, the lowest of
equals; on 2.4 GHz 1, 6 or 11. The plan then asks for that channel instead
of `auto`, with a note, for as long as the controller asks for `auto` with
the same width. The choice is kept in `auto_channel.json` in the state
directory. Code: `internal/openwrt/acs.go`, `cmd/uow/acs.go`. Measured:
5 GHz off for good with `auto` and HT40; with the daemon's choice, channel
36 at 40 MHz 2 minutes after the radio failed to start.

After a confirmed apply the daemon plans once more and logs how many changes
are left. More than none means the plan was made from a reading of the AP
that did not hold (its radios were starting): It plans again 30 s later, at
most twice in a row. If the AP reports no radios during the check, the first
reading that shows radios finishes that same check, with the same limit.

### Feature probe

`openwrt.Client.Features` checks the AP's hostapd for what it can do:
802.11r (`hostapd -v11r`), and 802.11k/v from the binary's config keys
(`rrm_neighbor_report`, `bss_transition`; `-v11k` / `-v11v` are not real
probes). OpenWrt's `wpad-basic-*` lacks 802.11k/v. Install the full `wpad-*`.
A requested feature the AP lacks is left off and noted ("clamped").

### The plan on request: `uow -plan`

`cmd/uow/showplan.go` calls the same `plan` as the daemon, with the
`system_cfg.txt` the daemon saved in the state directory and the options in
`/etc/config/unifi-openwrt`. The controller is not asked. Nothing is applied
or written.

- The plan is as new as the last settings the controller sent. The output
  gives the time. After Remove the file stays, and the output says that the AP
  is not adopted.
- No plan, exit code 1, when the file is empty or its size is not the
  `system_cfg_bytes` of `state.json`: A plan from a part of the settings would
  switch off the WLANs that are missing in it. The output also says when the
  settings can be from an earlier adoption (`system_cfg_bytes` is 0), when
  `state.json` cannot be read, and when a probe of the AP failed.
- No plan either, exit code 1, when the AP reports no radios. The daemon plans
  the wired settings of a device without radios after at least 90 seconds, and
  `uow -plan` does not show those.
- `auto_channel.json` is always loaded. A daemon with `apply '0'` does not load
  it, so its log can show `auto` where the plan has the daemon's own channel.
- Fast roaming is planned as with `apply '1'`: The relay counts as there when
  `ft_relay` is on and the veth driver is found. A daemon with `apply '0'`
  starts no relay, so its log can show other 802.11r changes.
- Guest rules, rate limits, band steering, device logins, SNMP and mesh are
  not part of `translate.Plan` and are not shown. A guest WLAN that the daemon
  would keep off for now is shown as on.

### Mapping

| system_cfg | OpenWrt |
|---|---|
| `radio.N.channel`, `ieee_mode` (`11nght20`, `11naht40`, `11acvht80`, ...), `txpower_mode` (`auto`/`high`/`medium`/`low`/`custom`), `txpower` (`auto` or dBm, used only with `custom` or when no mode is sent), `countrycode` | `wifi-device` `channel`, `htmode`, `txpower` (deleted for `auto`/`high` = the country's maximum; `medium` = maximum - 6 dB, `low` = maximum - 12 dB, never below the radio's minimum or 1. Ubiquiti does not publish its exact values, so these are an approximation within the range genuine APs use. With an unknown maximum the radio stays at maximum and a note is logged), `country`. With `channel` `auto` on 2.4 GHz the `wifi-device` also gets `channels` `1 6 11`, as a UniFi AP chooses (hostapd left alone also takes 12 and 13 where the country allows them). A channel from the controller removes the list. Each reported radio maps to its own `wifi-device` (from `ubus call network.wireless status`), so two radios of one band (5 GHz low and high) stay apart. Without that status a band maps to its first `wifi-device`. Never by phy number (phys can renumber after a reboot) |
| `radio.outdoor=enabled` | `country3 0x4f` + `ieee80211d 1` (the Country IE environment byte; channel rules stay the country's) |
| `wireless.N` + `aaa.N` (one per radio x WLAN) | A `wifi-iface` per radio: `ssid`, `hidden`, `isolate` (`l2_isolation`), `uapsd`, `dtim_period`, `disabled`, `network`. Matched to an existing interface by SSID and radio, else created as `unifi_<radio>_<N>` (`x2`, `x3`, ... added when another WLAN has that section) |
| `aaa.N.wpa`, `wpa.key.N.mgmt`, `wpa3.support`, `wpa3.transition`, `pmf.*` | `encryption` (`psk2+ccmp`, `sae`, `sae-mixed`, ...), `ieee80211w`, `key`. A WPA2/WPA3 WLAN arrives as `mgmt=SAE` plus `wpa3.transition=enabled` |
| Key management | `hostapd_bss_options wpa_key_mgmt=SAE WPA-PSK` (+ `FT-SAE FT-PSK` with 802.11r). OpenWrt adds `WPA-PSK-SHA256` whenever PMF is optional. A UAP does not, and some older Apple clients skip a BSS that offers it. The shell Wi-Fi scripts (OpenWrt up to 24.10) cut such an entry at every space, and hostapd then refuses the radio's config: There an entry of more than one word is not written, and OpenWrt's own list stays |
| `aaa.N.ft.status`, `11k.status`, `bss_transition` | `ieee80211r`, `ieee80211k`, `bss_transition` (if the probe allows). `11k.status` follows the WLAN's `rrm_enabled`, which the controller's UI does not offer: `-force-11k` (UCI `force_11k`) sets `ieee80211k 1` on every WLAN anyway |
| `macacl.N.*` (keyed by VAP devname) | `macfilter allow/deny` + `maclist`; no filter = options deleted (OpenWrt rejects `macfilter disable`). A plan with nothing but MAC filter changes is applied in the running hostapd (`deny_acl`/`accept_acl`, and the `/var/run/hostapd-<if>.maclist` file) without a Wi-Fi reload: Only clients the change denies are disconnected, and blocked clients stay on the deny list. A switch to or from allow, a plan with other changes, a missing `hostapd_cli`, or a list that does not read back as wanted reloads as before. After a live change UCI is committed but netifd's memory is not, and netifd restarts a BSS on a reload only if its config differs from what it last loaded. So after every apply that is not live, after a rollback, and once at start, the daemon also brings hostapd's lists in line with UCI the same way (no restart). Otherwise a later reload could leave a BSS running with older lists. |
| `wireless.N.minrate_data`, `beacon_rate`, `mgmt_rate`, `minrate_cck_rates` | Radio `supported_rates` / `basic_rate`, only when every WLAN on the radio raised its minimum (OpenWrt applies rates per radio, and per-BSS beacon rates need driver support). A 2.4 GHz radio with a WLAN on the default rates gets `legacy_rates 1`: The controller's default has the 802.11b rates and OpenWrt's leaves them out |
| `wireless.N.schedule_*` | AP-side cron script `/etc/unifi-openwrt/schedule.sh` that flips the interface. The controller does not toggle scheduled WLANs itself |
| `stamgr.N.minrssi.*` | Radio `rssi_reject_assoc_rssi`. The daemon also kicks clients below the minimum for 30 s. `minrssi.rssi` may arrive as RSSI above noise (value - 95 = dBm) |
| `stamgr.N.loadbalance.*` | `maxassoc` on the radio's UniFi interfaces |
| `wireless.N.btm_disassoc.*` (Roaming Assistant, sent for 5 GHz VAPs) | No UCI option: A client of that SSID and radio below `threshold` on every reading for 30 s gets an 802.11v BSS transition request from the daemon (`bss_transition_request`: Disassociation imminent. Candidates: The other APs of the SSID in the interface's 802.11k neighbour list, never this AP's own BSSes (the list holds its other band), abridged; with none left, no list and not abridged, so the client scans and picks the best AP itself), again at most once a minute while it stays below. None while the AP has heard nothing from the client for 15 s (`inactive`): It may have left without a word. One that only sleeps gets it after its next frame. Only clients that announced BSS transition (extended capabilities bit 19). Never a disconnect: No disassociation timer (hostapd disassociates when one runs out). Minimum RSSI stays the hard limit. A client disconnected by minimum RSSI gets no request from the same reading. `threshold` may arrive as RSSI above noise (value - 95 = dBm) |
| `bandsteering.*` | Usteer in local mode (`prefer_5g`, `equal`), stopped when off |
| `qos.vap.N.*` (user-group rate limits, kbps) | Per-client tc HTB shaping on the VAP (download) and an IFB (upload); nftables policing if tc is missing |
| `aaa.N.is_guest`, `ebtables`, `iptables`, `ipset`, `redirector` | Nftables bridge table for guest isolation, guest DNS forwarder, portal redirect. See [Guest WLANs](#guest-wlans-and-the-guest-portal) |
| `vlan.N`, `bridge.N` | Per-VLAN bridge on the cable port. See [VLANs](#vlans) |
| `mesh.*`, the `vwire` VAP | Mesh-uplink watcher. See [Mesh](#mesh-wireless-uplink) |
| `system.timezone`, `ntpclient.N.server` | `system.@system[0].timezone`, `system.ntp.server`. The daemon also compares the AP's clock with the controller's once a minute (`server_time_in_utc` in every reply). More than 30 s apart: It restarts `sysntpd`, and if the clock is still off two minutes later it sets the controller's time. Reason: On an AP with a DHCP address, OpenWrt can start the jailed `ntpd` before the lease arrives. The jail keeps the empty `resolv.conf` of that moment, so `ntpd` never resolves its servers and the clock stays wrong after every boot |
| `netconf`, `dhcpc`, `route`, `resolv` (management IP) | `network.lan` `proto dhcp` or `static` (`ipaddr`, `netmask`, `gateway`, `dns`). An explicit `proto none` leaves the LAN unnumbered so a separate management interface can own the default route. A static address other than the one the daemon reaches the AP on is refused |
| `users.N` (site Device SSH Authentication, sha512-crypt) | Extra uid-0 logins in `/etc/passwd` / `/etc/shadow`. Only accounts listed in `/etc/unifi-openwrt/users` are touched, never root or system accounts |
| `syslog.remote.*` | Plain: `logd` with `log_ip` / `log_port` / `log_proto`; encrypted: The daemon forwards itself ([Encrypted remote syslog](#encrypted-remote-syslog)) |
| `snmp.*` (`version`, `community`, `user.N`) | `/etc/unifi-openwrt/snmpd.conf` (mode 600) and an snmpd procd instance. The version must be explicit and each selected version needs complete credentials. Invalid settings remove the managed configuration. After an upgrade, older files stay inactive until the daemon rewrites them from valid settings. OpenWrt's own `snmpd` service is stopped and disabled while a valid managed configuration exists, because it would hold port 161 with its default config. OpenWrt's `snmpd` package is `snmpd-nossl`, so SNMPv3 auth/priv is not available |
| `ledbar.*` | LED colour and brightness ([Status LED](#status-led)) |

Radios the controller remembers but the AP does not report are ignored (the
controller never drops a radio row once reported, so get the radio list
right before the first adoption).

### Client actions

- **Block / Unblock** (`cmd block-sta` / `unblock-sta`, and the `blocked_sta`
  list): `hostapd_cli deny_acl ADD_MAC` / `DEL_MAC` on every BSS, re-asserted
  every 30 s and after each Wi-Fi reload (needs `hostapd-utils`). Without
  hostapd_cli: A 90 s `del_client` ban, refreshed.
- **Reconnect** (`kick-sta`): `del_client` with ban time 0.
- **Disable device**: The controller sends a config without WLANs and LED
  off. The translator disables the AP interfaces.

## Stats in the inform

What the daemon reads on the AP and where the controller expects it. Code:
`internal/openwrt/collect.go` (reading), `internal/openwrt/unifi.go` (inform
fields), `internal/openwrt/satisfaction.go`, `satisfaction_leaves.go`,
`internal/netcheck` (connection checks).

### Reading the AP

Every inform: `ubus call system board` / `info`, `ubus call iwinfo devices`
then `info`, `assoclist`, `txpowerlist` and hostapd's `get_clients` per
interface, `iw survey dump`, antenna masks, `/sys/class/net/*/statistics`,
`/proc/net/arp`, `/proc/stat`.
One reading takes about 0.2 s on a dual-core ARM AP. Interfaces are
discovered each time (phy numbers can change after a reboot). The daemon's
own scan interface `uowscan*` is skipped.

While netifd sets a radio up, `network.wireless status` lists the radio's
interfaces without their names for some seconds, and the interfaces can
exist already. Such an interface belongs to the wifi-device of its wiphy
(`ubus call iwinfo info` on the wifi-device names the wiphy), when one
wifi-device is on that wiphy. Before this it was a radio of its own, with
no frequency and so taken for 2.4 GHz, and the names the daemon reports
(`wifi0`, `wifi1`) moved for that moment. A plan made then put the
controller's 5 GHz settings on the 2.4 GHz device and switched the 5 GHz
WLANs off. Seen on a Linksys E4200 v2 at every boot on a cable with the
wireless uplink still in its config: The watcher removed the uplink and
reloaded the Wi-Fi as the daemon started. The early script (see
[The watcher](#the-watcher)) now removes it before the network starts.

### Radios: `radio_table`

One row per radio (`wifi-device`), named `wifi0`, `wifi1`, ... (`ng` = 2.4 GHz, `na` = 5 GHz,
`6e` = 6 GHz). Fields: `name`, `radio`, `channel`, `ht`, `tx_power`,
`min_txpower` / `max_txpower`, `nss`, `radio_caps`, `is_11ac`, `has_dfs`, ...
from the model profile and the hardware.

`iwinfo txpowerlist` supplies both power limits. Ignore entries of 255 dBm.
If those are the only entries (seen on 6 GHz with `ath12k`), use the `iw phy`
maximum for the current frequency, rounded down to whole dBm. The minimum
stays zero, as does the maximum if no matching limit is available. The
`medium` and `low` modes use this same range. `tx_power` remains the current
reading from `iwinfo info`.

Channel use goes in **`radio_table[].athstats`** (`cu_total`, `cu_self_rx`,
`cu_self_tx`, `cu_interf`, percent), not `radio_table_stats`: That is what the
controller's UAP inform reader (`gliBtHTTrWRd`) and the history sampler read.
From the survey counters: `total` = busy / active, self_rx = receive / active,
self_tx = transmit / active, interf = total - self_rx - self_tx, as deltas
between informs, rounded to the nearest percent.

Reported on `mwl8k` (Marvell 88W8366, OpenWrt 23.05): The driver's survey
is one sample from the last channel change, so the counters do not move
and channel use never updates in the controller.

### VAPs and clients: `vap_table`

One row per AP interface, named after the controller's devname for that
WLAN and radio (`wireless.N.devname`, e.g. `wifi0ap0`), else `ath0`, `ath1`,
... across radios. Fields: `state: "RUN"` (anything else counts as not
running), `essid`, `bssid`, `radio`, `radio_name`, `channel`, `up`, `usage`
(`user`; `uplink` for the mesh uplink), `is_guest`, `id` (the WLAN id from
system_cfg), byte and packet counters, `tx_retries`, `wifi_tx_attempts`,
`wifi_tx_dropped`, `avg_client_signal`, `satisfaction`,
`anomalies_bar_chart` ([the shape](#what-is-reported-mcad-json-writer---verified)).

For PPSK, iwinfo can list stations under a separate netifd interface
named `<BSS>-v<vid>`. When iw reports it as `AP/VLAN`, the collector
merges those stations by MAC into the parent on the same phy. This keeps
the WLAN ID and avoids advertising a synthetic VAP for the VLAN.

If OpenWrt broadcasts a WLAN disabled in UniFi, `system_cfg` may omit its ID.
`-wlan-ids 'Example=2,Example Guest=3'` (UCI `wlan_ids`) overrides the reported
short ID for each listed SSID on all bands. Provisioning is unchanged.
Commas separate the entries, so an SSID with a comma cannot be listed.
The short ID of a WLAN is the number in `wireless.N.id`, next to its
`wireless.N.ssid`, in `/etc/unifi-openwrt/state/system_cfg.txt`. For a WLAN
that is disabled now, look in the older copies in `system_cfg.history/` there:
One from when the WLAN was enabled for this AP has it (the last 20 are kept).

Clients are only in `vap_table[].sta_table[]` (never top level): `mac`,
`signal`, `rssi` (signal - noise), `noise`, `tx_rate`, `rx_rate`, `uptime`,
`tx_bytes`, `rx_bytes`, `tx_retries`, `ip` (from the ARP table),
**`chwidth`** (an index: 0 = 20, 1 = 40, 2 = 80, 3 = 160 MHz; the larger of the rx and tx widths),
`satisfaction`, `satisfaction_real`, `satisfaction_now`,
`satisfaction_reason`, `satisfaction_reason_now`, `anomalies`,
`anomalies_now` ([meaning](#what-is-reported-mcad-json-writer---verified)),
`authorized` (guests).
Also, as a UAP reports them (checked against a UAP-AC-Pro 6.8.2's own
inform):
`is_11n` / `is_11ac` / `is_11ax` from hostapd's flags for the association
or from the current rates, whichever says yes (the rates alone are not
enough: A Wi-Fi 4 client's keep-alives go at legacy rates); `tx_mcs` (the tx rate's MCS index, -1 for
a legacy rate) and `nss` (spatial streams of the rates, the most seen for
the client; left out until known), from which the UI shows Wi-Fi 4/5 and
1x1/2x2 (`radio_proto` is the controller's own: `g` for a client without
HT, `ng` with); `wifi_tx_attempts` (tx packets + retries),
`wifi_tx_dropped` (tx failed) and the movement since the previous inform,
`wifi_tx_attempts_mov`, `tx_retries_mov`, `wifi_tx_dropped_mov` (0 on the
first reading and when the counters restart): The controller computes the
retry percentage from the `_mov` fields; `tx_retry_burst_count` 0;
`tx_power` (the radio's, in half dB: 34 at 17 dBm). No `ccq`: A UAP's is not
a retry ratio (877 for a client with 912 retries on 985 packets).

The controller hides its own element-adopt and mesh VAPs in its device
view but keeps the user ones.

### Radios: `radio_table`

The radios are the enabled `wifi-device`s of `ubus call network.wireless
status`, each with its band from UCI, plus what iwinfo reads from its AP
interfaces (channel, power, stations). A radio with no interface up (no WLAN
yet, or waiting on DFS) is still reported, with the UCI channel and width,
as a UniFi AP lists its radios with or without WLANs: Otherwise a freshly
adopted AP shows no band and the controller cannot put a WLAN on it. An
interface on no channel (frequency 0) takes the band of its `wifi-device`.
The radios are named `wifiN` in band order (2.4, 5, 6 GHz) and, within a
band, by `wifi-device` section, so the names do not move when an idle radio
comes up.

### Ports: `if_table`, `port_table`

Ports are the interfaces with a `device` link in sysfs, other than bridges,
radios and a switch's CPU port (a DSA conduit, which has a `dsa` directory in
sysfs). Virtual ones (`miireg` on the Linksys MX4300, tunnels, VLAN devices)
have no `device` link and are left out. An `eth0` that is a jack of its own,
as on an AP without a switch, is a port.

On legacy swconfig boards the collector reads the switch port roles and
physical indexes from `/etc/board.json` and the live link and MIB data from
`swconfig`. Only external LAN/WAN jacks are reported. CPU/internal ports
are hidden. If board metadata or live port readings are incomplete, the
original Linux interface collection remains in use. The hardware ARL
table supplies learned addresses and can identify the gateway's jack.
Wired addresses are reported only with a known uplink. The ARL does not
reliably supply VLAN or age: On a jack with a single untagged VLAN every
address gets that VLAN. On a trunk an address gets the VLAN of the Linux
bridge port (`<cpu>.<vid>`) it was learned on, read from the bridges'
forwarding databases, and only if the jack is a member of that VLAN. A
trunk address no bridge has learned is left out rather than given a guessed
VLAN.
LLDP on the shared CPU interface can be matched to a jack when the
neighbour chassis MAC is learned unambiguously there. Many switches send a
chassis ID that is not the source address of their frames, so the ARL never
holds it: Such a neighbour is reported on the uplink jack when the uplink is
known, it is the only neighbour without a jack and the ARL places no other
neighbour on the uplink. Otherwise it is left out. When the upstream device
sends no LLDP, a downstream switch with such a chassis ID is shown on the
uplink jack this way, as it was before the jacks were reported. This is read-only
monitoring, not legacy switch configuration or VLAN provisioning: A jack is
not a network device, so the jacks are never handed to the translator as
ports to configure (`UplinkPortName()` and `DownlinkPorts()` return nothing
for them), and the controller's port settings are skipped with a note.
`uplink_port` may name a jack (`wan`): It then fixes the port numbers only,
and WLAN VLANs stay on the first `br-lan` port as without it. The switch is
read only when `swconfig list` finds one.

`if_table[0]` (`eth0`, with `num_port`) and `port_table` (port 1 = the
uplink port, then the others: `media`, `speed`, `full_duplex`, `up`,
`is_uplink`, counters). The controller builds `ethernet_table` from these and
keeps `port_stats`. It never drops a stored port row. A UAP-AC-Pro has no
port squares in the panel (that needs a `ports` entry in the panel's model
data), only the Port Manager button.

For a wired uplink the `eth0` row carries `signal 0`, `rssi 0`,
`is_mesh_v3 false`: The controller merges the row into the stored uplink,
and old mesh values would otherwise keep a mesh signal bar on the map.

The uplink port is the up port whose br-lan FDB entry holds the gateway's
MAC (from the ARP table), so a cable in the WAN port next to a client in a
LAN port is still told apart. Without that entry the first up `lan*` port
is the uplink, as before. `-uplink-port` (UCI `uplink_port`) names the
uplink port outright and skips both.

The in-wall models report the jack on the back after their front ports:
Port 5 on the U6-IW, U6-IW-EA, U6-Enterprise-IW and AP-HD-In Wall (four
front ports), port 3 on the AC-IW (two), the port counts in the
controller's model table. The front ports are numbered from 1. An AP with
more ports than the model numbers the rest after the rear jack (`PoE In +
Data`). `port_table`, `lldp_table` and the switch-port translation share
one numbering. With a fixed uplink jack (`-uplink-port`, or a port named
`wan`/`wan0`) that jack is the rear one, so port settings do not shift when
the uplink cable moves. Without one the active uplink is the rear jack and
the numbers follow the cable. Other models keep port 1 = the active uplink.

Every non-uplink br-lan port carries a `mac_table` (`mac`, `age`, `vlan`,
`static`), read from `/sys/class/net/br-lan/brforward` with busybox
`hexdump`. The controller handles a UAP's `port_table` like a switch's only
when the model has the `ACCESS_POINT_SWITCH` feature (`XCfthFC.isSwitch`):
The in-wall models (U6-IW, U6-Enterprise-IW, AC-IW, ...) do, the AC Pro
does not. For those it walks each non-uplink port (`lTGxQKc`) and lists the
MACs as wired clients on that port. A network matches a row by `vlan`
(default 1). The `brforward` FDB carries no VLAN, so each row carries the
port's native VLAN from `switch.port.<idx>.pvid` when `switch.status=enabled`
and `switch.vlan.status=enabled`, or `1` otherwise.

On DSA switches, per-port `rx_bytes`/`tx_bytes` are read from
`/sys/class/net/<port>/statistics/`, which only counts frames that cross the
CPU port. Traffic forwarded directly between switch ports in hardware
(including `bridge-vlan` ports) is only counted in the switch's hardware MIB
counters (`ethtool -S`).

`lldp_table` holds the LLDP neighbours when the optional `lldpd` runs on the
AP (`lldpctl -f json0`; the older keyed `-f json` form is read too): Per
neighbour `local_port_idx` (the `port_idx` above), `local_port_name`,
`is_wired`, `chassis_id`, `chassis_descr`, `port_id`, `port_descr`. A
neighbour heard on anything but a reported port is left out. Sending the
AP's own LLDP frames is lldpd's work, not the daemon's.

OpenWrt's default lldpd configuration listens on `lo` and `br-lan` only. It
sends from there, so a switch hears the AP, but a bridge does not pass LLDP
frames up, so lldpd hears nothing until the Ethernet ports are in its
interface list (`uci add_list lldpd.config.interface=lan1`). Seen live with
lldpd 1.0.22 and a UniFi switch: The controller stores the AP's
`lldp_table`, and the AP's `uplink_source` becomes `lldp_uplink`.

### System

- `sys_stats` (`loadavg_*`, `mem_*`) and **`system-stats`** (`cpu`, `mem`,
  `uptime`, as strings; CPU % from `/proc/stat` deltas, memory % = (total -
  free - buffers - cache) / total). Without `system-stats` the CPU and memory
  graphs stay empty.
- `satisfaction` at the top level, per VAP and in `athstats.satisfaction`:
  See [the formula](#a-the-formula) for how UAP firmware computes it.
- `hash_id` (encrypted syslog), `guest_token` and `guest_kicks` (portal).

### Live updates

The client panel draws its live signal graph, and the device panel its live
bars, only for devices that report **`inform_min_interval: 1`** (stored as
`min_inform_interval_seconds`; `supportsLiveUpdates()` is "== 1"). The
controller then answers with `interval: 1` while someone watches the device,
and the daemon follows the reply's interval down to 1 s. `-inform-every`
(UCI `inform_every`) sets a minimum rate of its own.

### Events

A UniFi AP reports an event in an inform of its own, sent at once. Read in
the U7HD firmware 6.8.2 (`mcad`, addresses in its code): It carries
`inform_as_notif: true`, `notif_reason: "event"` and the event as an object in
`notif_payload` (0x2a9b4-0x2a9f8). It has the identity, address, version and
state fields of a regular inform, without the fields of 0x37ee0 (radios,
VAPs, ports, `sys_stats`, capability words). The firmware sends one only while
the AP is managed or being upgraded (0x3103c-0x3104c). The U7PG2 firmware
6.8.2 has the same strings, its code was not read.

`internal/device/event.go` builds this inform. It goes out only when
`mgmt_cfg` names `notif` in `capability`, and only after a regular inform has
succeeded. This check is the daemon's own: No such check was found on the
event path of `mcad`. An event that gets no answer is tried 3 times, with a
regular inform in between, and dropped after 10 minutes.

**Radar.** On a radar detection the driver of a UniFi AP (`umac.ko`,
`ieee80211_mark_dfs`, 0xb0608) picks one VAP of the radio and emits `DFS: Radar
detected on channel %u (freq %u)`. `ubntbox` (0x5d204-0x5d2d8) turns that into
this event, all values as strings (`mca-custom-alert.sh` quotes them):

```json
{"event_string": "EVT_AP_RadarDetected", "vap": "ath1", "channel": "52", "freq": "5260"}
```

`vap` is the interface name, `channel` and `freq` those of the primary channel
that had the radar. The event does not name the new channel: That is in the
`radio_table` of the next regular inform. No event for the channel
availability check was found in these files. Network 10.6.111 lists the event
as "DFS Radar Detected" with the channel.

On OpenWrt `cmd/uow/radar.go` subscribes (`ATTACH`) to the hostapd control
socket of each AP interface on a 5 GHz radio whose channel needs radar
detection (52 to 144, 160 MHz from 36 up, or a channel not known yet), and
waits for `DFS-RADAR-DETECTED freq=...`. It finds the socket by the BSSID, as
[the relay](#roam-announcements) does. The hostapd sources
(`hostapd_dfs_radar_detected` in `src/ap/dfs.c`) and the released `wpad`
packages of OpenWrt 23.05.6, 24.10.8 and 25.12.6 confirm that line, sent at
`MSG_INFO`. Only the first BSS of the radio gets it. Tested with a simulated
radar hit on `ath10k` (OpenWrt 25.12.6), not with a real radar. Radios on other channels are not subscribed to. The same frequency
on the same radio counts once a minute. The daemon has to run on the AP
(`-ap local`).

## Setup check: `uow -doctor`

`cmd/uow/doctor.go`, with the reading of the packages and the LAN in
`internal/openwrt/setup.go`. It runs on the AP itself, next to the daemon or
without it. It reads only: No ping, no neighbour flush, no test interface, no
inform (a second one under the AP's key would compete with the daemon's).
Exit code: 0 = no `FAIL`, 1 = at least one, 2 = bad arguments. Both modes refuse
flags other than `-anon` and `-ap local`, as they read the options from
`/etc/config/unifi-openwrt`. Each command on the AP is ended after a minute.
`cmd/uow/readonly_test.go` scans the text of every script the two modes run for
commands that write.

| Check | What it reads |
|---|---|
| `model`, `service`, `apply`, `discovery`, `inform_url` | `uci show unifi-openwrt`, with the init script's defaults. The model must be in the catalogue |
| `daemon` | `/proc/<pid>/cmdline` of every process named `uow`, without the one-shot modes, `wire-probe` and children of a daemon |
| `daemon options` | `-model` and `-apply` of the running daemon against the config, as it reads its options only at the start |
| `boot` | The link `/etc/rc.d/S*unifi-openwrt` |
| `state`, `adoption` | Mode of `/etc/unifi-openwrt/state`, and `state.json` as the daemon loads it. Keys are never printed |
| `inform address` | The state's inform URL, which the daemon uses instead of the option once `state.json` is there |
| `controller` | A TCP connection to the inform URL's host and port, closed without sending a byte. No TLS handshake for `https`. 5 seconds for the connection. A host name is looked up first, for at most 5 seconds more |
| `br-lan` | The bridge, its MAC and IPv4 address (`Collect`), and the `-mac` of the running daemon, which must be the same |
| `gateway` | The IPv4 default route and the addresses of `br-lan`. Shared-LAN guests also need the gateway's neighbour entry and bridge port, which are not checked: The daemon's own look pings for them |
| `radios`, `radios off` | `Collect`: Section, band and chip, and the radios disabled in UCI. `retry_setup_failed` in `ubus call network.wireless status` = netifd gave up starting a radio |
| `hostapd`, `iw` | `Features` (802.11k, 802.11v, 802.11r, RADIUS, the ciphers in `iw phy`), whether `hostapd -v` prints a version, the package lists for a basic build, and the free space of `/overlay` (or `/`): Below 3072 kB no swap command is printed |
| `hostapd-utils`, `nftables` | `hostapd_cli` and `nft` in `PATH` |
| `kmod-nft-bridge`, `kmod-veth` | The loaded module or its file. For veth also `modules.builtin`, the relay's own `uowft` interface and the package list. The daemon itself makes a veth pair to find out |

Not checked: The clock. Only the controller's reply to an inform tells the
time to compare it with.

`-anon` replaces MAC and IPv4 addresses as `-dump` does, and the inform URL's
host when it is a name or an IPv6 address.

## UniFi AP "satisfaction" / WiFi Experience score: How it is computed

Static analysis of public files only: Nothing from them was executed.

### Summary

- The score is computed **on the AP**, in `libubnt.so` (`calc_sta_satisfaction` and friends), and serialized by `mcad`. The controller (Network 10.6.109) only reads, averages and thresholds it.
- Per client it is the **minimum of a set of 0-100 sub-scores**, not a weighted sum. Each sub-score is averaged over the current value and up to 4 samples taken every 15 s (about 60 s), the minimum is taken, and the reported `satisfaction` is that value **clamped to 60..100** (or -1).
- **Signal strength is not an input** in firmware 6.8.2. The wireless inputs are effective TX PHY rate (5 GHz only), TCP latency and, on radio chip types 17, 18 and 23 only, TX retry share and TX drop share. The rest are connectivity checks (DHCP/ARP/DNS/ICMP) and the number of disconnects.
- **An AC HD does not score retries or drops** (VERIFIED): The radios of U7HD, U7SHD, UCXG and UXSDM are chip types 14 and 15, so both sub-scores are always 100. An AC Pro does not either (INFERRED): Its board table has the types 12 and 13, but its code was not read.
- VAP = mean of its clients; radio and AP = client-count-weighted mean of VAPs.
- `cu_*` come straight from the Wi-Fi driver through a private ioctl. Userland only range-checks them.

### Sources analysed

| What | Where |
|---|---|
| Controller 10.6.109 | `usr/lib/unifi/lib/internal/internal-dependencies.jar` from the public `unifi_sysvinit_all.deb`, decompiled locally |
| U7PG2 firmware 6.8.2+15592 (`BZ.qca956x.v6.8.2+15592.260126.1358`) | `https://fw-download.ubnt.com/data/unifi-firmware/259f-U7PG2-6.8.2-5464c424-a775-4715-8bbc-d84602f55445.bin`, sha256 `3cf8ebe7...7474e` |
| U7HD firmware 6.8.2+15592 (`BZ.ipq806x.v6.8.2+15592.260126.1359`, same build number) | `https://fw-download.ubnt.com/data/unifi-firmware/2d2a-U7HD-6.8.2-20124be7-84e0-4e5c-8ec5-c6397a80c06a.bin`, sha256 `74188855...20677` |

Why two firmwares: The U7PG2 userland is MIPS16 and no MIPS disassembler was at hand. The U7HD build of the same version is ARM, which was disassembled with Go's vendored `armasm`. The U7PG2 `libubnt.so` exports the same functions (`calc_sta_satisfaction`, `calc_vap_satisfaction`, `calc_radio_satisfaction`, `calc_ap_satisfaction`, `calc_sta_satisfaction_mov`, `calc_satisfaction_mov`, `sat_xretry_penalty_thrs`, `sat_xretry_metric_ranges`) and contains byte-identical constant tables (PHY-rate tables at file offsets 224944 and 225008, drop thresholds at 369524). So "VERIFIED" below means: Read in the U7HD 6.8.2 code, with constants confirmed present in the U7PG2 6.8.2 binary. The U7PG2 instruction stream itself was not read, only its data tables (the board table with the chip types among them).

Addresses below are in the U7HD 6.8.2 `libubnt.so` and `mcad`.

### (a) The formula

#### Per client, each stats cycle (`calc_sta_satisfaction`, libubnt 0x26ae4) - VERIFIED

All 16 sub-score slots start at -1 (not computed). A helper (0x26858) records each sub-score: Negative values are dropped, values are capped at 100, the running **minimum** becomes `satisfaction_now`, the bit of the minimum becomes `satisfaction_reason_now`, and every sub-score **<= 79** sets its bit in `anomalies_now`.

Bit order (from `anomalies_bar_chart_keys`, matches the controller's bit map in `com/ubnt/service/devmgr/fjCmwuxWyFDHeILC`): 1 weak_signal, 2 low_phy_rate, 4 high_tcp_packet_loss, 8 high_tcp_latency, 16 high_wifi_retries, 32 poor_stream_eff, 64 sleepy_client, 128 high_wifi_latency, 256 sta_ip_timeout, 512 sta_arp_timeout, 1024 sta_dns_timeout, 2048 high_dns_latency, 4096 high_icmp_rtt, 8192 high_disconnect_count, 16384 no_dhcp_response, 32768 high_wifi_drops.

Sub-scores actually computed in 6.8.2 (bits 1, 4, 32, 64, 128 are never set. There are exactly 20 calls to the helper and none uses those bits):

| Bit | Sub-score | Formula |
|---|---|---|
| 2 | PHY rate | `tx_rate_mov` = mean of the non-zero values among the last 6 rate samples, one every 10 s. 100 if `tx_rate_mov` == 0 or client frequency < 4800 MHz (so **2.4 GHz clients always get 100**). Else `eff = tx_rate_mov(kbps) * avail / 100`, where `avail = min(100, 100 + cu_self_rx + cu_self_tx - cu_total)` of the radio. Piecewise linear on `eff`: 1-10 Mbps -> 60-80; 10-15 -> 80-90; 15-25 -> 90-95; 25-150 Mbps -> 95-100 (freq > 5000 MHz; for 4800-5000 MHz the last segment is 25-30 Mbps); above the top -> 100; **below 1 Mbps -> 0**. |
| 8 | TCP latency | `lat = rx_tcp_stats latency + tx_tcp_stats latency` (ms). 100 if there are no TCP samples or lat <= 99; else `100 - (lat - 100) / 15` (integer). A negative result is discarded (treated as not computed). |
| 16 | Wi-Fi retries | Only when the radio's chip-type enum is 17, 18 or 23 (else 100, see [the gate](#chip-type-gate---verified)). The inputs are the movement of the counters over a 61 s driver window. Needs `wifi_tx_attempts_mov` >= 30 in that window (else 100). `pct = int(100 * tx_retries_mov / wifi_tx_attempts_mov)`. 100 if pct <= 25; else `100 - 51 * (min(pct,105) - 25) / 100` (integer, truncated). So 50 % -> 88, 67 % -> 79 (anomaly), 100 % -> 62. Retries > attempts -> 0. |
| 32768 | Wi-Fi drops | Behind the same gate of chip types 17, 18 and 23, with thresholds from `sat_xretry_penalty_thrs` = {23: 0.6, 17: 0.16} (no threshold: 100). `pct = 100 * wifi_tx_dropped_mov / wifi_tx_attempts_mov`; **70 if pct >= threshold, else 100**. Drops > attempts -> 0. |
| 256 | IP timeout | 100 if sta field +1216 is non-zero, else 0. |
| 16384 | No DHCP response | 100 if field +1216 non-zero; otherwise 0 or 100 from DHCP counters at +1244..+1250. |
| 512 | ARP timeout | 100 if field +1220 non-zero, else 0. |
| 1024 | DNS timeout | `max(0, 100 - 10 * count)` (field +1224). |
| 2048 | DNS latency | 100 if `dns_avg_latency` == -1; else `100 - 40 * min(lat,1500) / 1500` (100 down to 60). |
| 4096 | ICMP RTT | 100 if rtt <= 99; else `max(0, 100 - (rtt - 100) / 15)`. |
| 8192 | Disconnects | `max(0, 100 - 10 * max(0, count - 1))` (field +1492): 1 leave -> 100, 2 -> 90, 3 -> 80, 4 -> 70. See [the count](#disconnect-count---verified). |

Field names for `tx_rate_mov` (+376), `wifi_tx_attempts_mov` (+328), `tx_retries_mov` (+336), `wifi_tx_dropped_mov` (+344), `dns_avg_latency` (+1228), `skip_satisfaction` (+516) are VERIFIED from mcad's JSON writer (0x36a38-0x37100). Frequency at +48 is copied from offset 2 of the driver's station record (`isi_freq`): INFERRED from the QCA struct layout. +1216 and +1220 are the results of the driver's DHCP and ARP checks, +1224 the DNS timeouts (`ubnt_stainfo_calc_ip_status`, `_arp_status` and `_dns_status` in `ubnt_common`). The timing is in [part (b)](#b-what-this-means-for-unifi-openwrt).

#### Chip-type gate - VERIFIED

The gate is in the code of the U7HD build: Retries and drops are scored on chip types 17, 18 and 23, and are always 100 on every other type. Which models have those three types was not found. The board tables of firmware 6.8.2 give U7HD, U7SHD, UCXG and UXSDM the types 14 and 15, so these models never score them.

#### Chip types of the U7PG2 family - INFERRED

The board table of the U7PG2 build gives the family, the AC Pro among them, the types 12 and 13 (read in the table). That its code has the same gate, and an AC Pro therefore always scores 100 for retries and drops, is INFERRED from the U7HD build: The U7PG2 code was not read.

#### Disconnect count - VERIFIED

- Every leave of a client counts, whatever the reason, roams away included.
- Leaves are counted per client MAC and interface. A move from 2.4 to 5 GHz is one leave on the 2.4 GHz interface.
- The count is the leaves since the last snapshot. The snapshot renews at the first read 60 s or more after the previous one, so the count falls back to 0 about every 60 s. It is not a sliding window.
- A cleanup every 120 s removes the entry of a client that left more than 60 s ago. A client back within 60 s keeps its count.

#### Smoothing (`calc_sta_satisfaction_mov`, libubnt 0x273d4) - VERIFIED

For each of the 16 sub-scores: Mean of the current value and up to 4 history slots, ignoring -1. One sample goes into the history every 15 s, so the mean covers about 60 s. For bits 256/512/1024 a current 0 gives 0 immediately and historical zeros are ignored. Then again: `satisfaction_real` = **minimum** of the averaged sub-scores, `satisfaction_reason` = its bit (if < 100), `anomalies` = bits with average <= 79.

#### What is reported (mcad JSON writer) - VERIFIED

- `satisfaction_now` = unsmoothed minimum; `satisfaction_real` = smoothed minimum.
- Per client, always written, as integers (mcad 0x37004-0x3708c): `satisfaction_reason` and `anomalies` of the smoothed sub-scores, `satisfaction_reason_now` and `anomalies_now` of the current ones. The reason is one bit, the lowest one if sub-scores are equal, and 0 when the minimum is 100 (libubnt 0x274b4-0x27504 and 0x26858). `anomalies` is 0 when no sub-score is <= 79.
- Per VAP (mcad 0x37bd0-0x37c2c): `anomalies_bar_chart` and `anomalies_bar_chart_now` are objects with all 16 names from `anomalies_bar_chart_keys` as keys and the number of clients with that bit as integer values (`anomalies_bar_chart_to_json`, libubnt 0x2657c). Without clients all are 0. `reasons_bar_chart` and `reasons_bar_chart_now` have the same shape, with their own names. The U7PG2 `libubnt.so` has the same 16 names in the same order.
- `dhcpstart_time` and `dhcpend_time` per client (mcad 0x36bcc-0x36bf4) are copied from the driver's station record (libubnt 0x2e9b8-0x2e9c4). `dhcpend_time` is not the end of a lease: A controller showed values from 0 to 2660 for it. That the driver takes them from the client's DHCP packets, in milliseconds, is INFERRED. The daemon does not send them, as that needs packet inspection.
- `roam_count`, which the controller's client list has, is in neither the U7HD nor the U7PG2 `mcad`: It does not come from the AP. That the controller counts it is INFERRED.
- **`satisfaction` = `satisfaction_real` clamped to [60, 100]**, or the negative value (-1) unchanged. Same clamp for sta (mcad 0x36f98), VAP (0x37b64), radio `athstats.satisfaction` (0x35838) and top level (0x3a018).
- Clients with `skip_satisfaction` set get -1 and are left out of the VAP sum.
- The rows of a mesh uplink or downlink interface get -1 and are left out of the VAP mean.

#### Aggregation - VERIFIED

- VAP (`calc_satisfaction_mov`, 0x27528): Sum of clients' `satisfaction_real` / `num_satisfaction_sta`, capped at 100; -1 if no clients. Also builds `anomalies_bar_chart` (count of clients per anomaly bit).
- Radio: Sum(vap_score * vap_clients) / sum(vap_clients) over VAPs on that radio; -1 if none.
- AP top level: The same over all VAPs.

#### Controller side - VERIFIED (no formula there)

- Reads only: `com/ubnt/service/devmgr/gliBtHTTrWRd` lines 1042 (top level), 1364 (`athstats.satisfaction`, default -1), 1272 (drops `satisfaction_real` from VAP rows), 2163 (per-sta fields copied).
- `com/ubnt/service/devmgr/QNAsAi` lines 765-767: `satisfaction_avg` = running {total, count} of the client's `satisfaction`.
- `com/ubnt/service/system/xFcFXmUmQb` lines 164-165: `ratio_sta_low_ux_avg` = share of clients with `satisfaction_real` (fallback `satisfaction`) < 70; `ratio_sta_high_ux_avg` = share >= 80; lines 655-665: Site/radio averages weighted by `num_sta`, skipping -1.
- `com/ubnt/service/wifi/g/sITFkDkyKy` lines 88-103: Site health from the average: >= 95 excellent, >= 50 good, else fair.
- `com/ubnt/service/l/e/ufLrTYaZrJQDCDtqYW`: API `wifi_experience_score` = sta `satisfaction`.
- Wired clients and switch ports also just read `satisfaction` / `satisfaction_reason` (`com/ubnt/service/e/oViVvFSgD` line 136, `com/ubnt/service/e/a/a/d/aoUDgXMlCqEvTSIrOtq`).

#### Web - nothing reliable

Two searches found no Ubiquiti page or community write-up with the formula. The help-center "WiFi Experience Score (WES)" text only covers user feedback reporting (https://help.ui.com/hc/en-us/articles/17169852687639). A third-party page with weights (https://docs.zequenze.com/books/control-users-guide/page/understanding-your-wifi-device-score) is about a different product.

### (b) What this means for unifi-openwrt

A signal-based estimate does not match: Signal is not an input in 6.8.2, and the reported value never goes below 60. `internal/openwrt/satisfaction.go` computes these sub-scores per client and AP interface, with the firmware's smoothing, minimum, anomaly bits (average <= 79) and clamp:

- **PHY rate**: As the firmware, from the mean of the non-zero values among the last 6 rate samples. It goes by the frequency of the client's interface, as the table does, so 6 GHz clients are scored like 5 GHz ones. An interface that reports no frequency is taken for its band.
- **Disconnects**: As the firmware, but a move to another AP or interface, and a leave the daemon caused, are no drop (below).
- **Retries**: For every model. This goes beyond what an AC HD scores, and by inference an AC Pro (always 100 there), and is kept because it is a useful signal. The formula is the one the firmware applies to chip types 17, 18 and 23, with one deliberate deviation: It needs 180 attempts in the window, not 30. With 30 in 61 s, an idle client with a few lost frames a minute would score as a bad one. 180 is 30 per 10 s.
- **Connection checks**: No address, no DHCP answer, ARP, DNS timeouts, DNS latency and ping, only with `option experience_checks '1'` (below).

Each client row carries the three scores, `satisfaction_reason`, `satisfaction_reason_now`, `anomalies` and `anomalies_now`, and each VAP row except a mesh uplink `anomalies_bar_chart`, in the firmware's form. The names of sub-scores that are not built stay at 0 there. Not sent: `anomalies_bar_chart_now`, `reasons_bar_chart`, `reasons_bar_chart_now`, `satisfaction_subscores_now` and `skip_satisfaction`.

Not built: The drop sub-score and TCP latency.

**Timing.** The daemon scores once per inform, from the reading it makes for that inform: By default the controller's interval of 10 s plus the time the reading and the inform take, 1 s while someone watches the device, up to a minute or more while the controller does not answer.

- History samples (15 s) and input samples (10 s) are taken at the first reading after they fall due, at most one per reading. The due times keep to a fixed grid, so readings every 12 s still give one history sample per 15 s on average.
- With readings more than 10 s apart, every reading is a rate sample, and the 6 samples cover more than 60 s. With readings more than 15 s apart, every reading is a history sample.
- Retries and attempts are the movement since the oldest counter sample not older than 61 s, which is 40 to 61 s back with readings up to 20 s apart, and 31 to 61 s with readings 21 to 61 s apart, depending on how the interval divides the window (42 s at 21 s, 31 s at 31 s, 45 s at 45 s). It is less while the client is new. With readings more than 61 s apart it is the movement since the last sample.

**Leaves.** They come from hostapd's `AP-STA-DISCONNECTED` events, one by one, on every AP interface whose control socket the daemon can use. The event has no reason, so the daemon cannot say why a client left. Without the socket, and between two subscriptions, the station lists of two readings in a row decide:

- A client that is no longer on an interface the reading contains has left. An interface missing from a reading says nothing. If the client is back with a connected time longer than its absence, it never left, and the leave is taken back.
- So has a client on both lists whose connected time went back, or grew at least 6 s less than the clock. A connected time more than 5 s longer than the time between the readings rules a leave out: A slow reading makes it lag the clock too.

With the lists, several leaves between two readings count as one, and a client that joins and leaves between two readings is not seen.

The firmware counts every leave, roams included. The daemon deliberately does not count these:

- The client is on another AP: `br-lan` has learned its address behind another port than before while it was away. A client that is back before the next reading, or whose WLAN is on another bridge, is not recognised and counts.
- The client joins another interface of this AP within 10 s, or is newly on its list.
- The daemon disconnected it in the last 10 s (the 802.11r relay after a roam, minimum RSSI, Reconnect, cleared guest bindings), or sent it a roaming request in the last 30 s (Roaming Assistant).

Wi-Fi reloads count as leaves, as on the firmware. A leave found in the reading that ends a 60 s window still counts in that reading. Whether the firmware shows it there too is not determined.

**Connection checks.** `option experience_checks '1'` (flag `-experience-checks`), off by default. The daemon opens one listening packet socket per AP interface, its AP/VLAN interfaces included. A filter in the kernel passes only ARP replies, the clients' own ARP requests, DHCP, DNS and pings, all IPv4, and cuts DNS off after its 12 byte header, so no name reaches the daemon. It keeps times and outcomes, for at most 512 clients with 32 open DNS queries each, and forgets a client after 10 minutes. Clients beyond the 512 are not checked and score 100. It sends nothing. An outgoing frame costs the kernel a copy of its header while such a socket is open (INFERRED from the Linux source, load not measured).

| Bit | Check | Score | Timing, from the firmware's `ubnt_common` module - VERIFIED |
|---|---|---|---|
| 256 | A DHCP request without its answer | 0 | 10 to 120 s after the last request, until the client has had one ACK since it joined, or up to 15 s before (the join time is not exact) |
| 16384 | The same, and no DHCP answer at all | 0 | The same |
| 512 | ARP for the gateway (the router of the DHCP answer) without a reply | 0 | 2 to 60 s after the last request, until the first reply since it joined, with the same 15 s |
| 1024 | DNS queries without a reply | 100 - 10 each | After 10 s, for 30 s, at most 4 |
| 2048 | DNS latency | As in (a) | Mean of the last full 15 s with answers. Error answers do not count |
| 4096 | Ping | As in (a) | Mean of the last four 15 s with replies. A ping without a reply within 2 s is ignored. Only the client's own pings count |

A client that asks for nothing scores 100. What differs from the firmware:

- An OFFER the client does not take up, and a NAK, are answers. The firmware gives 0 there too.
- If the kernel dropped frames of a socket, the open requests of that interface are forgotten, as the answers may have been among them.
- The firmware also times pings to a client, where a sleeping phone answers late.
- DNS queries sent to a client that is itself a DNS server are ignored.
- Any host that can answer DHCP or ARP can hide a failure with a forged answer.
- Answers that a driver or switch forwards past the kernel are not seen and would look missing.

If the kernel or the daemon's rights do not allow the socket or its filter, the log says so once and the checks stay off. After any other failure, such as no memory, the interface is tried again every 15 s, with one log line. An interface that is down is not watched. `logread -e EXPERIENCE` shows the watched interfaces and, at most once a minute per client, the checks a client has begun to fail.

**Mesh uplink.** The daemon sends no satisfaction field for it, neither on its station row nor on its VAP, where the firmware sends -1. It is left out of every mean, as on the firmware. The daemon serves no mesh downlink.

### (c) cu_total / cu_self_rx / cu_self_tx / cu_interf

- VERIFIED: Userland does not compute them. `get_athstat` (libubnt 0x2ef74) does `ioctl(sock, 0x89F9, ifreq{radio name, ptr})` into a 104-byte struct. `cu_total`, `cu_self_rx`, `cu_self_tx`, `cu_interf` are at offsets 48/52/56/60, `noise_floor` at 64. mcad writes them to `athstats` unchanged and logs "invalid stat cu_...: %d" if a value is > 100 (mcad 0x34b28-0x34c44).
- VERIFIED: The only userland use is `avail = min(100, 100 + cu_self_rx + cu_self_tx - cu_total)` in the PHY-rate sub-score (libubnt 0x2a198-0x2a1bc).
- INFERRED (strings in U7PG2 kernel modules only, code not read): The driver derives them from the MAC cycle counters. `ath_hal.ko` has `ar9300_get_mib_cycle_counts_pct` and "BB busy times: Rx_clear=%d%%, rx_frame=%d%%, tx_frame=%d%%". `umac.ko` has `chanutil_total`, `chanutil_selfrx`, `chanutil_selftx` and "rxclear_pct:%d,rxframe_pct:%d,txframe_pct:%d". Likely mapping: Total = rx_clear %, self_tx = tx_frame %, self_rx = rx_frame %, interf = the remainder. On OpenWrt the equivalents are the survey counters (busy / tx / rx time over active time).

### (d) Not determined

- Which models have the chip types 17, 18 and 23 that the retry and drop sub-scores need.
- Whether the U7PG2 code has the same gate, timing and disconnect count as the U7HD code. Only its data tables were read.
- The TCP-stat field names.
- The `satisfaction_exp` variant (second score block, uses `sat_xretry_metric_ranges`, whose range bounds are zero in the file and presumably set at runtime): Not followed further.
- Whether earlier 6.x builds (or the 4.x/5.x firmware that introduced the score) used signal, CCQ or other inputs. Only 6.8.2 was read. The unused bit names (weak_signal, sleepy_client, poor_stream_eff, high_wifi_latency, high_tcp_packet_loss) suggest older or other-platform versions did.
- The driver-side cu_* arithmetic (kernel modules not disassembled).

## Models and capability profiles

The daemon reports itself as one UniFi AP model (UCI `option model`, flag
`-model`; default `U7PG2`, UniFi AP-AC-Pro). Code: `internal/models`
(catalogue, profiles, suggestion), `internal/inform/profile.go`.

### Catalogue

`internal/models/catalog.json` lists 68 UniFi AP models: Code, display name,
firmware version, radios (band, streams, transmit power range) and Wi-Fi
generation. It is generated from unifi-emu's `model_profiles.json` (MIT; see
`NOTICE`), which was harvested from the hardware database of UniFi Network
10.4.57:

```
python3 -I tools/gen-models.py <path to a unifi-emu checkout>
```

`gen-models.py` derives the generation from the display name, gives
codename-only models generation 0 (selectable, never suggested) and applies
measured corrections (the UAP-AC-Pro has 3x3 radios, the source says 2).

`uow -models` lists the catalogue. `uow -ap local -suggest` ranks it for the
AP it runs on: Same set of bands first, then the same Wi-Fi generation, then
the same stream count. `U7PG2` wins ties because its capability words are
measured. 6 GHz radios are band `6e` (frequency above 5925 MHz; UCI band
`6g`).

The top-level inform field `support_wifi6e` is true when `iw phy` lists
HE or EHT AP mode and a 6 GHz frequency in the same band. This works
before the first WLAN exists and independently of the model and
`profile_caps`. Disabled channels count as hardware evidence. OpenWrt
still decides which channels are usable, and a disabled wifi-device
stays out of `radio_table`. Without that evidence the field is omitted.

### Capability words

The controller decides what to push from capability words in the inform:

- `fw_caps`, `fw2_caps`: Firmware features (for example `0x1000000`
  encrypted syslog; `0x400` SHA-512 SSH password; `0x100000` RADIUS
  dynamic authorization).
- `wifi_caps`, `wifi_caps2`: Wireless features. Without `wifi_caps` every
  wireless feature counts as unsupported. The UAP-AC-Pro value
  `559857373` sets VWIRE, BANDSTEER (+PER_VAP), RF_SCAN, BGA_FILTER, MESH,
  MINRATE_CTRL, MULTIPLE_ACL_LIST, MESHV3, RADIUS_MAC_AUTH, OPEN_HOSTAPD,
  ELEMENT_ADOPT, WPA3, FILS, QOS_MARK_BITS, WPA_PSK_FILE, LOCK_AP,
  QCA_VAP_NOMENCLATURE_V2 and bit 22; `wifi_caps2 48` = ACS_DFS,
  ROAMING_ASSISTANT.
- Per radio: `ieee_modes`, `radio_caps`, `radio_caps2`, `is_11ac`, `has_dfs`,
  `has_fccdfs`. The 5 GHz width resolver uses min(country, radio ht, device
  caps), and the device caps allow 80 MHz only if the radio row has `is_11ac`
  (or `is_11ax`), 160 MHz only with `has_ht160` (`DRUVu`). The collector sets
  `has_ht160` when iwinfo's `htmodes` for the radio include a 160 MHz mode.
- `hw_caps`: LED bar colour (2) and brightness (16384), see [Status LED](#status-led).

With nothing claimed (`fw_caps 3`, no `wifi_caps`) the controller pushes a
U7PG2 WPA2 only and 40 MHz on 5 GHz. Changing capability words alone does not
trigger a new provisioning. The next settings change does.

The only full set of words is the UAP-AC-Pro one
(`internal/inform/profile.go`, from a real U7PG2 on 6.8.2.15592 as recorded
by open-unifi). `-profile-caps` (UCI `profile_caps`) claims it. The
translator then clamps what the hardware or the AP's hostapd cannot do. For
any other model, `models.Profile` takes identity, firmware version and radios
from the catalogue and the capability words from the AC-Pro profile.

### Adding a model or profile

1. If the model is missing from `catalog.json`, add it to the source data
   and regenerate, or add it by hand with the same fields.
2. If you have the model's real capability words (from an inform of a real
   device), add a `Profile` next to `inform.U7PG2` and return it from
   `models.Profile` for that code, the way U7PG2 is handled.
3. Run `go test ./internal/models/ ./internal/inform/` and check
   `uow -ap local -suggest` on the AP.
4. Adopt it and check that the controller lists the right number of radios
   **before** changing anything: The controller never forgets a radio row
   once reported (only Remove and adopt again clears it).

Whether a given model is accepted depends on the controller version: Network
10.4 no longer lists the first-generation UAP-AC (`U7E`) and AC Outdoor
(`U7O`), for example. The models and versions tried so far are in the README's
[Tested devices](../README.md#tested-devices).

## Status LED

Code: `internal/openwrt/led.go` (states and renderer), `internal/openwrt/actions.go`.

### What a UniFi AP shows

| State | LED |
|---|---|
| Starting, controller not answering yet | Flashing white |
| Factory default / waiting for adoption | Steady white |
| Busy (upgrading) | Alternating white and blue |
| Adopted and running | Steady blue |
| Locate | Fast blue flashing (also while the LED is set to off) |
| LED off | Dark |

### What the controller sends

- On/off: The device's `led_override` (`default`, `on`, `off`) combined with
  the site's LED setting arrives as `mgmt_cfg` `led_enabled=true|false`.
- Locate: `cmd set-locate` / `unset-locate`. With a speaker and `alsa-utils`
  the daemon also beeps (UCI `locate_beep`).
- Colour and brightness: Only via system_cfg `ledbar.*`
  (`status`, `persistent`, `brightness` 0-255, `color.1.{r,g,b}`), and only to
  devices that report `hw_caps` bit 2 (LED bar colour) or 16384 (PWM
  brightness). A UAP-AC-Pro reports 0. Claim the bits with UCI `hw_caps` (or
  `-hw-caps`) if the AP's LEDs can show colour or brightness.

The controller's model database has no LED data: Each device declares
`hw_caps` itself.

### Rendering on OpenWrt

The daemon picks the status LEDs from `/sys/class/leds` (names with
`status`, else `power`, else `system`, else all) and maps the state onto
them:

- RGB groups (for example a ring of red/green/blue LEDs): The colour is mixed
  from the channels, scaled by the brightness.
- Single-colour white and blue LEDs: White and blue states use them.
- Otherwise whatever LED is there stands in.

Blinking uses the kernel `timer` trigger. The state is re-applied when the
daemon starts and after the AP reboots.

UCI `led_idle 'rainbow'` replaces steady blue with a slow colour cycle on RGB
LED rings. Empty (the default) behaves like the UniFi model.

## Mesh (wireless uplink)

An AP adopted with UCI `mesh_uplink '1'` joins the site's UniFi mesh as a
wireless uplink when no cable leads to the gateway, like a UniFi AP that
loses its wire.
Tested: An OpenWrt AP meshing to a UniFi console's AP, shown as "Meshing to"
the parent in the UniFi. Code: `internal/openwrt/mesh.go`,
`internal/openwrt/unifi.go` (`uplinkVAP`).

### What the controller sends

With site meshing on (`connectivity.enabled`), system_cfg carries
`mesh.status=enabled`, `mesh.version=3`, `mesh.essid=vwire-<hex>` and a
hidden VAP (`vwireap<N>`, `usage=downlink`, `wds=enabled`, `vwire=enabled`)
whose `aaa.N` holds WPA2-PSK/CCMP and the mesh passphrase. The translator does
not create that VAP: Serving mesh children is not built.

### The watcher

The daemon writes `/etc/unifi-openwrt/mesh.conf` (mode 600: SSID,
passphrase, 5 GHz radio, accepted parents, path of the daemon's binary) and
`mesh.sh`. procd runs
`mesh.sh` as its own instance, so it keeps working if the daemon stops.

The daemon updates join policy after a successful plan or confirmation.
Disabling mesh in the controller creates `mesh.disabled` and leaves any
active station in place, also one that is not associated, as long as no cable
has link. While disarmed the watcher does not ask for the gateway on a cable
and takes no port out for a join. The uplink goes in these cases, and nothing
adds it again while disarmed:

- A cable is the uplink again, or nobody can ask whether it is (the rules
  below).
- The AP restarts: The early script (below) removes the uplink.
- A cable has link, also that of a device plugged into the AP, and the gateway
  does not answer through the wireless uplink for about 60 s.
- A cable has link, and the uplink is not associated for 60 s.
- A cable has link, and the watcher is stopped or restarted: A service stop or
  restart, or a new `mesh.sh`.
- A wired port cannot be taken out of the bridge.

A missing or empty `mesh.conf` removes the uplink and prevents new joins.
An incomplete controller update leaves the previous policy in place.
Reconciliation never commits wireless settings or reloads Wi-Fi. The
root-only configuration stays in place because a watcher drops the
station if the file goes missing. When `mesh.sh` changed, the daemon stops
the running watcher and procd starts the new file, so a watcher from before
an upgrade does not go on without the marker. The independent cable check
still takes precedence to prevent bridge loops.

Switching `mesh_uplink` off on the AP is a local choice and not
controller policy: The init script then starts no watcher, so the daemon
removes `wireless.unifi_mesh`, `mesh.conf` and the marker on every sync, and
puts back the ports that a watcher has left out of the bridge.

**The rule: The watcher never puts a cable with link and the wireless uplink
into the bridge together.** That would loop the network when both lead to it.
A network reload or a watcher that is not running can still do so, for the
times listed below. While `wireless.unifi_mesh` is
in the config, every wired port of `br-lan` is held, which means taken out of
the bridge, with link or without. A cable plugged in later is out already.
When the uplink is gone, the watcher asks netifd which ports still belong
to `br-lan`. If the reply lists no members, it checks the ports of the
`br-lan` device in UCI. A port removed from all bridges stays out. If
netifd does not answer or the empty list cannot be checked, the watcher
keeps the held list for another try.

A held port that is moved to another bridge in the config (for example to
`br-other`) is left there after the network reload
(`/sys/class/net/<port>/master`). While the watcher runs it stays in the list,
so back in `br-lan` it is taken out again, and its link still counts as a
cable. A watcher that ends while the port has no link forgets it. A held port
that the watcher sees in the same bridge as the wireless uplink is taken out.
A port whose bridge cannot be read counts as one of `br-lan`.

**The limit: The wireless uplink assumes the network `lan` on `br-lan`.** The
watcher holds the ports of `br-lan` only. With `lan` on another bridge, a cable
of that bridge and the uplink can be bridged together with no limit. The same
goes for a port that was moved there before the uplink was added, and for a
watcher that does not know the station's name (netifd silent after a respawn).

- A cable is the uplink when the gateway answers through it. Link alone
  does not say so: A client plugged into the AP has link, and so has a
  cable to a switch that lost its own uplink. An AP that never had a default
  gateway cannot ask, and there a cable with link is the uplink. While
  meshing the last known gateway is asked when the route is gone, as the
  join may take the DHCP lease with it for a moment.
- When armed, and no cable has link for 20 s: Hold the ports, add `wireless.unifi_mesh`
  (mode `sta`, `wds 1`, `psk2+ccmp`, network `lan`) and `wifi reload`.
- When armed, on a cable (no wireless uplink): The gateway is pinged every 5 s. Without
  an answer it is asked by ARP out of the cable (`uow wire-probe`, the
  daemon's binary, `cmd/uow/wireprobe_linux.go`). A gateway that answers only
  ARP is asked every 30 s. While all is well and the gateway answers a ping,
  the binary is not started at all. No answer in 6 looks in a row: Hold the
  ports and add the wireless uplink. A look without an answer takes about 7 s
  (5 passes of the watcher, 1 s for the ping, 1 s for ARP), so this is about
  42 s.
- Meshing, and a cable has link: `uow wire-probe` sends an ARP probe for the
  gateway out of the held cables and listens for a second on every interface.
  It runs on each of the 40 passes after a cable gets link or the uplink is
  added (about 80 s, for a switch port that forwards only some time after it
  has link), and every 10 s after that.
  - Exit 0, the gateway answered: Drop the uplink (link down first, then
    delete `wireless.unifi_mesh`, `wifi reload`), and put the ports back.
  - Exit 3, the probe itself came back in through the uplink: Both lead to
    one network, and the gateway is down. The same, and the number of looks
    before the next try doubles, up to 120 (about 14 minutes).
  - Exit 1, nothing came back: The cable stays held, and the log says so.
    This is no proof that the two lead to different networks. A parent AP or
    a switch may filter broadcasts or answer ARP itself, and a network that
    shares only tagged VLANs looks different to an untagged probe. Such a
    mistake costs the devices behind the cable their network. It is not a
    loop.
  - Any other exit code (2: An interface is missing, or no request could be
    sent), three times in a row: Nobody can ask, see below. Until then it
    counts as exit 1, as the cable is held.
  - After exit 1 the gateway is pinged as well. The cables are held, so the
    ping can only leave by the mesh. A gateway that filters pings counts as
    there when the kernel has its MAC (`/proc/net/arp`). No sign of it for
    about 60 s: The mesh is no better than the cable. Drop the uplink, and
    double the number of looks before the next try.
- Nobody can ask: The daemon does not run on the AP, the probe fails, or
  `br-lan` filters VLANs. A cable with link then removes the wireless uplink,
  and none is added next to it. The log says so.
- The uplink is configured but not associated (`iw dev <ifname> link`) for
  60 s: Drop it, so the AP starts alone and a later step adds the uplink
  back to a running radio. Seen on `mwl8k` after a reboot with the uplink
  saved in the config: The radio's first set-up has the AP waiting for the
  uplink, and the uplink's scans return nothing. Without a cable each failed
  try doubles the wait, up to 10 minutes, so an AP with no parent in range
  does not restart its radio every 80 s. When disarmed, an uplink without a
  cable is not dropped, as nothing would add it back. At boot the early script (below)
  avoids that first set-up. An uplink that associates, a cable
  that is the uplink or meshing switched off start it at 60 s again. With a
  cable that has link the wait stays at 60 s, as the cable is out of the
  bridge for that long, and the number of looks before the next try doubles.
- A port that does not leave the bridge means no wireless uplink. One that
  does not go back in stays in the list and is tried again every second. One
  that is gone from the AP, or that is in a bridge again, is forgotten.
- The ports go back in only when the Wi-Fi has settled, seen twice, a second
  apart: `network.wireless status` answers, it does not show the uplink's
  radio as `pending`, it names no station of `unifi_mesh`, and `iw` shows no
  associated one (the last interface and Wi-Fi ports of the bridge that the
  status does not name are asked too). A reload takes seconds, and the
  station of a join that was just undone comes up at its end. If this takes
  long, the log says so after 30 s, and the reload is asked for again every
  30 s.
- The uplink cannot be removed from the config (a full flash): It stays, as
  the one path, with the ports held. The log says so once, and the next try is
  a minute later. When a cable with link is in the bridge all the same (the
  port does not leave it, or the bridge filters VLANs) the station is set down
  and stays down, and each pass sets it down again if a Wi-Fi reload has set
  it up. A network reload between the hold of a pass and a failed try leaves the
  station down as well, although the port is out again a pass later. It comes
  back with a later try, after one to two minutes. On a bridge that filters
  VLANs a cable that is plugged in and pulled again leaves the AP with no
  uplink, until the config can be written, a Wi-Fi reload sets the station up,
  or a cable has link.
- At boot `/etc/init.d/unifi-openwrt-early` (START=19, before the network)
  removes an uplink that is still in the config, for example after a power
  cut. The network would bridge it next to the cable, and the watcher starts
  last. The price: An AP that needs the mesh joins again after each boot, with
  the 20 s (or 42 s) wait and one more Wi-Fi reload.

The times both can still be bridged with a cable that has link, counted in
the test harness:

- A network reload puts the held ports back into `br-lan`, also in the middle
  of a join. The next pass takes them out again, after 2 s at most (while the
  watcher waits for the Wi-Fi to settle, 1 s). If a port then does not leave,
  the same pass sets the station down.
- The watcher starts with ports held and the station down, and sets it up once
  the ports are out. A network reload between the two: Up to 1 s, within the 2 s
  above.
- When `br-lan` filters VLANs nothing is held, so a cable that gets link is
  next to the uplink until the next pass, about 1 s, as in 0.5.2. A cable that
  gets link while a join is being set up is next to it for as long as the Wi-Fi
  reload that removes the uplink takes (4 s with a reload of 4 s), as in 0.5.2.
  While the uplink cannot be removed from the config, each Wi-Fi reload sets
  the station up next to the cable for 2 s at most.
- The watcher is killed, and a network reload (or, on a bridge that filters
  VLANs, a new cable) comes before procd has started it again: 1 s, plus the
  start of the first pass. In 0.5.2 a cable plugged in at that time was next
  to the uplink for 5 s. Without a reload the held ports stay out.
- `SyncMesh` replaces `mesh.sh` (an upgrade) while the AP meshes without a
  cable: The old watcher puts the ports without link back and ends, and procd
  starts the new one 1 s later. A cable plugged in during this second is next
  to the uplink for up to 1 s, plus the start of the first pass. This is
  longer than in 0.5.2, which did not end the watcher and needed one pass at
  most. With a cable that has link the uplink is removed before the watcher
  ends.
- After a service stop without a cable (below), a cable plugged in later is
  next to the uplink with no limit, until the service or the AP starts again.
  As in 0.5.2. The same goes for a port with a cable that the config moves
  back to `br-lan` after the stop.
- At boot only if the early script could not write the config: Until the
  watcher starts (START=99) and has made its first pass.
- After a service stop next to a cable, when the uplink could not be removed
  from the config: The station is down and the ports are out, so the AP has no
  uplink. A Wi-Fi reload that sets the station up and a network reload that puts
  the ports back then bridge both with no limit, until the service or the AP
  starts again. On a bridge that filters VLANs the ports are never out: The AP
  stays on the cable, and one Wi-Fi reload is enough, as in 0.5.2. The next
  start of the service sets the station up again at once if the ports are out.
- After a service stop, when the station cannot be set down: `mesh.sh release`
  gives up after 60 s, leaves the ports out and says so in the log. A network
  reload after that bridges both with no limit, until the service or the AP
  starts again, as nothing runs that could take the ports out.

A watcher that is stopped (service stop, `mesh_uplink '0'`) next to a cable
with link removes the wireless uplink and puts the cable back into the
bridge, as nothing would be watching the two. Without such a cable the uplink
stays and the ports go back in. When the station is not gone within 9 s
(procd kills after 15 s) the ports stay out, in the list. The same goes for a
watcher that is killed. The list is `/var/run/unifi-openwrt/mesh.held` (a
directory only root can write). The next start goes on from there. If there is
none, `mesh.sh release` puts the ports back: The init script runs it when the
service has stopped, and `RemoveMesh` when `mesh_uplink` is off. It waits up to 60 s
for the station to go, and does nothing while a watcher runs.

**Compared with 0.5.2.** That version dropped the wireless uplink whenever a
cable had link, and joined only without one.

- Gained: An AP stays online over the mesh when its cable has link but the
  gateway does not answer through it (a switch that lost its own uplink, a
  port in the wrong VLAN). This needs the daemon on the AP and a `br-lan`
  that does not filter VLANs. Elsewhere the rule is that of 0.5.2.
- A device plugged into a meshing AP gets no network while the uplink is up.
  On 0.5.2 plugging it in removed the uplink, and the whole AP went offline
  with it. For Wi-Fi clients and the AP this is better, for that device
  nothing changes.
- Lost: When the router is down and the cable is good, 0.5.2 left the cable
  alone. Now each try over the mesh takes it out of the bridge, and with it
  the AP's Wi-Fi clients lose the wired network. Counted in a simulation
  without a parent in range: 186 s of the first 600 s, 248 s of the first
  1200 s, in tries of 60 s. With a parent on the same network the probe comes
  back and ends each try: 12 s of 600 s, 16 s of 1200 s, plus the time the radio
  takes to associate. When the probe does not come back each try lasts about
  a minute: 186 s of 600 s, 248 s of 1200 s.
- The AP can stay on the mesh although its cable is fine: When the mesh
  reaches the gateway, but the cable's gateway does not answer the ARP probe
  (a gateway on a tagged VLAN, a switch that drops requests from 0.0.0.0),
  nothing tells the watcher that the cable is back. The AP has network, and
  devices behind its cable have none. Restarting the service puts it back on
  the cable. Testing the cable for real would mean to take the uplink out of
  the bridge and put the cable in every now and then, which interrupts a mesh
  that works. This is not done.
- A cable that comes back is used once the gateway has answered through it,
  not as soon as it has link, and after the Wi-Fi has settled.

**Not measured.** Exit 3 against a real UniFi parent with the gateway off, how
long a radio is `pending`, and what netifd does with a held port when its link
returns.
The seconds above are from the test harness (`mesh_run_test.go`), which has
no real switch, bridge or radio.

**Bridge VLANs.** Taking a port out of `br-lan` and putting it back gives it
VLAN 1 only: On a bridge with `vlan_filtering`, the VLANs that `bridge-vlan`
sections put on the port are gone until the network is restarted (seen on
OpenWrt 25.12.6). This is why nothing is held on such a bridge.

`SyncMesh` ends a running watcher when it has written a new `mesh.sh`, and
procd starts it again from the new file 1 s later.

Measured on a Linksys E4200 v2 (`mwl8k`) behind a UniFi switch, with the
switch port switched off and on, and moved to an empty VLAN and back, with an
earlier version of this watcher that did not hold the cable:

| Event | What happened |
|---|---|
| Port off | Uplink added after 20 s. The AP answered again 29 s after it stopped |
| Port on | Uplink removed 4 s after the link came up; 2 s without an answer |
| Port in an empty VLAN (link, no gateway) | Uplink added after 30 s without the gateway. The AP answered again 46 s after it stopped. Before this rule it stayed off the network for as long as the port was in that VLAN |
| Port back in the LAN | Uplink removed 40 s later, of which about 30 s are the switch's spanning tree before the port forwards |
| Boot on a cable with the uplink still in the config | Uplink removed as the watcher starts. The plan had 0 changes |

Why not the bridge's forwarding table: In that version, with both in the
bridge, every broadcast of the gateway arrived twice, and the entry kept the port of the
later copy, the wireless one. A watcher that waited for the gateway's MAC
on a wired port noticed a cable that had come alive after 21 s in one run
and 131 s in another.

A UniFi parent accepts a 4-address client that is not Ubiquiti firmware.
On a single-channel driver (ath10k) the AP's own 5 GHz service moves to the
parent's channel while meshed. 5 GHz clients drop once at the join and once
when the cable returns.

### How the controller learns the wireless uplink

When the gateway's MAC is learned on the selected Ethernet port,
the inform keeps `uplink=eth0` and omits wireless client interfaces
from `vap_table`. A client on another network can be associated at
the same time. A cable with link alone is insufficient evidence,
since it could lead to a wired client.

From the decompiled controller (`devmgr.C.aoUDgXMlCqEvTSIrOtq`): For the
inform VAP whose `name` equals the inform's `uplink`, with `usage: "uplink"`,
`channel` != 0 and `up`, each station in its `sta_table` with
`rx_packets` > 0 is resolved to the parent device: The station's
`serialno` if it is a MAC, else the ESSID `(vwire|vport)-<12 hex>`. The
site mesh ESSID has 16 hex digits, so `serialno` is needed. The daemon sends
the parent BSSID as the one station and, as `serialno`, the LAN device that
BSSID belongs to (matched as in [RF scan](#rf-scan-and-80211k-neighbour-list)).
For a station on another bridge, parent matching also considers non-local
MACs learned on that station's bridge port. The device MAC must be visible
in ARP or a forwarding table and match uniquely. No probes are sent.
The controller then sets `uplink.type=wireless`, `uplink_ap_mac`,
`is_mesh_v3`, signal and rates.

The label can stay "wire" while the controller still holds a fresher
topology entry for the AP from the switch that saw it wired
(`devmgr.o.mMObEXELV` merges stored LLDP/legacy entries over the device's
own uplink). Once the switch reports the port down, the next meshed inform
shows "wireless".

After the cable is back, the `eth0` row carries `signal 0` so the stored
uplink loses its mesh values (see [Ports](#ports-if_table-port_table)).

Reported on `mwl8k` (Marvell 88W8366, which has separate station and AP
firmware): A 4-address client alone on the radio associates and completes
the WPA handshake, but received frames never reach the interface. With an AP
interface on the same radio the driver keeps the AP firmware and the link
passes traffic. A WLAN on 5 GHz next to the uplink gives exactly that. A
site with no 5 GHz WLAN on such an AP would have a dead mesh link.

Reported on `ath12k` (TP-Link Archer BE800, OpenWrt snapshot): The uplink
associates with `4addr: on` and a good signal, but almost every data frame
fails and netifd logs `Not supported (-95)` when the station starts. It looks
like a limit of the driver's 4-address station mode.

### Mesh Parent

The device's `mesh_uplink_1` / `mesh_uplink_2` arrive as `mesh.serial1/2`.
The watcher sets `bssid_whitelist` (wpa_supplicant `bssid_accept`)
`00:<bytes 2-5 of the parent MAC>:00/00:ff:ff:ff:ff:00` per parent, so the
AP joins only that parent's BSSIDs. Empty = Auto. Built and unit-tested,
**not tested live**: Network 10.6 showed no parent chooser for a meshed AP
on a site with one other AP, and a `mesh_uplink_1` written through the API
was not stored.

### Not built

- Serving mesh children (the downlink `vwire` VAP).
- VLANs over the mesh uplink (`vwireap<N>.<vid>` bridge ports).

## VLANs

A WLAN on a tagged UniFi network (a VLAN ID set on the network) works: Its
clients get addresses on that VLAN. Code: `internal/translate/vlan.go`.

### What the controller sends

For a WLAN on VLAN `<vid>`:

- `vlan.N.devname` / `vlan.N.id` for each interface that carries the VLAN
  (`eth0`, `eth1`, the element-adopt VAP, the mesh VAP).
- A second bridge `bridge.2.devname=br0.<vid>` whose ports are the WLAN's
  VAPs (`wifi0ap5`, `wifi1ap6`, ...) and `eth0.<vid>`, `eth1.<vid>`, ...
- `netconf.N.devname=br0.<vid>` with `ip=0.0.0.0`: The AP has no address on
  the VLAN.

A VAP's own `wireless.N` block has no VLAN key: Membership is the bridge
port list.

### OpenWrt

- `network.uowvlan<vid>`: A bridge device `br-uow<vid>` with port
  `<port>.<vid>` (an 802.1Q device on the cable port: `-uplink-port` when
  set, else the first `br-lan` port). `br-lan` is not changed for Wi-Fi-only
  VLANs: A VLAN device on a DSA port in a bridge without VLAN filtering
  receives the tagged frames.
- `network.uow<vid>`: Interface on that bridge, `proto none`: No address and
  no DHCP, DNS or RA from the AP.
- The WLAN's wifi-ifaces get `network uow<vid>`.
- Switch-port management activates only when the uplink port is known from
  `-uplink-port` or the gateway's `br-lan` FDB entry (the daemon caches the
  last known port while the gateway is absent from ARP/FDB, and never acts on
  the `lan*` fallback guess).
- Disabled downlink ports (`switch.port.<p>.status=disabled` or
  `switch.port.<p>.opmode=disabled`) are removed from `br-lan` even when
  `switch.status` is not enabled, and recorded in `br-lan`'s
  `uow_removed_ports` UCI list option so they commit and roll back with
  `/etc/config/network`. Only ports recorded there (or left in legacy
  `uowvlan*` bridges) are restored to `br-lan` when no longer disabled,
  unless referenced elsewhere in UCI.
- When `switch.status=enabled`, `switch.vlan.status=enabled`, and at least
  one active downlink port carries a non-1 VLAN or is excluded from VLAN 1,
  `br-lan` switches to OpenWrt `bridge-vlan` (`vlan_filtering=1`) and
  `network.lan` uses `br-lan.1` so DSA switches (such as `qca8k`) keep all
  ports in one hardware bridge rather than splitting ports across separate
  non-VLAN-filtering bridges. Per-VLAN `network.uowbv<vid>` (`bridge-vlan`)
  sections configure `<uplink>:u*` on VLAN 1, `<uplink>:t` on tagged VLANs,
  and `<ifname>:u*` / `<ifname>:t` on downlink ports. Wi-Fi VLAN bridges
  (`br-uow<vid>`) attach to `br-lan.<vid>` while wired-only VLANs are
  hardware-switched inside `br-lan`. If `br-lan` already has non-`uow`
  `bridge-vlan` sections or another UCI section uses `br-lan` directly,
  `bridge-vlan` management is skipped with a note. On such a bridge a
  Wi-Fi VLAN uses `br-lan.<vid>` when the user's own `bridge-vlan` carries
  that VLAN or the bridge is already there, else `<port>.<vid>`.
  The known uplink port is never removed from `br-lan` or VLAN 1.
- `uow*` (`uow<vid>`, `uowvlan<vid>`, `uowbv<vid>`) sections are deleted
  again when the VLAN goes away, and disabling `switch.vlan.status` or
  returning all downlink ports to VLAN 1 reverts `br-lan` (`vlan_filtering`
  removed, `network.lan` back on `br-lan`, Wi-Fi bridges back on
  `<port>.<vid>`).

### Enterprise WLANs

With apply enabled, an upgrade can reload Wi-Fi and bring a previously
skipped Enterprise WLAN on air. Check the controller's assignments first.

The controller sends `aaa.N.wpa.key.1.mgmt=WPA-EAP` even for WPA3-only.
For CCMP the daemon sets `encryption=wpa2`, or `wpa3` when
`aaa.N.wpa3.support=enabled`, or `wpa3-mixed` when
`aaa.N.wpa3.transition` is also enabled. WPA3-only needs mandatory PMF.
The daemon checks hostapd and the active netifd script, and looks for
CCMP and (with PMF) CMAC in `iw phy` on the radio serving the WLAN.
Stock `iw` can omit the cipher list. In that case the cipher check is
skipped. Install `iw-full` to get the list. If the AP snapshot or hostapd probe fails,
planning continues for other WLANs. Existing Enterprise WLANs keep their
settings and VLAN mappings. Their schedule and minimum data rate still
count. New ones stay off. The daemon reads the capabilities again after
30 seconds, then at growing intervals of up to 5 minutes, and plans again
once a read succeeds and shows a radio. It logs the cause when it starts waiting and one
line when it is done. With PMF, an omitted management cipher means
AES-128-CMAC, so a conflicting local override is cleared.

During a netifd restart the AP can answer with an empty radio list.
The daemon then skips the whole plan and retries at the same intervals.
This keeps existing WLANs, RADIUS settings, schedules and MAC lists in
place until the radios return. A radio reported as switched off counts
as present. Guest rules that are loaded stay as well, with their bindings and
logins, and no guest is disconnected. New guest settings wait for the next plan.
The names in the rules stay until that plan has run, as a WLAN that the
controller has changed or removed is on the air until then. After a restart of
the daemon the rules that are there are neither replaced nor removed before the
plan, which runs as soon as a read shows the radios. The portal grants are not
refreshed in that time. They lapse after a few seconds, and the logins are kept.

After at least 90 seconds with no radios, a device with no wifi-device or wifi-iface
in UCI can still take its management address, time zone, NTP, syslog and SNMP
settings. After this apply the daemon checks that `ubus call system board`
answers, since the device may have no `network.wireless` object. The checks
of the controller and console and the rollback timer still apply. Neither
the wired apply nor its rollback requests a Wi-Fi restart. The daemon keeps
checking for radios and plans the WLANs when they appear.

`aaa.N.radius.auth.1` supplies the address, port and shared secret of
one authentication server. `aaa.N.radius.acct.1` optionally supplies
one accounting server. Use IP addresses and explicit ports. Secrets with
control characters, surrounding whitespace, single quotes or backslashes
leave the WLAN off. Protect UCI backups as for PPSK. OpenWrt 25.12.7 can
write the accounting settings twice for one UCI entry. Check delivery
at the server.

Only EAP key management selects Enterprise. RADIUS MAC authentication
on an open or Personal WLAN does not. A WLAN with `wpa=2` and a RADIUS
authentication server but no key management stays off. The `uow_radius` option on each
wifi-iface lists the names of RADIUS options written by the daemon.
Only those options are removed when the WLAN goes away or changes
security. Unmarked settings, including those from earlier test builds,
are treated as local. A conflicting local value leaves the WLAN off.

With `aaa.N.dynamic_vlan=1` a client without a VLAN assignment uses the
native network. With `2` the server must assign a VLAN. Both need an
untagged WLAN and AP/VLAN support on that radio. Each tagged VLAN already
planned for a WLAN or PPSK gets a `wifi-vlan` section on the Enterprise
BSS. Only bridges with an uplink in the plan count. With no such VLANs
the WLAN stays off. Check DHCP and isolation
on each network, including what happens with an unmapped VLAN ID.

The WLAN stays off for guest policies, Suite B 192, an integrated EAP
server or local long-form RADIUS options that override the UCI aliases.

FT-EAP is off unless `option ft_eap '1'` is set in
`/etc/config/unifi-openwrt` (`-ft-eap`): It is tested on one AP so far
(ELECOM WAB-I1750-PS, OpenWrt 25.12.7). With per-client VLANs and
protected management frames, a kernel fault leaves the AP's roaming
requests unprotected and clients ignore them.
With the option and Fast Roaming on, FT-EAP needs
802.11r, FT-EAP in hostapd and the
active Wi-Fi script, the [relay](#80211r-fast-roaming-with-unifi-aps)
and a valid controller key. Otherwise clients still do a full login.
Switching the option on reloads Wi-Fi.
A failed probe leaves a working Enterprise WLAN in place. If the
controller withdraws Fast Roaming or changes its key, or the VLAN
opt-in no longer applies, the daemon removes the old FT settings
without waiting for the next successful probe.

For a WLAN with `aaa.N.dynamic_vlan=1` or `2`, FT-EAP stays off unless
`option ft_vlan_ssid 'example'` in `/etc/config/unifi-openwrt` names
that exact SSID (`-ft-vlan-ssid example`). An absent VLAN policy also
leaves FT-EAP off. Use this experimental option only when both APs
have the same VLANs. A fast transition skips the RADIUS login, so
a change to a user's RADIUS permissions may only take effect at the
next full login. Check the client's network and isolation after roaming
both ways.
In tests with a U6-Pro, a client on a RADIUS-assigned VLAN lost about
two seconds of traffic on the way to the U6-Pro. A client on the
native network did not.

### Not built

- VLAN on the mesh uplink (`vwireap<N>.<vid>`).
- VLAN on a secondary cable port (`eth1.<vid>`).
- VLANs known only to the RADIUS server (see [Enterprise WLANs](#enterprise-wlans)).
- Tagged VLAN 1 on downlink ports (kept untagged on `br-lan` with a note).
- Older OpenWrt releases that use legacy `network.lan.ifname='br-lan'` or
  `swconfig` instead of DSA `bridge-vlan` (skipped with a note).
- Older UniFi Network controller versions that do not emit the
  `switch.vlan.*` / `switch.port.*` `system_cfg` keys verified on Network
  11.0.99.

## Guest WLANs and the guest portal

Code: `internal/translate/guest.go`, `internal/openwrt/guest.go`,
`internal/openwrt/guest_arp.go`, `internal/openwrt/guestifs.go`,
`internal/openwrt/guestkick.go`, `internal/device/portal.go`,
`cmd/uow/guest.go`, `cmd/uow/guest_binding.go`, `cmd/uow/portal.go`.

### Isolation

For a WLAN with "guest network" on, system_cfg marks its VAPs
(`aaa.N.is_guest=true`) and sends what a UAP runs: About 46 `ebtables.N.cmd`
lines (GUESTIN / GUESTOUT chains: EAPOL, ARP and DHCP allowed; DNS
redirected to the AP; `guest_pre_allow` allowed; IPv6, broadcast and
`guest_restricted` dropped; unauthorized guests' web traffic redirected),
a few `iptables.N.cmd` lines, `ipset` (`guest_restricted` = 224.0.0.0/4 and
the private ranges, `guest_pre_allow`, `guest_authorized_mac`) and
`redirector` (the portal URL).

The `unifi_guest` nftables bridge table filters guest interfaces. It
requires bridge filtering and connection tracking. EAPOL and DHCP pass.
On `br-lan` the AP forwards DNS through a separate dnsmasq on port 5300.
Pre-allowed ranges pass. IPv6 and restricted destinations are dropped. In
both lists, ranges inside other ranges and duplicates are left out before the
rules are written, as nft refuses overlapping ranges. The bridge allows
established or related IPv4 return traffic and drops unsolicited IPv4. These
rules are runtime only and disappear with the last guest WLAN.

Prefer a routed guest VLAN. On the shared `br-lan` bridge the AP needs
a learned port and neighbor entry for the default gateway of `br-lan`, and
an address in its subnet. It pings the gateway before it reads them. If the
bridge still does not know the port it flushes the neighbor entry and pings
again, so the gateway has to answer an ARP request. A gateway that drops
pings is found too. Until all is known the guests on this bridge stay cut
off, DHCP included. The log says so once per configuration. The daemon
looks again after 30 seconds and doubles the wait up to 10 minutes. It
only loads the rules again when the gateway is there, so guests on other
bridges are not interrupted meanwhile. An AP whose default route does not
go through `br-lan` or `br-lan.1` never opens the shared bridge. A guest
interface is never taken as the gateway's port.

Guest frames other than IPv4, ARP and EAPOL are dropped on arrival. That
includes frames with a VLAN tag, VLAN 0 as well. A bridge that filters VLANs
would remove the tag after the source checks had missed the packet. The
802.2 update frame that the Wi-Fi driver sends for a new station is dropped
too, so the bridge learns the port of a guest that roamed here from its
first IPv4, ARP or EAPOL frame.

Any host in the subnet of `br-lan` that is not a guest interface of this AP
may serve DHCP: The gateway, a relay, another server or the AP itself. There
is no DHCP snooping for the LAN side: A wired host or a client of an
ordinary WLAN can act as DHCP server for the guests, as it can for every
other client of the LAN. Replies only pass to a guest that sent the matching
request within the last minute. Replies from outside the subnet are dropped,
and so are guests' requests to servers there: A guest could otherwise ask a
server of its own on the internet for any address. No reply can give a guest
the address of the gateway, the AP, a DNS server, the portal host or a DHCP
server. A reply without an address (DHCPINFORM) binds nothing.

Behind a DHCP relay a client sends its first renewal straight to the server.
If that server is outside the subnet the request is dropped. The client then
asks by broadcast late in its lease (after 7/8 of it by default), the relay
answers and the binding is renewed. With a lease of more than about 4.5 days
the binding ends before that, and the guest is cut off until then.
The AP drops DHCP server replies that a guest sends, so its guests cannot
serve DHCP to the guests of another AP either. A client request and
matching ACK establish the MAC and IPv4 pair. The ACK must start its
options with the DHCP message type.

A binding ends after 24 hours in which nothing renewed it. An IPv4 packet with
the bound MAC and address starts the 24 hours again, unless it is a DHCP
request: There the server's ACK does. ARP alone does not. At the latest a
binding ends 4 days after the last matching ACK, whatever the guest sends.
Only an ACK starts the 4 days again. The rules keep two sets for this,
`guest_leases` (24 hours) and `guest_lease_caps` (4 days), and a binding
counts only while it is in both.

The server's lease time plays no part, as the rules cannot read it reliably.
An active binding can outlive the original lease: A guest that keeps sending
can keep an address after its lease has ended, up to 4 days after the last
ACK, even if the server has given the address to another client by then. It
can never use an address that no server gave it.

A release does not end a binding either. A guest can take an address, release
it and keep the binding for up to 4 days by sending from it. Meanwhile it can
answer ARP requests for that address from the gateway, the AP and the servers
named below, so their traffic for a later holder of the address can reach the
guest instead. The later holder can be an ordinary LAN client, as the guests
share the address pool with the LAN. With the earlier fixed limit this window
was 24 hours.

The other way round, a guest that is silent for 24 hours, or that gets no ACK
for 4 days, loses access until its next DHCP exchange, even if its lease still
runs. A client that renews at half the lease meets the second limit with
leases of more than 8 days.

Each set holds 4096 bindings. A guest can fill them: It can collect many
addresses with one MAC address by request and release, or keep changing its
MAC address. New guests then get a lease but no access until entries expire.
Entries in the cap set stay for 4 days, also after that guest has left.
Existing bindings still renew. A restart of the AP clears both sets, as do
the changes below.

A DHCP server that has answered a guest stays known for 4 days after its last
ACK, as long as the binding can last. The guest needs its MAC address to renew.

A sync retains bindings when only the restricted ranges, the pre-allowed
ranges or the names of the guest interfaces changed. No rule that learns or
checks a binding reads these ranges. Any other change of the rules clears the
bindings, their caps, the learned servers and the VLAN hosts: The gateway's
address, MAC address or port, the subnet, the AP's addresses, the VLAN
bridges, the portal, or the rules of another version. The list of DNS servers
and the portal host count too, as no guest may hold the address of a server.
They are also cleared when a guest interface was there without rules: Its
guests could have put something in them.

A client that stays associated keeps using its lease and would have no access
until it renews it. After the sets were cleared, or the first rules loaded,
the daemon disconnects the stations of the guest WLANs on `br-lan` once
(`del_client`, reason 3, no ban), so that they rejoin and ask for a lease.
It checks the SSID in hostapd first, so an ordinary WLAN that has the name of a
guest interface is left alone. When this happens:

- Not from the moment the rules are loaded before an apply until the apply is
  confirmed, rolled back or given up. With some drivers the stations stay
  associated while the Wi-Fi reloads and an interface is renamed. A guest that
  rejoins before the rename can get its lease where no rule sees it. The guests
  are without access until then: The check of an apply that reloads the
  Wi-Fi takes at least 20 seconds, with a radar check up to a few minutes.
- When netifd has reported the same guest interfaces, as UCI has them, for 5
  seconds. When it never does, 30 seconds after the reload or the last
  change of the names.
- While the gateway is not known the daemon waits, as there is no DHCP either.
- For 2 minutes from the clearing, or from the end of the apply around it, a
  guest WLAN waits for its interface name, and for hostapd to serve it under
  that name with its SSID. Then it is given up. When it is off or gone it is
  given up at once.

Clearings before the disconnect count as one. A disconnect that fails is not
tried again. Where the reload drops the stations anyway they can be
disconnected once more, although they have a new lease by then. A restart of
the daemon between the clearing and the disconnect loses it: The guests then
have no access until they renew their lease or reconnect.

The log says how many guests were disconnected, with what failed, or
`nobody was disconnected` and why: No stations, not served by hostapd, another
SSID, no interface name in time, off or gone, or on a VLAN bridge. It also has
a line for each change of the interface names in the rules.

The daemon forgets the portal login of a disconnected guest. On hardware the
controller sent it again when the guest rejoined: The AP reports the guest in
`sta_table` with `authorized` false, and `authorize-guest` brings the login
back. If a controller does not send it, the guest logs in again.

While the AP knows the gateway's MAC address, guest frames from that address
are dropped, so an ordinary frame cannot move the gateway to a guest port in
the bridge's table. A table that closes the guest network because the AP's
settings could not be read has no such rule.

Known limits:

- The bridge learns from a frame to `01:80:c2:00:00:0e` (LLDP) before any
  rule sees it. With such frames a guest that uses the gateway's MAC address
  can still move the gateway to its own port (seen on kernel 6.12, the other
  `01:80:c2:00:00:0x` addresses were stopped). If the rules are loaded at such
  a moment the guests on `br-lan` are cut off until the gateway is found
  again, which can be up to 10 minutes after the frames stop, and are then
  disconnected once.
- With a lease of more than 8 days a client that renews at half time loses
  access 4 days after its last ACK until it renews. The daemon does not
  disconnect it then.

An AP reboot or roaming to this AP requires a new DHCP exchange. Bindings are
local to each AP, and many clients do not repeat DHCP when they roam within
one SSID. Such a guest has no access on the new AP until it does. Static IPv4
guests on this bridge cannot use this path.

Shared-LAN guest ARP is limited to the AP, the gateway, the LAN's DNS
servers as the AP knows them, the portal host and the DHCP servers that
have answered a guest. A guest needs the MAC address of a DNS server on its
own subnet before it can send the query that the AP intercepts. What guests
may send to these hosts does not change. Other pre-allowed hosts on the
same subnet cannot be resolved. The bridge tracks requests for ten seconds
and only passes corresponding replies. Tagged guest networks on separate
`br-uow` bridges use their own DHCP and gateway infrastructure. Apply
inter-network access rules at their router.

The AP has no address on a `br-uow` bridge, so it cannot intercept DNS or
web traffic there: An nft `redirect` drops a packet that arrives on an
interface without an IPv4 address. Guests on a VLAN ask their network's own
DNS server. Public servers are reachable anyway. A server with a private
address is in the restricted ranges, so port 53 (UDP and TCP) is opened to
hosts that the AP sees in the guests' own network: The bridge notes the MAC
and IPv4 address of each host whose ARP reaches a guest port from outside
the guest ports, for an hour after the last ARP or DNS packet, and both must
match. While the host's address is in the restricted ranges all its other
ports stay closed, the router's own pages included. A private DNS server in
another network is reachable only if the AP uses it too or the controller's
pre-authorization list names it. On a network whose router answers ARP for
other networks (proxy ARP) port 53 opens to those as well.

A guest of another AP arrives on the uplink and does not count as a guest
here. If it takes the router's MAC address and sends an ARP request with a
private sender address, it opens port 53 of that address behind the router
to the guests of this AP, until an hour after the last use. The router must
block what guests may not reach.

When the bindings are cleared the learned hosts are too. DNS to a private server
on the guest VLAN then fails until the router's next ARP. In a test it came
back by itself after about 30 seconds.

`br-lan` may have several subnets. The rules use the AP's address in the
gateway's subnet, as the kernel asks for a guest's MAC address from there.
The DNS forwarder listens on the first address, where nft `redirect` sends
the queries.

### When the rules are loaded

The rules name interfaces, and a rule can be loaded before its interface
exists. OpenWrt (23.05 and later) numbers a radio's AP interfaces in the
order of their UCI sections and skips the disabled ones (`phy0-ap0`,
`phy0-ap1`), so the names after an apply can be worked out from the plan.

- Before an apply: For the guest interfaces there are and for the names the
  guest WLANs get. When the present names of a radio are not as worked out,
  all its names count that no ordinary WLAN holds. The rules of a VLAN
  bridge that the apply creates come with the sync after it. Until then its
  guests are cut off.
- While the Wi-Fi restarts: The daemon reads the names from netifd every
  second. The SSID and the radio decide which are guests', also for an
  interface whose section is gone from UCI. It adds a new name of a guest
  WLAN at once. It takes a name out only when netifd has every WLAN that is
  on in UCI under the expected name and SSID and no other, as netifd reports
  old names for a while, and has the same guest interfaces for 5 seconds, as
  the kernel can rename an interface later than netifd reports it. After 30
  seconds it no longer waits for that, but
  the name that a guest WLAN is going to get stays under the rules. The
  change is one transaction on the set `guest_ifs`. Before a rollback the
  names from before it are added again.
- An ordinary WLAN whose name a guest WLAN takes over has guest rules from
  before the apply on. When it stays on under another name, that lasts until
  about 5 to 8 seconds after netifd has the new names. This is the price for never leaving a guest without rules under its
  old name. The same goes for a change by a schedule or by hand. When
  the apply switches it off, it lasts until the interface is gone. With
  a netifd that took up to 55 seconds for this, a simulation saw 53 seconds.
- Every 10 seconds in the main loop, and every 2 seconds while names are kept or
  guests are to be disconnected, and for up to 5 minutes while netifd lags
  behind UCI (for good with a section on a radio that does
  not exist, then every 10 seconds again): The names are read again, for a WLAN schedule
  or a Wi-Fi restart by hand. A guest WLAN that is off by its schedule keeps
  the name it will get under the rules, unless an ordinary WLAN holds it.
- When neither the rules nor the cut-off can be loaded before an apply: The
  sections of the guest WLANs that would get a name without rules are
  switched off (`disabled=1`), and their schedules are left out. A guest WLAN
  on the air whose name the apply changes is switched off too, for 30 seconds
  or more, as it would come back without rules. The log says once
  `GUEST: [...] stay off`. The daemon tries the rules every 30 seconds
  without touching the Wi-Fi, and switches the WLANs on when they load. When
  that apply fails it is tried again every 6 minutes. To get out of this,
  repair what the `GUEST FAILED` line names (see what `nft` says on the AP),
  or switch the guest WLAN off in the controller.
- An ordinary WLAN can have guest rules for longer: While nft fails and it
  has a guest WLAN's old name (a simulation saw 351 seconds). When the rules
  of the last guest WLAN could not be deleted, until the next change. When the
  controller takes a guest WLAN away and someone switches its section on by
  hand within 6 minutes, as long as it is on. When the controller has the same
  SSID on one radio for a guest and an ordinary WLAN and both are on, always.
- After a failure: Tried again with the next reading while an apply waits for
  the Wi-Fi, and otherwise every 30 seconds. When the AP cannot be read,
  loaded rules of the same settings stay in force. Otherwise the daemon
  tries to cut off the guest interfaces it knows.

### Portal

The portal works on `br-lan` only. The controller sends one portal setting
for all guest WLANs of the AP. While it is on, guest WLANs on a VLAN are cut
off, DHCP included, and the log says `GUEST: Guest WLANs on a VLAN are cut
off: The guest portal is not supported on a guest VLAN yet`.

With the site's guest portal on, unauthorized guests may only reach DHCP,
DNS and the controller's portal ports (8880, 8843, 8881, 8882). Their port 80
is redirected to a small redirector on the AP that sends them to
`redirector.url?id=<mac>&ap=<ap mac>&t=<unix>&url=<orig>&ssid=<ssid>`.

After a successful portal login the controller does **not** send
`authorize-guest` (that command is only for re-authorization and expiry;
`devmgr.taPwkNVbOeTvvcxIise`). It redirects the browser to
`http://<host>:8882/redirect?ec=<cookie>`, where the host is the console's
address, not the AP's. So the AP intercepts guests' TCP 8882 whatever the
destination and answers it on its own `:8882` (`-portal-listen`).

The listener runs only for an adopted AP applying portal policy on an active
guest interface. The AP marks intercepted IPv4 callbacks with `0x10000001`.
A Linux socket filter checks that mark before accepting a connection.
Direct connections and ordinary HTTP redirect traffic cannot occupy callback
slots. If the filter cannot attach the listener stays closed. A remote
daemon cannot receive these marks from a different host. Run the listener
on the AP and reserve the mark for this path.

The listener allows 16 concurrent connections in total,
two per source IP and eight opens per source per one-second window. It
tracks up to 64 sources and evicts the oldest idle record when full.
Clients behind one NAT share a quota. The listener disables keep-alive,
sets read and write deadlines, and accepts GET requests with a request target
up to 8 KiB and cookie up to 4096 bytes. The inform loop processes up to four
queued requests, skips repeated grants, and limits new grants to five per
second and 512 active portal clients. If the queue is full or a long apply
keeps the inform loop busy for five seconds, the portal returns HTTP 503
with `Retry-After: 5`. Expired requests still in the queue are discarded.
A listener bind failure schedules a retry on a successful inform at least
30 seconds later. Remote reboot recovery honors log-only mode and leaves
the listener closed in that mode. A grant already active in the firewall
remains valid in memory if saving it fails. It may be lost on restart.

The cookie: The guest context as JSON plus `\n` (`mac`, `ap`, `url`, `ssid`,
`t`, `expire` in Unix seconds, `kicks`, ...), AES-128-CBC with PKCS#5
padding, key = IV = the hex-decoded **`guest_token`**, base64url without
padding. The AP makes up the token (32 upper-case hex digits, kept in its
state as a secret) and reports it with `guest_kicks` after adoption. The
controller copies both to the device record. Without the token the login
can never reach the AP.

The AP decrypts the cookie, checks `ap` is its own MAC and that it has not
expired, installs the grant and redirects to `url`. The timeout uses whole seconds rounded down. The daemon declines
a grant with less than one second left and ignores expired controller
deadlines even when the same command includes a duration. When the
controller sends no duration (an `authorize-guest` without an end time and
without `minutes`), the grant lasts eight hours on the AP unless the
controller revokes it. A short grant can therefore outlast its time if the
controller goes offline before it revokes the grant.

CBC does not show that a cookie was altered, so:

- The text must be one JSON object, no top-level key twice, with `mac` and
  `ap` as one MAC each and `expire` as a whole number or a text of digits
  only.
- The text must be valid UTF-8. A real login with a non-ASCII SSID was
  tested on a Linksys MX8500 with an iPhone.
- When `/proc/net/arp` has a MAC for the sender's address, the cookie must
  name it. Without an entry the check of the association below decides.
- Every refused cookie gets the same 403. The reason is only in the AP's
  log, at most 5 lines at once and then one a minute. HTTP 503 means that the
  cookie was valid and no grant was made, for example without a matching
  association. It does not count as refused.
- A guest has 5 refused requests in 15 minutes, then it gets the 403 unread
  until the 15 minutes are over, also with a valid cookie. What counts is the
  MAC in `/proc/net/arp`, so a new address gives no new tries. Without an
  entry the address counts. Guests behind one repeater or NAT share the
  tries. The last refused cookie again (a page loaded again) does not count.
  For that the daemon keeps 16 bytes of its SHA-256 in memory.
- Over all guests, first tries are limited to 300 at once and one per 3 s,
  further tries to 20 at once and one per 10 s. A valid cookie takes nothing
  from either.
  - The first tries run out with more than 300 new clients that send wrong
    cookies, then more than one every 3 s. New guests are refused while that
    lasts. One device can do it by changing its MAC, slowly, as each MAC
    needs a DHCP lease.
  - Each client has 4 further tries, so 5 hostile clients can use them up for
    a moment and about 23 can keep them used up. A guest with an earlier
    refusal can then get 403 on a valid cookie until the budget refills. New
    guests are not affected.
- The counts outlive a restart of the listener, not of the
  daemon.

A new grant requires an authorized hostapd association on a guest
interface, an unambiguous IPv4 neighbor and the association start time
reported by `iw` in AP boot time. The callback source must match the
neighbor IP. The firewall matches the interface, MAC and IPv4 together.
The daemon records the boot ID and association start time with the grant.
Restarting the daemon retains access only for an unchanged association.
A reconnect, roam or missing neighbor can require a fresh login. Guests of
an interface that hostapd does not serve at the moment keep their login
without access. After a failed read of the associations or a failed
firewall update the daemon keeps the logins and renews the entries when it
works again. If that happens while a guest is being removed, all guests
lose access until then.

The inform loop rechecks active grants every two seconds while idle.
Each firewall entry expires within six seconds without renewal. A long
apply can interrupt access. A change between checks can leave a short
interval of access until the next check or timeout. These checks cannot
authenticate an individual device on an open or shared-password WLAN.
Use individual credentials such as 802.1X where that guarantee matters.

On `unauthorize-guest` the daemon removes the grant and rotates the AP's
portal token. It discards the old listener queue. Outstanding redirects
on this AP expire, including logins in progress. Other active grants
remain valid. New logins can resume once the controller sees the new token.

## RF scan and 802.11k neighbour list

Code: `internal/openwrt/scan.go`, `internal/openwrt/rrm.go`, `cmd/uow/scan.go`.

### What the controller reads

From the decompiled controller (`UQKIrjV`, `DRUVu`, `gliBtHTTrWRd`):

- `radio_table[i].scan_table`: `bssid`, `essid`, `channel`, `bw`, `freq`,
  `center_freq`, `rssi` (signal + 95), `signal`, `security` (`open`, `wep`,
  `wpapsk`, `wpaeap`), `age` (seconds), `band`, `is_unifi`, `serialno`.
  Old rows are dropped. Non-UniFi rows younger than 30 s feed the rogue AP
  list (`stat/rogueap`). **A non-UniFi row whose ESSID is one of the site's
  WLANs raises a rogue-AP alarm**. `is_unifi` + `serialno` (device MAC)
  mark a sibling. So the daemon leaves out its own BSSIDs and site-SSID rows
  it cannot match to a LAN device. A BSSID belongs to a device when its
  second and third bytes are the device MAC's and of the last three bytes
  at most one differs, higher by 1-15. The first byte does not count
  (UAP-AC-Pro `48:a1:01:20:00:10` has `52:a1:01:21:00:10`, U7 Lite
  `70:e5:f6:30:00:10` has `76:e5:f6:30:00:11`). The LAN devices are the
  MACs in the ARP table and the br-lan FDB: The ARP table holds only the
  hosts the AP talks to itself, so it rarely has the other APs.
- `radio_table[i].spectrum_table`: `[{channel, width, center_freq,
  utilization, interference}]`, with `spectrum_table_time` = age in
  seconds. Served by `stat/spectrum-scan/<mac>`. Top-level
  `spectrum_scanning` is true while scanning.

### Scanning on OpenWrt

`iw dev X survey dump; iw dev X scan ap-force; iw dev X survey dump` per
radio, a few channels per step so clients get the radio back in between.
Utilization = busy / active per 20 MHz channel (the in-use channel's counters
are cumulative, so the difference is used); 40/80 MHz blocks when all their
channels were seen. Results are taken from each step's output (the kernel
drops BSS entries after about 30 s).

- `cmd scan` / `spectrum-scan` from the controller scan every radio.
- A background scan every 15 minutes runs only on radios with no clients and
  no mesh uplink: Going off-channel, even briefly, makes clients leave.
- A **spare radio** (a phy with no network interface) is used first: The
  daemon adds a listen-only interface `uowscan0` there, with no UCI change
  and no Wi-Fi reload, and the collector hides it from the controller.
  Every Wi-Fi reload of an apply deletes it first: The radio may be about
  to get an AP interface, and the daemon adds it again on a radio that is
  still free.
- An RF scan on a radio with clients disconnects them, as on a real UAP.

ath10k limits seen: A full-band scan from an AP-mode 5 GHz interface may only
find the own channel (hence the small steps). The 2.4 GHz radio reported
survey data only for channel 1 and the channel in use.

### 802.11k neighbour list

UniFi has no central steering: Each AP applies what system_cfg says. With a
WLAN's 802.11k on (`aaa.N.11k.status=enabled` or `-force-11k` -> `ieee80211k 1`), hostapd's
neighbour list still holds only itself. The daemon adds its own BSSes on other
radios and locally configured peers on the same SSID with
`ubus call hostapd.<if> rrm_nr_set` (own entry from `rrm_nr_get_own` first),
every 5 minutes and right after each Wi-Fi reload (hostapd forgets the list
on restart). Element: BSSID, BSSID info `0x08af` (+`0x1000` VHT on 5 GHz),
the 20 MHz operating class (81, 115, 118, 121, 125), channel, PHY type 7/9.

Radio scans supply telemetry. A match with a LAN device cannot establish
a remote BSS's identity, channel or key types. To include remote APs, an
administrator can put a JSON array in `roaming_peers.json` in the private
state directory and restart the daemon. For example,

```json
[{"ssid":"example","bssid":"02:00:00:00:00:02","freq":5180,"akms":["PSK","SAE","FT/SAE"]}]
```

Use independently verified settings. Omit `freq` (primary MHz) for a peer
without a fixed channel, or omit `akms` to leave fast roaming unchanged.
Key types can have the names of `iw` (`PSK`, `FT/PSK`) or of hostapd
(`WPA-PSK`, `FT-PSK`). An entry without an SSID or with unusable `akms` is
skipped. An entry with a bad or missing BSSID or a bad frequency (6 GHz is
not supported) still limits fast roaming but is not listed as a neighbour.
The log says so for each, and the other entries count.
Without this file only local radios are listed and no peer limits apply.

## 802.11r: Fast roaming with UniFi APs

With Fast Roaming on, a client moves between this AP and genuine UniFi APs
without a new login, in both directions. Code: `internal/ftrelay`,
`translate.planFT`, `cmd/uow/ft.go`.

### Why it does not work by itself

To roam fast, the AP a client moves to needs a key (PMK-R1) from the AP of
the client's last full login (the R0KH). Both vendors run hostapd and fetch
that key with hostapd's RRB-OUI frames (EtherType 0x88b7, OUI 00:13:74,
subtype 0x0001), encrypted with a key all APs of the WLAN share. Three
things differ:

- **The frame.** UniFi's hostapd sends from the AP's Ethernet address, not
  from the BSSID, and carries both BSSIDs after the frame type. Each side
  drops the other's frames as too short:

  ```
  upstream: 00 13 74 00 01 | type | auth_len | auth TLVs | encrypted
  UniFi:    00 13 74 00 01 | type | src BSSID | dst BSSID | auth_len | auth TLVs | encrypted
  ```

- **The mobility domain.** UniFi firmware uses the first two bytes of
  SHA-1("salt" + the SSID padded with zeros to 32 bytes). OpenWrt uses the start
  of MD5(SSID). A client only tries a fast roam inside one domain.
- **The key.** The controller makes one per WLAN and sends it as
  `aaa.N.iapp_key`. OpenWrt derives its own from the password.

The frame difference was found and documented by
[rrb-unifi](https://github.com/d-malinowski/unifi-openwrt-roaming). The
layouts were checked here against frames of a UniFi Express 7.

### Settings

For a WLAN with `aaa.N.ft.status=enabled` and an `iapp_key`, when the relay
can run:

| UCI option | Value |
|---|---|
| `mobility_domain` | UniFi's, from the SSID |
| `ft_psk_generate_local` | `0`: Keys are fetched, not computed from the password (UniFi APs never compute them) |
| `pmk_r1_push` | `1` |
| `r0kh`, `r1kh` | The two wildcard entries with the controller's key, as UniFi firmware writes them. hostapd learns each UniFi BSS from the first exchange |

**Mixed sites.** A UniFi AP may offer FT-SAE but omit FT-PSK on the same
WLAN. A client that alternates between FT and a regular login may then
try to reuse stale keys. For these sites, specify the peer's key types
in `roaming_peers.json` as described above. A peer that lists a base key
type without its FT variant rules out that variant on this WLAN. This
also applies to Enterprise, for example `WPA-EAP` without `FT-EAP`.
The old scan-derived `ft_peers.json` is ignored.
An upgrade may therefore restore controller-requested FT key types.

`nasid` stays OpenWrt's default, the BSSID without colons, which is what
UniFi APs use too. Without the relay, or with Fast Roaming off, these
options are deleted again and OpenWrt's defaults apply: The AP is then in a
mobility domain of its own, and clients do a normal login when they move
between it and a UniFi AP.

### The relay

hostapd keeps its normal interface for these frames, the bridge of the
WLAN's network (`ft_iface`, OpenWrt's default).

- **Out:** A raw socket on the bridge sees hostapd's frames as they leave.
  The relay sends each again in UniFi's layout, from the bridge's own
  address, to everyone. The destination BSSID inside the UniFi payload
  selects the intended AP. The relay does not learn Ethernet destinations
  from unauthenticated key-exchange frames. The originals leave too. UniFi
  APs drop them.
- **In:** A frame in UniFi's layout is rebuilt in upstream's, with the two
  BSSIDs as its Ethernet addresses, and written into one end of a veth pair
  whose other end is a port of the bridge. It arrives at the bridge like a
  frame from the network, addressed to the BSSID, and goes up to hostapd's
  socket. A broadcast becomes one copy per BSS of that bridge. The bridge
  floods nothing into that port.

The pair (`uowft0`/`uowfp0`, one per bridge) is made by the daemon at run
time with netlink and removed when it stops. When `ft_iface` is a bridge
VLAN subinterface (such as `br-lan.1` under `vlan_filtering=1`), the veth
port attaches to the parent bridge with that VLAN marked PVID + untagged
while the tap socket stays on `br-lan.1`. Every 15 seconds the daemon reads
hostapd's running configuration again and repairs the port if a network
reload took it out of the bridge or recreated the VLAN subinterface.
Translating needs no key.

**Why this layout.** The other way to do it is to point hostapd at a veth
of its own (`ft_iface` in the Wi-Fi configuration) and relay between that
and the LAN. Then the Wi-Fi configuration depends on an interface that only
exists while extra packages are installed: After a firmware upgrade that
drops them, hostapd cannot start the BSS, and the AP has no Wi-Fi until
someone repairs it over a cable. Here nothing in `/etc/config` names
anything the relay makes. Without the daemon or without `kmod-veth` the
Wi-Fi starts as on any OpenWrt AP. Only the key exchange with UniFi APs
stops, and the next plan takes the UniFi settings out again.

A loopback interface as `ft_iface` needs no kernel module at all, but
hostapd then hears its own frames and can learn a peer at its own address.

### Roam announcements

A client says nothing to the AP it leaves. UniFi APs therefore broadcast
"this client is mine now" at every association (EtherType 0x890d to
01:80:c2:00:00:1c), and the AP that had it drops it at once:

```
01 f0 1a 00 | sender BSSID (6) | wlan id (2) | AES key wrap (32) | 20 zero bytes
wrapped:      time in seconds (LE32) | client MAC (6) | 14 zero bytes
```

The wlan id is the mobility domain, the key (RFC 3394 key wrap) the WLAN's
`iapp_key`. The daemon listens for `AP-STA-CONNECTED` and
`AP-STA-DISCONNECTED` directly on each served BSS's hostapd control socket.
It checks the socket and directory ownership and uses a connected Unix
datagram socket for each subscription. OpenWrt can renumber a BSS without
renaming its control socket or changing the address on the air. The relay
matches the live interface address against the BSSID from `GET_CONFIG`
on the socket before subscribing and keeps the current interface name for
station events. After subscribing it lists the clients that are already on
the BSS (`STA-FIRST`, `STA-NEXT`) with their join time (`connected_time`)
and records them. After a reload of its own the daemon subscribes when the
Wi-Fi is up again, 20 seconds later or more. Clients that came back before
that are known here but were not announced, so the AP they left may keep a
stale entry until its own timers remove it.
System log messages cannot trigger
announcements. The relay tracks up to 2,048 associations and clears the
BSS's entries on teardown. When hostapd replaces its control socket or
the WLAN key changes, the next sync opens a fresh subscription. If
several keys share a mobility domain, the relay tries each distinct key
on that bridge at most once. A roam only removes an association on the
same bridge, mobility domain and key if the wrapped timestamp is strictly
newer than the local join. Announcements have one-second resolution.
An ambiguous same-second move, a timestamp more than 30 seconds ahead or a
message more than 60 seconds old leaves cleanup to hostapd. The 30 seconds
are what the daemon tolerates between the AP's clock and the controller's
(see the time row in [Mapping](#mapping)). Keep AP clocks synchronized.
The announcement that last dropped a client cannot drop it again, so a copy
of one stamped ahead does no harm to a client that came back.
The sender field alone cannot establish the order of two associations.

### Tested

OpenWrt 25.12.6 (TP-Link OnHub) and a UniFi Express 7, WPA2/WPA3 WLAN:

- 178 ordered roams of a WPA3 test client across the four radios, first
  login on either AP: All fast. Typically 120 to 150 ms, at most 240 ms;
  470 ms for the first roam after a Wi-Fi restart of the OpenWrt AP.
- With replies sent as broadcast, 32 of 32 roams were fast against a UniFi
  Express 7 (a Linux test client, FT-SAE).
- A walk with a WPA3 laptop, both ways: Fast. One lost ping (0.2 s) one
  way; 2.2 s the other, spent before the roam, while the client held on to
  a weak 6 GHz signal.
- With the daemon stopped, roams went on with the keys both sides had.

### Not built, not tested

- FT over the DS (`ft_over_ds` stays 0, the UniFi default).
- Several OpenWrt APs with the relay, more than one UniFi AP, WLANs on a
  VLAN bridge (built: One pair per bridge; not tested).
- Phones.

Switch: `option ft_relay '0'` in `/etc/config/unifi-openwrt`.
`option ft_verbose '1'` logs every relayed frame. It also reports unrecognised
RRB layouts, rate limited per bridge and direction. Other protocols
using EtherType 0x88b7 do not count as RRB.

### WPA2 private pre-shared keys

A controller may send an ordinary wpa.psk alongside an enabled
aaa.N.wpa.psk_file even when vlan.status is disabled. The ordinary key
must never become a fallback. With dynamic_vlan=1 each numbered psk
creates a wifi-station scoped to the BSS. A key without vlanid uses the native network
only when the WLAN itself is untagged. On a tagged WLAN that combination
leaves the WLAN off because the intended network is unclear. Guest PPSK
WLANs stay off because guest rules cover only the parent interface.
Legacy shell scripts (23.05) that require an explicit PSK file before
setting the default path also leave PPSK WLANs off.

Tagged keys require AP/VLAN in the output of `iw phy` for that radio.
If the radio does not list it, the affected WLAN stays off. If the radios
cannot be read at that moment, the check is skipped. A configured
rate limit leaves the WLAN on with a warning that clients on tagged keys
are outside the limit.

Each distinct tagged ID (2 through 4094) also creates a
wifi-vlan linked to the existing uow VLAN bridge planner. OpenWrt
generates the per-BSS key files. Keys are stored in wireless UCI like
ordinary passphrases. Protect configuration backups accordingly.

The uowppsk_ section prefix is reserved for generated entries. A change
to these entries reloads Wi-Fi through the normal apply and rollback path.
Malformed records, duplicate keys, unsupported security modes and keys
with surrounding whitespace, single quotes or backslashes leave the
affected BSS disabled. Only use this with netifd and hostapd builds that
support per-station keys and AP/VLAN interfaces. Check client DHCP leases
on each network after applying. The AP health check cannot verify VLAN
isolation.
