# unifi-openwrt: OpenWrt access points as UniFi access points

Keep your old **OpenWrt** access point useful in a **UniFi** network, long after its maker stopped
supporting it. A small daemon on the AP speaks the UniFi inform protocol, so a UniFi controller adopts
the AP as a UniFi model of your choice (default: UAP-AC-Pro, `U7PG2`), pushes its settings to it, and
shows its clients, radios and stats like those of its own APs: One network, one place to manage it.

<p align="center">
  <img src="docs/images/unifi-topology.gif" alt="An OpenWrt access point in the UniFi topology view, shown as a UniFi AP" width="329">
</p>

If you like this or find it useful, support the project by buying me a coffee.

<a href="https://www.buymeacoffee.com/antoniocosta" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" style="height: 40px !important;width: 140px !important;" ></a>

## Why this repo exists

I own a Google OnHub (TP-Link TGR1900). It is still a capable 3x3 Wi-Fi 5 access point, but Google
ended its support in January 2023: No more updates, no more management through its app, and the
advice to recycle it. OpenWrt brings the software back up to date. My home network, though, is
UniFi, and a UniFi controller only manages Ubiquiti's own access points, so the OnHub would have
stayed a second network with its own settings, its own clients and no roaming between the two. I
don't accept that working hardware should become e-waste, or a second-class citizen in a network,
because its maker moved on.

So this repo does two things:

- **It brings OpenWrt access points into UniFi.** The AP is adopted, configured and monitored from
  the same controller as the Ubiquiti APs: Wi-Fi settings, clients, stats, roaming hints, guest
  portal, VLANs, even meshing when its cable is out. Whatever the hardware can't do is clamped and
  logged, and every change rolls back by itself if the Wi-Fi doesn't come up or the controller is lost.
- **It documents.** How the protocol, the settings and the stats work is written up in
  [docs/internals.md](docs/internals.md), so it can be checked, ported to other devices, or carried
  on by anyone.

> **Tested on the devices** listed under
> [Tested devices](#tested-devices). Other OpenWrt devices, other UniFi
> models and other controller versions are **best effort**: They will very
> likely work, they just have not been tried yet. Reports are welcome.

**It never applies Ubiquiti firmware.** Upgrade requests from the controller
are answered and ignored. Ubiquiti firmware would brick a non-Ubiquiti
device.

## Setup: Point it at your AP, pick a model, click Adopt

1. **Install the package** (OpenWrt 25.12+) from the signed feed. On the AP:

   ```sh
   wget -O /etc/apk/keys/unifi-openwrt.pem https://antoniocosta.github.io/unifi-openwrt/keys/unifi-openwrt.pem
   echo "https://antoniocosta.github.io/unifi-openwrt/$(cat /etc/apk/arch)/packages.adb" > /etc/apk/repositories.d/unifi-openwrt.list
   apk update
   apk add unifi-openwrt
   ```

   Then go to step 3. To upgrade later: `apk update`, then
   `apk upgrade unifi-openwrt`.
   The package does not swap a basic `wpad` for the full one: It prints the
   command if you have the basic one.

   **Or** install a package file: Build it with `tools/build.sh`
   and `tools/mkapk.sh` (see [docs/packaging.md](docs/packaging.md)), copy
   the `.apk` for your AP's architecture (`cat /etc/apk/arch`) to the AP and run
   `apk add --allow-untrusted ./unifi-openwrt_*.apk`. Then go to step 3.
   apk pins a package installed from a file. The first upgrade from the feed is
   `apk update`, then `apk add --upgrade unifi-openwrt`.

   **Or** run `tools/build.sh` and copy `dist/openwrt/` (with `bin/`, `files/` and `install.sh`) to the
   AP, for example to `/tmp/uow`, and use the installer (older OpenWrt with
   opkg works too).
2. **Install** with the installer (skip this with the package):

   ```sh
   cd /tmp/uow && sh install.sh
   ```

   The installer checks free flash, replaces a basic `wpad` with the full
   one from the package feed (and restores it on failure), adds `hostapd-utils`,
   `kmod-nft-bridge`, `kmod-veth`, `usteer` and `alsa-utils` (see
   [Requirements](#requirements)), installs `/usr/bin/uow`,
   `/etc/init.d/unifi-openwrt`, `/etc/init.d/unifi-openwrt-early` and
   `/etc/config/unifi-openwrt` (an existing config is kept), and prints the closest UniFi models.
3. **Pick a model.** `uow -models` lists all of them. `uow -ap local
   -suggest` ranks them for this AP (same bands, then Wi-Fi generation, then
   streams). `U7PG2` is the only one with measured capability data.
4. **Configure** `/etc/config/unifi-openwrt`:

   ```sh
   uci set unifi-openwrt.main.model='U7PG2'
   uci set unifi-openwrt.main.inform_url='http://<controller IP>:8080/inform'
   uci set unifi-openwrt.main.apply='0'     # log-only at first (see Safety)
   uci set unifi-openwrt.main.enabled='1'
   uci commit unifi-openwrt
   /etc/init.d/unifi-openwrt enable
   /etc/init.d/unifi-openwrt start
   ```

   Put an IP address into the inform URL: A host name only works if the AP
   can resolve it.

   Don't know the controller's address? Let the AP announce itself:

   ```sh
   uci set unifi-openwrt.main.discovery='1'
   uci commit unifi-openwrt
   /etc/init.d/unifi-openwrt restart
   ```

   The UniFi then lists the AP as pending for 15 minutes, and on Adopt it
   tells the AP where the controller is. In that time any host in the AP's own subnet
   can adopt it, so set `discovery_from` to the controller's address where
   the LAN is shared with others.

   Other options in the file: `hostname`, `profile_caps`,
   `locate_beep`, `mesh_uplink`,
   `ssh_port` (adoption SSH responder, default 2222), `hw_caps`,
   `inform_every`, `led_idle`, `force_11k` (802.11k on for every WLAN, see
   [What works](#what-works)), `uplink_port` (the port that is always the
   uplink, e.g. `wan`; VLANs are tagged on it too), `console` (one more address that may adopt over SSH;
   the controller in the inform URL always may), `discovery` and
   `discovery_from` (the AP announces itself, see [What works](#what-works)), `ft_relay` (fast roaming
   with UniFi APs, on by default), `ft_verbose`, `wlan_ids` (the WLAN ID to
   report for an SSID that is disabled in UniFi, see
   [the internals](docs/internals.md#vaps-and-clients-vap_table)) and
   `experience_checks` (DHCP, ARP, DNS and pings count in the Wi-Fi
   experience, see [What works](#what-works)).
5. **Adopt.** The AP shows up in the UniFi as pending adoption, with the
   chosen model's name. Click Adopt.
6. **Watch the log:** `logread -e uow`. It shows the adoption, every plan of
   changes, what was applied, clamped or skipped, and each rollback.
   When the plans look right, set `apply '1'` and restart the service.
   `uow -plan` prints the current plan again (see
   [Check your setup](#check-your-setup)).

To stop managing the AP: Remove it in the UniFi (the daemon goes back to
pending, and OpenWrt and its Wi-Fi are not reset), then
`/etc/init.d/unifi-openwrt disable; /etc/init.d/unifi-openwrt stop`.

To adopt the AP into another controller, remove it in its old one first. If
the old controller is gone:
`/etc/init.d/unifi-openwrt stop; rm /etc/unifi-openwrt/state/state.json; /etc/init.d/unifi-openwrt start`.
The AP is then pending again. An adopted AP takes a new key over SSH only
with the site's device login.

### Check your setup

If the AP does not show up, does not adopt or lacks a feature, run this on
the AP:

```sh
uow -doctor
```

It prints one line per check: The service and its config, the running daemon
and whether it was started with the present `model` and `apply`,
the adoption state, a TCP connection to the controller, `br-lan` and the
gateway, the radios, hostapd and the packages. `WARN` and `FAIL` lines end
with a fix. `INFO` lines need none. The exit code is 0 when no check failed.
`uow -doctor -anon` replaces MAC and IPv4 addresses and the controller's name,
for a bug report. The options come from `/etc/config/unifi-openwrt`: Flags
like `-state` or `-model` are refused.

```sh
uow -plan
```

prints what the settings the controller last sent would change in OpenWrt's
config. It needs an AP that has been adopted once, and prints no plan when the
saved settings are empty or incomplete.

Both only read. They change nothing on the AP, send no inform and can run
next to the daemon. Tested on the OnHub (OpenWrt 25.12.6) and in virtual
machines (OpenWrt 25.12.6, 24.10.8 and 23.05.6).

## Tested devices

Running it on another device? It gets a row here. [CONTRIBUTING.md](CONTRIBUTING.md#reporting-a-device)
has the row to copy and what each cell needs.

| Device | Hardware | OpenWrt | Adopted as | UniFi | Tested |
|---|---|---|---|---|---|
| [Google OnHub (TP-Link TGR1900)](https://openwrt.org/inbox/toh/google/onhub_tp-link_tgr1900) | Qualcomm IPQ8064, Wi-Fi 5 | 25.12.6, 25.12.7 | UAP-AC-Pro (`U7PG2`) | Network 10.6 on an Express 7 | By [@antoniocosta](https://github.com/antoniocosta): Everything under [What works](#what-works) unless marked otherwise, on 25.12.6. Since the upgrade to 25.12.7 (settings kept, added packages put back): Adoption, both radios, clients, fast roaming relay and the armed mesh uplink checked |
| [Linksys LN1301 (MX4300)](https://openwrt.org/toh/linksys/mx4300) | Qualcomm IPQ8174 (`ath11k`), Wi-Fi 6, one 2.4 GHz and two 5 GHz radios | 25.12.6 | U6-IW | Not reported | By [@dohun0310](https://github.com/dohun0310): Wired, as an AP and small switch. Package install and adoption, all three radios, the 160 MHz option, wired clients on the LAN ports, in-wall port numbering |
| [Linksys E4200 v2](https://openwrt.org/toh/hwdata/linksys/linksys_e4200_v2) | Marvell Kirkwood, 2x 88W8366 (`mwl8k`), Wi-Fi 4 | 23.05.6 | UAP Pro (`U7P`) | Network 11.1.50 on a UCG Ultra | By [@rbferreira](https://github.com/rbferreira): Package install, SSH adoption with the controller on another address, the rollback timer, mesh uplink to a UniFi AP (a U7 Lite), wired uplink and the change between cable and mesh in both directions ([measured](docs/internals.md#the-watcher)) |
| [TP-Link Archer BE800](https://forum.openwrt.org/t/openwrt-for-tp-link-be800/227055) | Qualcomm IPQ9574 (`ath12k`), Wi-Fi 7, one phy for 2.4, 5 and 6 GHz | Snapshot | U7 Pro (`U7PRO`) | Not reported | By [@Kelon5212001](https://github.com/Kelon5212001): Adoption, all three radios, WLANs applied. Tested on 0.2.0 plus the fixes. Confirmation on the merged code is pending. The mesh uplink joins but does not pass traffic (driver limit) |
| [Askey SBE1V1K](https://github.com/openwrt/openwrt/commit/31c49dd07660a8c9a3b8a34f6fb66ec37244c948) | Qualcomm IPQ9570 (`ath12k`), Wi-Fi 7 | Custom snapshot, kernel 6.18.66 | U7 Pro (`U7PRO`) | Network 11.1.61 on a UDM Pro | By [@auzair](https://github.com/auzair): Two units. `owprobe` from this repo reported stations on 5 and 6 GHz and four Ethernet ports. The stock daemon ran for 30 minutes on one unit in log-only mode (`option apply '0'`), on a pairing made with a [modified agent](https://github.com/auzair/unifi-openwrt-sbe1v1k#tested-hardware): Every inform was answered and all clients were counted. Adoption from scratch with the stock daemon is not yet tested |
| [TP-Link Archer C7 v2](https://openwrt.org/toh/tp-link/archer_c7) | Qualcomm Atheros QCA9558, AR8327 switch (`swconfig`), Wi-Fi 5 | 25.12.7 | UniFi HD In-Wall (`UHDIW`) | Network 11.1.65 on UniFi OS Server 6.0.24 | By [@joopmartens](https://github.com/joopmartens): Works with the `mips_24kc` release APK. Not all has been tested, but everything under [What works](#what-works) seems to be working, except switch port VLANs: These cannot be set from UniFi and need to be configured in OpenWrt. Port counters show once the switch's polling interval is set, see [What works](#what-works) |
| [TP-Link Archer C7 v5](https://openwrt.org/toh/tp-link/archer_c7) | Qualcomm Atheros QCA9563, AR8337 switch (`swconfig`), Wi-Fi 5 | 25.12.6 | UniFi HD In-Wall (`UHDIW`) | Network 11.1.61 on a UDM SE (UniFi OS 6.1.7) | By [@mucnet](https://github.com/mucnet): The five Ethernet jacks of the switch with link, speed and counters, the uplink jack, the LLDP neighbour on its jack and a wired client on a trunk port, read with a probe build of this repo. Runs adopted with a fork. Adoption with the stock daemon is not reported |
| [Buffalo WZR-HP-AG300H](https://openwrt.org/toh/buffalo/wzr-hp-ag300h) | Atheros AR7161 (`ath9k`), Wi-Fi 4 | 25.12.5 | UAP Pro (`U7P`) | Not reported | By [@No0ne](https://github.com/No0ne): Package install (`mips_24kc`) and the inform connection to a controller that is reachable over IPv6 only, by a name with no IPv4 address. Run in log-only mode (`apply '0'`) |
| [Linksys Velop WHW01](https://openwrt.org/toh/linksys/whw01_v1) | Qualcomm IPQ4019 (`ath10k`), Wi-Fi 5 | 25.12.5 | UAP-AC-HD (`U7HD`) | Network 11.1.61 on UniFi OS Server (Docker) | By [@D-Pyro](https://github.com/D-Pyro): Two units. Package built from source, upgrade with the adoption and config kept, SNMP v1/v2c with the UniFi's community |
| [D-Link DIR-878 A1](https://openwrt.org/toh/d-link/dir-878_a1) | MediaTek MT7621, Wi-Fi 5 | 25.12.6 | UAP-AC-Pro (`U7PG2`) | Network 10.6.109 | By [@Lukas-Heiligenbrunner](https://github.com/Lukas-Heiligenbrunner): SSH adoption after the inform address changed, and "Override inform host" set to a name; the neighbour list next to two UAP-AC-Pros and a U7 Lite |
| [Google Wifi (Gale / Breeze GJ2CQ)](https://openwrt.org/toh/google/wifi) | Qualcomm IPQ4019 (`ath10k`), Wi-Fi 5 | 25.12.6 | UAP-AC-Pro (`U7PG2`), UAP-AC-IW (`U7IW`) | Network 11.0.99 on a UCG-Fiber | By [@girthub](https://github.com/girthub): Package install, adoption, automatic rollback, 2.4/5 GHz WLANs across tagged VLANs (20/30), LLDP uplink, 802.11k neighbour lists, client roaming with a U7 Pro, DFS and automatic channels with four WLANs on a radio, per-port switch VLANs (access, hybrid, quarantine, port disable, 802.11r FT relay on `br-lan.1`) |
| [Cisco Meraki MR42](https://openwrt.org/toh/meraki/mr42) | Qualcomm IPQ8068, QCA9992 and QCA9889 (`ath10k`), Wi-Fi 5 | Snapshot | UAP-AC-Pro (`U7PG2`) | Network 11.0.104 on a UDR7 (UniFi OS 6.0.19) | By [@luciust](https://github.com/luciust): Adoption, three WLANs on 2.4 and 5 GHz, client roaming. VLANs not yet tested |
| [Cisco Meraki MR52](https://openwrt.org/toh/meraki/mr52) | Qualcomm IPQ8068, QCA9984 (`ath10k`), Wi-Fi 5 | 25.12.6 | UAP-AC-HD (`U7HD`) | Not reported | By [@Firefishy](https://github.com/Firefishy): Wired. Adoption, and both Ethernet ports reported with link speed. The controller still showed "Poor Ethernet Link Speed" (open) |
| [TP-Link Deco M5](https://forum.openwrt.org/t/ipq4019-adding-support-for-tp-link-deco-m5/85061) | Qualcomm IPQ4019 (`ath10k`), Wi-Fi 5 | Snapshot | UAP-AC-HD (`U7HD`) | Network 10.6.109 on UniFi OS Server 5.1.42 | By [@krystofkrticka](https://github.com/krystofkrticka): Package install, adoption, a WLAN on the default network on 2.4 and 5 GHz, with the cable in the LAN port, client roaming. VLANs not yet tested |
| [Linksys MX8500](https://openwrt.org/toh/linksys/mx8500) | Qualcomm IPQ8072A (`ath11k`), Wi-Fi 6E | 25.12.7 | U6 Enterprise (`U6ENT`) | Network 11.1.61 on a UDM Pro | By [@Darkwiiyou](https://github.com/Darkwiiyou): Several units adopted on 0.4.0. 6 GHz became configurable in UniFi with the Wi-Fi 6E fix, tested on one unit in log-only mode. Private pre-shared keys with VLANs need a patched `ath11k` driver there |
| [ELECOM WAB-I1750-PS](https://openwrt.org/toh/hwdata/elecom/elecom_wab-i1750-ps) | Qualcomm Atheros QCA9558 (`ath9k`), Wi-Fi 5 | 24.10.8 | UAP-AC-Pro (`U7PG2`) | Network 11.1.61 on a UDM SE (UniFi OS 6.0.19) | By [@bi119aTe5hXk](https://github.com/bi119aTe5hXk): Wired adoption, WPA2 private pre-shared keys on 2.4 GHz with one key on the default network and one on a VLAN, clients counted in UniFi. A custom image with `uow` built in, for the 16 MB flash |
| [Cudy WR3000 v1](https://openwrt.org/toh/cudy/wr3000_v1) | MediaTek MT7981BA (`mt76`), Wi-Fi 6 | 25.12.7 | U6 In-Wall (`U6IW`) | Network 11.1.65 on a UCG Ultra | By [@EzWiz21](https://github.com/EzWiz21): Wired. Adoption, two WLANs on a tagged VLAN on both radios (160 MHz on 5 GHz), the port list with link state, wired and wireless clients listed under the AP. Did not work in this test: Port off, native VLAN, link speed, rates of wired clients. Open fault: With `uplink_port` set and the cable in that port, wired clients on the other ports do not reach the gateway ([#57](https://github.com/antoniocosta/unifi-openwrt/issues/57)). Works with your own `bridge-vlan` sections on `br-lan` (VLAN 1 untagged on all ports, the WLAN's VLAN tagged on the uplink). Not tried: Guest portal, mesh |

## What works

<img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works &nbsp; <img src="docs/images/partial.svg" alt="△" width="16" height="16"> Partial, limited or not tested live &nbsp; <img src="docs/images/no.svg" alt="✕" width="16" height="16"> Not built

Tested live on the OnHub unless marked otherwise (see [Tested devices](#tested-devices)).

| UniFi feature | Status |
|---|---|
| Adoption, Remove, adopt again | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works (SSH and inform-reply adoption) |
| Firmware update | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works as intended: Never applied. Nothing is downloaded. The offered version is reported so the controller stops asking (never offered in testing) |
| Clients as wireless clients of the AP, with signal, rates, channel width, spatial streams, transmit power and retries | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works |
| Radio and VAP stats, channel use, interference, history graphs, CPU and memory | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works. On `mwl8k` radios (Marvell 88W8366) channel use does not update: The driver only gives one sample from the last channel change. Reported by [@rbferreira](https://github.com/rbferreira) |
| Live updates (1 s informs while the panel is open) | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works |
| Wi-Fi experience (satisfaction) | <img src="docs/images/partial.svg" alt="△" width="16" height="16"> Partial: PHY rate and disconnects as firmware 6.8.2 computes them, except that a client moving to another AP or band is no disconnect. Retries are scored with the formula the firmware has for other chip types (by our reading of the firmware, an AC Pro does not score them). Each client is sent with the reason and the anomalies behind its score, each WLAN with its count per anomaly. With `option experience_checks '1'` (off by default) the daemon also listens to the clients' DHCP, ARP, DNS and ping frames and scores whether and how fast they are answered, not yet tested on an AP. TCP latency and drops are not built ([details](docs/internals.md#unifi-ap-satisfaction--wifi-experience-score-how-it-is-computed)) |
| Ethernet ports in the device panel | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works (Port Manager; an AC Pro has no port squares) |
| Wired clients on the AP's LAN ports | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works; tested by [@dohun0310](https://github.com/dohun0310) on the Linksys LN1301, not on the OnHub; in-wall models only (U6-IW and the others with the `ACCESS_POINT_SWITCH` feature). On a `swconfig` switch each jack is reported with its link, speed, counters and clients, by [@mucnet](https://github.com/mucnet) on a TP-Link Archer C7 v5. Where OpenWrt leaves the switch's counters off (the Archer C7 v2), set its polling interval and reboot: `uci set network.@switch[0].ar8xxx_mib_poll_interval='500'; uci commit network`, confirmed by [@joopmartens](https://github.com/joopmartens). Traffic per wired client is not reported |
| Radios: Channel, width, transmit power, country | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works. Power as Auto, High or Custom. Medium and Low are the maximum minus 6 and 12 dB (Ubiquiti does not publish its values). By [@Lukas-Heiligenbrunner](https://github.com/Lukas-Heiligenbrunner). Medium and Low were not tested on the OnHub. On Auto, 2.4 GHz is kept to channels 1, 6 and 11, and a radio that hostapd leaves without a channel gets one from the daemon. An AP with a 6 GHz radio reports Wi-Fi 6E support, so UniFi offers the 6 GHz settings, by [@Darkwiiyou](https://github.com/Darkwiiyou) |
| Indoor / Outdoor | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works (Country IE environment) |
| Minimum RSSI, load balancing (max clients) | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works |
| WLANs: SSID, password, WPA2, WPA3, WPA2/WPA3, PMF, hidden, client isolation, U-APSD, DTIM | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works (WPA3-only untested live) |
| WPA2 private pre-shared keys (PPSK), with a VLAN per key | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works on OpenWrt 24.10 and later, on radios whose driver supports AP/VLAN interfaces. Left off on a guest WLAN and on a WLAN with its own VLAN. Fast roaming with a private key was tested between this AP and a UniFi Express 7 on WPA2 with 802.11r: 32 of 32 roams were fast. Not tested: Fast roaming with a key that has its own VLAN. By [@bi119aTe5hXk](https://github.com/bi119aTe5hXk) |
| WPA2-Enterprise, WPA3-Enterprise, WPA2/WPA3-Enterprise (RADIUS) | <img src="docs/images/partial.svg" alt="△" width="16" height="16"> Experimental. Needs the full `wpad` or `hostapd`. Optional `iw-full` lets the daemon check radio ciphers. Tested on OpenWrt 25.12.7 with a UDM SE. Per-client VLANs use [existing WLAN or PPSK VLANs](docs/internals.md#enterprise-wlans). FT-EAP is off unless `ft_eap` is set, and needs the relay. With dynamic VLANs it also needs an explicit SSID (experimental). Upgrading with apply enabled can bring a previously skipped WLAN on air. |
| Enhanced Open (OWE), WEP | <img src="docs/images/no.svg" alt="✕" width="16" height="16"> Not built: Such a WLAN is left off, never opened with other security |
| MAC filter (allow / deny) | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works |
| 802.11k, 802.11v | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works. Needs the full `wpad`. The controller has no switch for 802.11k and leaves it off: Set `option force_11k '1'` in `/etc/config/unifi-openwrt` to turn it on for every WLAN. The neighbour list includes local radios and [explicitly configured peers](docs/internals.md#80211k-neighbour-list) |
| 802.11r (fast transition) | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works, also between this AP and genuine UniFi APs, in both directions: The daemon relays the key exchange between the two and speaks UniFi's roam announcements. Tested with a WPA3 client against a UniFi Express 7 (120 to 150 ms per roam). The Wi-Fi configuration stays stock, so the Wi-Fi also starts without the daemon. Mixed sites can specify peer capabilities in `roaming_peers.json`. Details are in the [internals](docs/internals.md#80211r-fast-roaming-with-unifi-aps) |
| Band steering | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works (usteer, local mode) |
| Roaming Assistant | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works: 802.11v BSS transition requests to weak clients that support them, never a disconnect. Needs the full `wpad`. Tested: The request goes out after 30 s below the threshold, and a Pixel 10 accepted it with the right target. Not seen: A move caused by the request alone |
| Minimum data rates | <img src="docs/images/partial.svg" alt="△" width="16" height="16"> Clamped: Applied per radio, only when every WLAN on that radio asks for it. A 2.4 GHz radio with a WLAN on the default rates keeps the 802.11b rates, as a UniFi AP does |
| WLAN schedules | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works (enforced on the AP) |
| Rate limits (user groups) | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works (tc shaping; nftables policing without tc) |
| Guest WLAN: Isolation, guest DNS | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works |
| Guest portal (hotspot) | <img src="docs/images/partial.svg" alt="△" width="16" height="16"> Requires the daemon on the AP and Linux socket filtering. Only intercepted IPv4 callbacks reach the listener. Reserve packet mark `0x10000001` for this path. Not supported on a guest VLAN yet: While the portal is on, guest WLANs on a VLAN are cut off. |
| VLANs (WLAN on a tagged network) | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works. The tags go on the first port of `br-lan`, or on `uplink_port` when it is set |
| Port settings of an in-wall model (a VLAN per Ethernet port, port off) | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works on DSA ports in `br-lan`, with bridge VLAN filtering. Not on a `swconfig` switch, whose jacks are reported only. The uplink port is never changed. Set `uplink_port` on an AP without a `wan` port, so the port numbers do not follow the cable |
| Block, Unblock, Reconnect | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works (immediate with `hostapd-utils`) |
| Locate, LED on/off, Restart | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works. Locate beeps on APs with a speaker |
| LED colour and brightness | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works on APs with LEDs that can show it (tested on an RGB LED ring). The UniFi only offers it when the AP claims the ability: Set `hw_caps` (the AC Pro itself has none). With `led_idle 'rainbow'` the colour shows only until the rainbow takes over |
| Disable device | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works |
| IP settings (DHCP / static) | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works. A static address other than the current one is refused |
| Device SSH authentication | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works (extra login, root untouched) |
| NTP server, timezone | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works. The AP's clock is also compared with the controller's and repaired when it is off |
| Remote syslog, including UniFi's encrypted syslog | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works |
| SNMP v1/v2c | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works. Requires an explicit version and community. Tested by [@D-Pyro](https://github.com/D-Pyro) on a Linksys Velop WHW01. OpenWrt's own `snmpd` service is switched off, because it would answer in its place. SNMPv3 not built (OpenWrt's snmpd is built without SSL) |
| RF scan, neighbour scan, rogue AP list | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works (a spare radio is used when there is one) |
| Mesh: Wireless uplink when the cable is out or leads nowhere | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works. A device plugged into a meshing AP has no network (on a bridge that filters VLANs it ends the mesh uplink instead). On `mwl8k` radios (Marvell 88W8366) the uplink passes traffic only while the 5 GHz radio also carries a WLAN. On `ath12k` (reported on a TP-Link Archer BE800, OpenWrt snapshot) the uplink joins but almost no data gets through |
| Mesh Parent (choose the uplink AP) | <img src="docs/images/partial.svg" alt="△" width="16" height="16"> Built, **untested live**: Network 10.6 showed no parent chooser for the AP on a site with one other AP, so the setting could not be sent. The parent the AP meshes to, its signal and its rates show as always |
| Serving mesh children, VLANs over mesh | <img src="docs/images/no.svg" alt="✕" width="16" height="16"> Not built |
| Debug terminal | <img src="docs/images/no.svg" alt="✕" width="16" height="16"> Not built, on purpose: It would be a root shell on the AP, opened through a third party's relay servers. OpenWrt has SSH and LuCI. The UniFi's window stays on "Connecting" until you close it |
| Support file | <img src="docs/images/no.svg" alt="✕" width="16" height="16"> Not built, on purpose: The bundle is meant for Ubiquiti's support, which does not cover this AP. For a report to this project use `uow -dump`. The UniFi shows "Generating" for three minutes and then gives up (refresh the page) |
| LLDP neighbours (what is on the other end of each cable) | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works with the optional `lldpd` package, which also announces the AP to the switch: The controller then takes the AP's uplink from LLDP. lldpd must listen on the Ethernet ports themselves: `uci add_list lldpd.config.interface=lan1` (your port names), `uci commit lldpd`, `/etc/init.d/lldpd restart` |
| Discovery broadcast (the AP showing up by itself, before it has the controller's address) | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works when switched on with `discovery '1'`; off by default. The AP announces itself for 15 minutes while it is not adopted, and in that time any host of its own subnet can adopt it, as with a factory new UniFi AP (`discovery_from` narrows that to the addresses or networks it lists). Found and specified by [@ricardopadilha](https://github.com/ricardopadilha) ([#33](https://github.com/antoniocosta/unifi-openwrt/issues/33)). Tested with a stand-in device up to the controller's adoption login (Network 10.6), not yet with a real AP adopted from scratch |
| DFS radar events | <img src="docs/images/yes.svg" alt="✓" width="16" height="16"> Works. When hostapd detects radar, the AP sends the event a UniFi AP sends, and the system log shows "DFS Radar Detected" with the channel that had the radar. The channel the radio is on afterwards shows as always. Tested with a simulated radar hit on `ath10k`. Needs the daemon on the AP |

Technical notes for contributors are in [docs/](docs/):
[docs/internals.md](docs/internals.md): Protocol, config translation, stats,
the satisfaction formula, models and profiles, LED, mesh, VLANs, guest
portal, RF scan and fast roaming with UniFi APs.

## How it is tested

In three ways, from fast to real:

- **Unit tests** (`go test ./...`): The protocol, the settings translation
  and readings of real devices kept as test data. A dump of your device
  (`uow -dump`, see [Contributing](#contributing)) adds it to them.
- **Virtual machines** (last run for v0.2.2). The daemon runs on OpenWrt x86/64
  with two simulated radios (`mac80211_hwsim`) against a real, self-hosted
  UniFi Network controller, on a network that exists only between the two
  virtual machines. On each OpenWrt version it is installed (the released
  `.apk`, or `install.sh` where the package manager is `opkg`), adopted,
  upgraded while adopted, given a WLAN that must come up on both radios,
  forgotten and adopted again, cut off from the controller on purpose to
  see the rollback, and removed.
- **Real hardware**: The devices under [Tested devices](#tested-devices).

| OpenWrt | UniFi Network 10.6.109 | UniFi Network 10.0.160 |
|---|---|---|
| 25.12.6 | Passes | Passes |
| 24.10.8 | Passes | Not run |
| 23.05.6 | Passes | Not run |
| Snapshot | Passes | Not run |

What this does not show: A simulated radio behaves like one well-behaved
driver, so what a real Wi-Fi driver cannot do (see the mesh notes above)
and how a real radio performs only show on hardware. The runs are started
by hand before a release, not on every commit, and their set-up is not
part of this repository.

## Requirements

- OpenWrt with `apk` or `opkg` (tested: 25.12, 24.10 and 23.05). The daemon is a static Go
  binary of 10 to 11 MB: APs with 16 MB of flash usually do not have room.
  It uses 12 to 15 MB of RAM, measured on an AP with two radios. 128 MB of
  RAM is enough. 64 MB is untested and likely too little next to the Wi-Fi
  drivers and the full `wpad`.
- **The Wi-Fi radios switched on in OpenWrt.** Up to OpenWrt 24.10 a fresh
  install has them off (`uci set wireless.radio0.disabled=0`, the same for
  the other radios, then `uci commit wireless; wifi`). A radio that is
  switched off is left alone and not shown in the UniFi, which is also the
  way to keep a radio out of it. The daemon's log says so at start.
- **The controller reachable from the AP.** Over IPv4, or over IPv6 when
  the controller has no IPv4 address. A link-local IPv6 address needs its
  interface: `http://[fe80::1%25br-lan]:8080/inform`.
- **The network cable in a port of `br-lan`.** The daemon leaves the wired
  ports as they are. On a router whose `wan` port is outside `br-lan`
  (OpenWrt's default), use a LAN port, or add `wan` to `br-lan` and delete
  the `wan` and `wan6` interfaces. Otherwise Wi-Fi clients get no address.
- **Full wpad** (`wpad-mbedtls`, `wpad-wolfssl` or `wpad-openssl`) instead of
  `wpad-basic-*`: Needed for 802.11k/v and the runtime deny
  list. Swap it over a cable with the command that `uow -doctor` prints (the
  installer does this for you). It puts the basic one back when the full one
  cannot be installed, and starts the `wpad` service again. With less than
  3072 kB of free flash space the swap does not start.
- `hostapd-utils` (immediate block/unblock), `kmod-nft-bridge` (guest
  isolation with bridge connection tracking), `kmod-veth` (fast roaming
  with UniFi APs). Prefer a separate guest VLAN, unless you use the
  guest portal: It works on the shared LAN only. On the shared LAN
  guests must get their address by DHCP. They stay cut off when `br-lan`
  has no address in the gateway's subnet (management on another interface,
  on a `br-lan.<vid>` other than 1, or over IPv6 only), and the log says
  `GUEST: Guests on the shared LAN are cut off: The gateway of br-lan is not
  known`. See [guest filtering](docs/internals.md#isolation) for the
  requirements.
- Optional: `usteer` (band steering), `tc-tiny`, `kmod-sched-core`,
  `kmod-sched`, `kmod-ifb` (rate-limit shaping), `snmpd` (SNMP: After
  installing it run `/etc/init.d/unifi-openwrt reload`. The daemon runs it
  with the UniFi's settings and switches OpenWrt's own `snmpd` service off),
  `alsa-utils` (Locate beep), `lldpd` (LLDP neighbours).
- A UniFi controller on the same network that the AP can reach on port
  8080, and that can reach the AP's adoption SSH port (default 2222).

## Safety design

- **Log-only mode**: With `apply '0'` (flag: No `-apply`) the daemon only logs
  the changes it would make. `uow -plan` prints them once.
- **Automatic rollback**: Before each apply the touched UCI packages are
  backed up and an on-AP timer restores them after 5 minutes unless the
  change is confirmed. 20 s after an apply (2 s after MAC list changes made
  in hostapd) the daemon checks that every enabled radio with interfaces is
  up, that each of its WLANs is on the air and that the controller can still
  be reached. If not, it rolls back at once. A WLAN that is still starting
  (channel selection, radar check) gets up to 2.5 minutes more.
- **MAC lists without a Wi-Fi restart**: A plan that changes only MAC filters
  (Lock to AP, MAC filter) is applied in the running hostapd. Only the
  clients it denies are disconnected.
- **Cable and mesh uplink are kept apart**: The mesh watcher joins when no
  cable has link for 20 s, or when the gateway stops answering through the
  cable. It takes the wired ports out of the bridge first, and puts them back
  only after the wireless uplink is gone. On a bridge that filters VLANs they
  stay in, and a cable with link removes the uplink. Both can still be bridged
  in some cases, for example for up to 2 s after a network reload ([all the remaining cases](docs/internals.md#the-watcher)).
  Disabling mesh in the controller stops future joins and keeps the current
  uplink while no cable has link. The uplink goes, and is not added again, when
  a cable is the uplink again or nobody can ask whether it is, when a wired port
  cannot be taken out of the bridge, when the AP restarts, or when a device is plugged
  into the AP and one of these happens: The gateway does not answer over the
  mesh for 60 s, the uplink is not associated for 60 s, or the watcher stops or
  restarts ([details](docs/internals.md#the-watcher)). Switching `mesh_uplink`
  off on the AP removes the uplink.
- **Never applies Ubiquiti firmware**. Remove never resets OpenWrt.
- The AP never starts serving DHCP, DNS or router advertisements on its LAN:
  Guest DNS runs on a separate port for guest clients only, VLAN interfaces
  have no address.
- Secrets (WLAN passphrases, the device key, password hashes) go to UCI over
  stdin, never on a command line or in the log. State files are mode 600.
- Only accounts the daemon created itself are touched for Device SSH
  authentication. Root and system accounts never are.

## Building from source

Go 1.26 or later. To build just the daemon for an AP without cloning, for example an ARMv7 one:

```sh
GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 go install github.com/antoniocosta/unifi-openwrt/cmd/uow@latest
# the binary lands in $(go env GOPATH)/bin/linux_arm/uow
```

From a clone:

```sh
go test ./... && go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags='-s -w' -o uow ./cmd/uow
```

`tools/build.sh` builds `uow-<arch>` for armv7, aarch64, mipsel, mips
(softfloat) and x86_64 and assembles the installer bundle in `dist/openwrt/`.

## Layout

| Path | What |
|---|---|
| `cmd/uow` | The daemon |
| `cmd/owprobe`, `cmd/owplan`, `cmd/owctl` | Development helpers: Print the inform fields for an AP over SSH, print the UCI plan for a saved system_cfg, run one AP action |
| `internal/` | Protocol (`inform`, `device`, `discovery`), OpenWrt side (`openwrt`, `ftrelay`, `netcheck`), settings translation (`translate`), model catalogue (`models`), read-only UniFi API client (`unifiapi`) |
| `packaging/` | Files installed on the AP, `install.sh`, the OpenWrt package Makefile |
| `tools/` | Build, `.apk` packaging, model catalogue generator, a small SNMP test client |
| `docs/` | [Internals](docs/internals.md), [packaging](docs/packaging.md) |

## Contributing

Issues and pull requests are welcome. It has been tested on a few devices only (see [Tested devices](#tested-devices)), so
reports from other OpenWrt devices, UniFi models and controller versions help
most. [CONTRIBUTING.md](CONTRIBUTING.md) says what a report, a device row and a
pull request need. Coding agents: Read [AGENTS.md](AGENTS.md) too.

## Credits

This project builds on the work of others:

- [open-unifi](https://github.com/lucavb/open-unifi) by Luca Becker (MIT): Its
  protocol documentation is the basis of the inform packet format, the
  controller replies and the system_cfg keys, and its recorded UAP-AC-Pro
  capability words are the `U7PG2` profile.
- [unifi-emu](https://github.com/jamesbraid/unifi-emu) by James Braid (MIT):
  The UniFi model catalogue (`internal/models/catalog.json`) is generated from
  its model profiles, and its protocol notes informed the inform payload.
- [unifi-inform-protocol](https://github.com/jk-5/unifi-inform-protocol) and
  [ubntmfi's inform protocol notes](https://github.com/mcrute/ubntmfi/blob/master/inform_protocol.md):
  Early descriptions of the inform protocol and `set-adopt`.
- [OpenWrt](https://openwrt.org), with hostapd, iw, usteer and apk-tools, does
  the actual work on the access point.

Contributors:

- [@dohun0310](https://github.com/dohun0310): Wired clients on the AP's LAN
  ports, the uplink port setting and in-wall port numbering, tested on a
  Linksys LN1301; radio reporting and the Wi-Fi 6, 802.11v and 160 MHz
  fixes.
- [@rbferreira](https://github.com/rbferreira): The rollback timer without
  `setsid`, adoption from the inform address, the mesh parent lookup and a
  mesh uplink that recovers after a reboot, radios the wireless status names
  late, the 802.11b rates and channels 1, 6 and 11 on 2.4 GHz, and a channel
  from the daemon when hostapd's own selection fails, and the mesh watcher
  taking a cable as the uplink only when the gateway answers through it,
  tested on a Linksys E4200 v2.
- [@Kelon5212001](https://github.com/Kelon5212001): Radios that share one
  phy (`ath12k`) and the mesh watcher's cable check, tested on a TP-Link
  Archer BE800.
- [@Lukas-Heiligenbrunner](https://github.com/Lukas-Heiligenbrunner): Adoption
  over SSH from a controller whose inform address changed, informing to a
  host name the AP cannot resolve, genuine UniFi APs recognised as
  neighbours, Roaming Assistant, and MAC list changes without a Wi-Fi
  restart, tested on a D-Link DIR-878.
- [@girthub](https://github.com/girthub): The uplink port for VLAN bridges,
  the port settings of in-wall models (a VLAN per Ethernet port, port off),
  the health check on a radio with several WLANs during channel selection
  and radar checks, and the apk-tools version of the package build, tested
  on a Google Wifi.
- [@Firefishy](https://github.com/Firefishy): Reported and tested the port
  detection on a Cisco Meraki MR52.
- [@krystofkrticka](https://github.com/krystofkrticka): Reported and tested
  a TP-Link Deco M5. Reported a renamed WLAN being left off.
- [@luciust](https://github.com/luciust): Reported and tested a Cisco
  Meraki MR42.
- [@lujimin](https://github.com/lujimin): Reported that 802.11k stayed
  off, which led to the `force_11k` option.
- [@auzair](https://github.com/auzair): The AP's measured memory and
  radio statistics after adoption, and transmit power limits on `ath12k`
  6 GHz radios. Wrote the `wlan_ids` option. Tested on two Askey SBE1V1K.
- [@D-Pyro](https://github.com/D-Pyro): Found that OpenWrt's own `snmpd`
  service answered in place of the daemon's, and tested the fix on a Linksys
  Velop WHW01.
- [@ricardopadilha](https://github.com/ricardopadilha): Found that the
  controller adopts a discovered device on the port it announces, with the
  packet format, which made the `discovery` option possible.
- [@No0ne](https://github.com/No0ne): Reported that a controller with only an
  IPv6 address could not be reached, and tested the fix on a Buffalo
  WZR-HP-AG300H.
- [@mucnet](https://github.com/mucnet): The Ethernet jacks of `swconfig`
  switches (link, speed, counters, wired clients, LLDP neighbour), tested on
  a TP-Link Archer C7 v5.
- [@Darkwiiyou](https://github.com/Darkwiiyou): Found and fixed the missing
  Wi-Fi 6E capability that made UniFi prohibit 6 GHz, and fixed a wired
  AP being shown as meshing when a Wi-Fi client interface on it was
  connected. Fixed a renamed WLAN being left off. Tested private
  pre-shared keys on the MX8500. Reported the adoption and file handling
  flaws fixed in 0.5.2 (GHSA-crjg-cg6v-j653), and reviewed and tested the
  fixes. Found the bridge loops in the mesh watcher, tested the fix on
  hardware, and found a held port being moved to the wrong bridge. Fixed
  a held port going back into the bridge after its removal from it.
  Reviewed WPA-Enterprise and wrote regression tests for it. Found and
  fixed every WLAN being switched off after a read of the AP that showed
  no radios, a failing apply that did not end after its retries, and
  wired settings that were not applied on a device without radios. Reported
  scans that fail on a busy radio. Reported the console certificate and
  SNMP flaws fixed in 0.6.1 (GHSA-p899-gx46-6p86), and wrote the fixes.
  Tested on Linksys MX8500.
- [@bi119aTe5hXk](https://github.com/bi119aTe5hXk): Built WPA2 private
  pre-shared keys with per-key VLANs, and found the key management
  override that stopped the radio on OpenWrt 23.05 and 24.10. Built
  WPA-Enterprise with RADIUS and VLANs assigned per client. Added fast
  roaming on Enterprise WLANs (FT-EAP). Found and fixed
  a roaming request sent to a client that minimum RSSI had just
  disconnected, and added the fast roaming relay's report of frames it
  cannot translate. Tested on ELECOM WAB-I1750-PS.
- [@EzWiz21](https://github.com/EzWiz21): Reported and tested a Cudy WR3000
  v1, and found wired clients cut off from the gateway by a Wi-Fi VLAN on
  the uplink port. Found a Wi-Fi VLAN left off a bridge that has its own
  `bridge-vlan` sections and no `vlan_filtering` option.
- [@deWethouder](https://github.com/deWethouder): Found and fixed the mesh
  parent missing in UniFi when the uplink station is on a separate bridge,
  and the LAN switched to DHCP on an AP with a separate management
  interface. Both tested by [@Darkwiiyou](https://github.com/Darkwiiyou) on
  a Linksys MX8500.
- [@joopmartens](https://github.com/joopmartens): Reported and tested a
  TP-Link Archer C7 v2.

Similar projects:

- [openUF](https://github.com/yesrab/openUF) (Lua, runs on the AP; continues
  [jonasevcik/openUF](https://github.com/jonasevcik/openUF) and the original
  [trueserve/openUF](https://github.com/trueserve/openUF)): The same goal,
  with a guided installer and a LuCI app.
- [rrb-unifi](https://github.com/d-malinowski/unifi-openwrt-roaming): 802.11r
  fast roaming between OpenWrt and genuine UniFi access points, for an
  OpenWrt AP that is not managed by the UniFi. It found and documented the
  frame formats this project's own relay is built on.
- [@rbferreira's fork](https://github.com/rbferreira/unifi-openwrt/tree/airport):
  An Apple AirPort base station managed from the UniFi. Not supported here.

Details and license texts are in [NOTICE](NOTICE).

## Legal

Not affiliated with, endorsed by or supported by Ubiquiti or the OpenWrt project. It relies on
unofficial UniFi controller behaviour that Ubiquiti can change in any update. No Ubiquiti software,
firmware or code is included, and it never installs Ubiquiti firmware. UniFi and Ubiquiti are
trademarks of Ubiquiti Inc. OpenWrt is a trademark of its holder. The names are used only to say what
this software works with.

## License

GPL-2.0-or-later. See [LICENSE](LICENSE). Third-party attributions and license texts are in
[NOTICE](NOTICE).
