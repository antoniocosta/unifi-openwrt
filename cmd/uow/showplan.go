// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/antoniocosta/unifi-openwrt/internal/device"
	"github.com/antoniocosta/unifi-openwrt/internal/ftrelay"
	"github.com/antoniocosta/unifi-openwrt/internal/models"
	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
	"github.com/antoniocosta/unifi-openwrt/internal/translate"
)

// showPlan prints the UCI changes that the controller's settings imply for
// this AP and applies nothing. The settings are the ones the daemon saved when
// the controller last sent them (system_cfg.txt), so the controller is not
// asked. It runs as a process of its own: The package variables plan reads are
// set here as main sets them for the daemon.
func showPlan(w io.Writer, ap *openwrt.Client, stateDir string) int {
	no := func(format string, a ...any) int {
		fmt.Fprintf(w, "No plan: "+format+"\n", a...)
		return 1
	}
	cfgPath := filepath.Join(stateDir, "system_cfg.txt")
	fi, err := os.Stat(cfgPath)
	if errors.Is(err, os.ErrNotExist) {
		return no("The controller has sent no settings yet (%s is not there). Adopt the AP first", cfgPath)
	} else if err != nil {
		return no("The saved settings cannot be read (%v)", err)
	}
	// The plan for a file without its end would switch off every WLAN after it
	b, err := os.ReadFile(cfgPath)
	if err != nil {
		return no("The saved settings cannot be read (%v)", err)
	}
	if len(translate.ParseCfg(string(b))) == 0 {
		return no("%s is empty. The daemon writes it when the controller next sends its settings", cfgPath)
	}
	st, found, stErr := device.Load(filepath.Join(stateDir, "state.json"))
	if stErr == nil && st.SystemCfgN > 0 && st.SystemCfgN != len(b) {
		return no("%s has %d bytes and the controller sent %d, so it is not complete. Try again in some seconds, in case the daemon was just writing it", cfgPath, len(b), st.SystemCfgN)
	}
	cfg, err := readAPConfig(ap)
	if err != nil {
		return no("The config /etc/config/unifi-openwrt cannot be read (%v)", err)
	}
	model, ok := models.Lookup(cfg.model)
	if !ok {
		return no("The option model has %q, which is no UniFi model the daemon knows", cfg.model)
	}
	su, err := ap.Setup()
	if err != nil {
		return no("The AP cannot be read (%v)", err)
	}
	snap, err := ap.Collect()
	if err != nil {
		return no("The AP cannot be read (%v)", err)
	}
	apHost, uplinkPort, force11k = snap.IP, cfg.uplinkPort, cfg.force11k
	ftVLANSSID, ftEAP = cfg.ftVLANSSID, cfg.ftEAP
	snap.UplinkName, snap.RearUplink = cfg.uplinkPort, model.RearUplinkPort()
	dropJackUplink(snap)
	if up := snap.UplinkPortName(); up != "" {
		detectedUplink, switchPorts = up, snap.DownlinkPorts()
	}
	if cfg.ftRelay && su.Veth {
		ftRelay = &ftrelay.Relay{} // Never started, plan only asks whether there is one
	}
	scans.peers = loadRoamingPeers(stateDir)
	loadACS(filepath.Join(stateDir, "auto_channel.json"))

	probe := ap.Features().ProbeError
	r, err := plan(ap, cfgPath)
	if err != nil {
		return no("The AP cannot be read (%v)", err)
	}
	if r.NoRadios {
		return no("The AP reported no radios")
	}
	fmt.Fprintf(w, "Settings the controller sent, saved %s:\n", fi.ModTime().Format("2006-01-02 15:04:05"))
	switch {
	case stErr != nil:
		fmt.Fprintln(w, "state.json cannot be read, so it is not known whether these settings are complete and from the present adoption.")
	case !found || !st.Adopted:
		fmt.Fprintln(w, "The AP is not adopted now. These are the settings from before.")
	case st.SystemCfgN == 0:
		fmt.Fprintln(w, "The state records no settings from the controller since the AP was adopted. These can be from an earlier adoption.")
	}
	if probe != "" {
		fmt.Fprintf(w, "Not everything on the AP could be read, so the plan can differ from the daemon's (%s).\n", probe)
	}
	fmt.Fprintf(w, "PLAN (not applied): %d change(s)\n", len(r.Ops))
	for _, op := range r.Ops {
		fmt.Fprintf(w, "  %s\n", op)
	}
	for _, n := range r.Notes {
		fmt.Fprintf(w, "  note: %s\n", n)
	}
	if sig := netSig(r.Ops); sig != "" {
		if old, err := os.ReadFile(filepath.Join(stateDir, "network-refused.txt")); err == nil && string(old) == sig {
			fmt.Fprintln(w, "  note: The daemon leaves out the network changes: They cut the AP off from the controller before")
		}
	}
	if n := len(r.Schedules); n > 0 {
		fmt.Fprintf(w, "  note: %d WLAN interface(s) on a schedule of the AP\n", n)
	}
	fmt.Fprintln(w, "Not in the plan: Guest rules, rate limits, band steering, device logins, SNMP and mesh.")
	fmt.Fprintln(w, "The plan names your SSIDs and addresses. Passphrases and keys are hidden.")
	return 0
}
