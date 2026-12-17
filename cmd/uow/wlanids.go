// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"fmt"
	"maps"
	"strconv"
	"strings"

	"github.com/antoniocosta/unifi-openwrt/internal/openwrt"
)

func parseWLANIDs(value string) (map[string]string, error) {
	if value == "" {
		return nil, nil
	}
	ids := make(map[string]string)
	for i, entry := range strings.Split(value, ",") {
		// Split at the last '=' so an SSID can contain '='.
		sep := strings.LastIndexByte(entry, '=')
		if sep < 1 {
			return nil, fmt.Errorf("-wlan-ids entry %d: expected SSID=ID", i+1)
		}
		ssid, id := entry[:sep], entry[sep+1:]
		n, err := strconv.ParseUint(id, 10, 64)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("-wlan-ids entry %d: expected a positive decimal ID", i+1)
		}
		if _, exists := ids[ssid]; exists {
			return nil, fmt.Errorf("-wlan-ids entry %d: duplicate SSID", i+1)
		}
		ids[ssid] = strconv.FormatUint(n, 10)
	}
	return ids, nil
}

// reportInfo limits local overrides to the inform, leaving provisioning alone.
func reportInfo(cfg string, overrides map[string]string) openwrt.CfgInfo {
	info := openwrt.InfoFromCfg(cfg)
	maps.Copy(info.IDs, overrides)
	return info
}
