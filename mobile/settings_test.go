// SPDX-License-Identifier: MIT

package hushivowg

import "testing"

func TestParseSettings(t *testing.T) {
	for _, tc := range []struct {
		input                 string
		mtu, budget, interval int
	}{
		{`{"port":1234,"mtu":1360,"udpBudget":1394,"persistentKeepalive":25}`, 1360, 1394, 25},
		{`{"port":1234,"mtu":1280,"udpBudget":1314,"persistentKeepalive":0,"other":true}`, 1280, 1314, 0},
	} {
		cfg, c, err := parseSettings(tc.input)
		if err != nil || cfg.Port != 1234 || c.MTU != tc.mtu || c.UDPBudget != tc.budget || c.PersistentKeepalive != tc.interval {
			t.Fatalf("%+v, %v", c, err)
		}
	}
	for _, s := range []string{
		"{}",
		`{"mtu":1360,"udpBudget":1394}`,
		`{"mtu":1360,"udpBudget":1394,"persistentKeepalive":null}`,
		`{"mtu":1360,"udpBudget":1394,"persistentKeepalive":65536}`,
	} {
		if _, _, err := parseSettings(s); err == nil || err.Error() != "HUSHIVOWG_INVALID_CONFIG" {
			t.Errorf("unexpected result: %v", err)
		}
	}
}
