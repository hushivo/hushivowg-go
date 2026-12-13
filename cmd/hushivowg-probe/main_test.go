// SPDX-License-Identifier: MIT

package main

import (
	"strings"
	"testing"
)

func TestReadConfiguration(t *testing.T) {
	for _, tc := range []struct {
		input                 string
		mtu, budget, interval int
	}{
		{`{"host":"127.0.0.1"}`, 1360, 1394, 25},
		{`{"host":"127.0.0.1","mtu":1280,"udpBudget":1314,"persistentKeepalive":0}`, 1280, 1314, 0},
	} {
		cfg, c, err := readConfiguration(strings.NewReader(tc.input))
		if err != nil || cfg.Host != "127.0.0.1" || c.MTU != tc.mtu || c.UDPBudget != tc.budget || c.PersistentKeepalive != tc.interval {
			t.Fatalf("%+v, %v", c, err)
		}
	}
	for _, input := range []string{
		"null", "{} {}", "{}" + strings.Repeat(" ", 8191), `{"unknown":1}`, `{"mtu":null}`, `{"udpBudget":1394}`,
		`{"mtu":1360,"udpBudget":1394,"persistentKeepalive":null}`,
		`{"mtu":1360,"udpBudget":1394,"persistentKeepalive":0.5}`,
		`{"mtu":1360,"udpBudget":1394,"persistentKeepalive":99999999999999999999999}`,
		`{"mtu":1360,"udpBudget":1393,"persistentKeepalive":0}`,
	} {
		if _, _, err := readConfiguration(strings.NewReader(input)); err == nil || err.Error() != "INVALID_PROBE_INPUT" {
			t.Errorf("invalid input of length %d: %v", len(input), err)
		}
	}
}

func FuzzReadConfiguration(f *testing.F) {
	f.Add(`{"mtu":1280,"udpBudget":1314,"persistentKeepalive":0}`)
	f.Add(`{"mtu":null}`)
	f.Fuzz(func(t *testing.T, s string) {
		_, c, err := readConfiguration(strings.NewReader(s))
		if err == nil && (len(s) > 8192 || c.Validate() != nil) {
			t.Fatal("invalid configuration accepted")
		}
	})
}
