//go:build !windows

// SPDX-License-Identifier: MIT

package main

import "testing"

func TestServerLink(t *testing.T) {
	if l, err := serverLink("", ""); l != nil || err != nil {
		t.Fatalf("plain WireGuard: %+v, %v", l, err)
	}
	for _, tc := range []struct {
		budget, mtu         string
		wantBudget, wantMTU int
	}{
		{"1394", "", 1394, 1360},
		{"65507", "", 65507, 1420},
		{"1500", "1280", 1500, 1280},
	} {
		l, err := serverLink(tc.budget, tc.mtu)
		if err != nil || l == nil || l.UDPBudget != tc.wantBudget || l.MTU != tc.wantMTU {
			t.Errorf("budget %q mtu %q: %+v, %v", tc.budget, tc.mtu, l, err)
		}
	}
}

func TestInvalidServerLink(t *testing.T) {
	for _, tc := range []struct{ budget, mtu string }{
		{"", "1360"}, {"1393", "1360"}, {"1313", ""}, {"1400", "0"},
		{"-1", ""}, {"wrong", ""}, {"1394", "1.5"}, {"9999999999999999999999", ""},
	} {
		if l, err := serverLink(tc.budget, tc.mtu); err == nil || l != nil {
			t.Errorf("accepted budget %q mtu %q", tc.budget, tc.mtu)
		}
	}
}
