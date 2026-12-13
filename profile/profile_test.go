// SPDX-License-Identifier: MIT

package profile

import (
	"math"
	"strconv"
	"testing"
)

func TestLinkLimits(t *testing.T) {
	for _, tc := range []struct {
		mtu, budget int
		valid       bool
	}{
		{1280, 1314, true}, {1279, 1314, false}, {1280, 1313, false},
		{1360, 1393, false}, {1360, 1394, true}, {1360, 65507, true}, {1360, 65508, false},
		{math.MaxInt, 65507, false}, {1280, math.MinInt, false},
	} {
		l := Link{MTU: tc.mtu, UDPBudget: tc.budget}
		if err := l.Validate(); (err == nil) != tc.valid {
			t.Errorf("%+v: %v", l, err)
		}
	}
}

func TestPeerInterval(t *testing.T) {
	for _, seconds := range []int{-1, 0, 25, 65535, 65536} {
		c := Client{Link: Link{MTU: 1360, UDPBudget: 1394}, PersistentKeepalive: seconds}
		err := c.Validate()
		if seconds < 0 || seconds > 65535 {
			if err == nil {
				t.Errorf("accepted %d", seconds)
			}
		} else if err != nil || c.KeepaliveLine() != "persistent_keepalive_interval="+strconv.Itoa(seconds)+"\n" {
			t.Errorf("interval %d: %q, %v", seconds, c.KeepaliveLine(), err)
		}
	}
}

func FuzzLink(f *testing.F) {
	f.Add(1360, 1394)
	f.Add(1280, math.MinInt)
	f.Add(math.MaxInt, 65507)
	f.Fuzz(func(t *testing.T, mtu, budget int) {
		l, err := DefaultLink(budget)
		if (err == nil) != (budget >= 1314 && budget <= 65507) {
			t.Fatalf("default %+v: %v", l, err)
		}
		if err == nil && (l.UDPBudget != budget || l.MTU != min(1420, budget-34)) {
			t.Fatalf("default %+v", l)
		}
		if (Link{MTU: mtu, UDPBudget: budget}).Validate() == nil && (err != nil || mtu < 1280 || mtu > budget-34) {
			t.Fatal("invalid link accepted")
		}
	})
}
