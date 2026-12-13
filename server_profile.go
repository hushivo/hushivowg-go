//go:build !windows

// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"strconv"

	"golang.zx2c4.com/wireguard/profile"
)

// A nil link selects the original WireGuard bind.
func serverLink(budget, mtu string) (*profile.Link, error) {
	if budget == "" {
		if mtu != "" {
			return nil, errors.New("HUSHIVOWG_MTU requires HUSHIVOWG_UDP_BUDGET")
		}
		return nil, nil
	}
	b, err := strconv.Atoi(budget)
	if err != nil {
		return nil, errors.New("HUSHIVOWG_UDP_BUDGET must be an integer")
	}
	l, err := profile.DefaultLink(b)
	if err != nil {
		return nil, err
	}
	if mtu != "" {
		l.MTU, err = strconv.Atoi(mtu)
		if err != nil {
			return nil, errors.New("HUSHIVOWG_MTU must be an integer")
		}
		if err = l.Validate(); err != nil {
			return nil, err
		}
	}
	return &l, nil
}
