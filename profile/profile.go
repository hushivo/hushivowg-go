// SPDX-License-Identifier: MIT

// Package profile validates HushivoWG v1 startup settings independently of I/O.
package profile

import (
	"errors"
	"fmt"
	"strconv"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/internal/framing"
)

const (
	overhead   = device.MessageTransportSize + framing.V1HeaderSize
	minimumMTU = 1280
)

// Link describes one interface and its UDP payload ceiling, in bytes.
type Link struct {
	MTU       int
	UDPBudget int
}

// Validate checks link limits before any interface is acquired.
func (l Link) Validate() error {
	if l.UDPBudget < minimumMTU+overhead || l.UDPBudget > framing.MaxPayload {
		return fmt.Errorf("udpBudget must be between %d and %d", minimumMTU+overhead, framing.MaxPayload)
	}
	limit := min(device.MaxContentSize, l.UDPBudget-overhead)
	if l.MTU < minimumMTU || l.MTU > limit {
		return fmt.Errorf("mtu must be between %d and %d for this budget", minimumMTU, limit)
	}
	return nil
}

// DefaultLink derives the original server MTU for a given payload ceiling.
func DefaultLink(budget int) (Link, error) {
	l := Link{MTU: device.DefaultMTU, UDPBudget: budget}
	if budget >= minimumMTU+overhead {
		l.MTU = min(l.MTU, budget-overhead)
	}
	return l, l.Validate()
}

// Client combines a link with one peer's keepalive interval in seconds.
type Client struct {
	Link
	PersistentKeepalive int
}

// Validate checks the link and the WireGuard UAPI interval range.
func (c Client) Validate() error {
	if err := c.Link.Validate(); err != nil {
		return err
	}
	if c.PersistentKeepalive < 0 || c.PersistentKeepalive > 65535 {
		return errors.New("persistentKeepalive must be between 0 and 65535")
	}
	return nil
}

// KeepaliveLine returns the UAPI peer setting, including the line terminator.
func (c Client) KeepaliveLine() string {
	return "persistent_keepalive_interval=" + strconv.Itoa(c.PersistentKeepalive) + "\n"
}
