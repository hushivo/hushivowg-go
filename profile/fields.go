// SPDX-License-Identifier: MIT

package profile

import (
	"encoding/json"
	"fmt"
	"strconv"
)

// Fields embeds the flat client JSON contract in an adapter's input.
// Raw values distinguish an absent field from explicit null or zero.
type Fields struct {
	MTU                 json.RawMessage `json:"mtu"`
	UDPBudget           json.RawMessage `json:"udpBudget"`
	PersistentKeepalive json.RawMessage `json:"persistentKeepalive"`
}

// Absent reports whether all three keys were omitted.
func (f Fields) Absent() bool {
	return f.MTU == nil && f.UDPBudget == nil && f.PersistentKeepalive == nil
}

// Resolve requires a complete integer triple and returns an independent snapshot.
func (f Fields) Resolve() (Client, error) {
	var c Client
	for _, field := range []struct {
		name string
		raw  json.RawMessage
		dst  *int
	}{
		{"mtu", f.MTU, &c.MTU},
		{"udpBudget", f.UDPBudget, &c.UDPBudget},
		{"persistentKeepalive", f.PersistentKeepalive, &c.PersistentKeepalive},
	} {
		value, err := strconv.Atoi(string(field.raw))
		if err != nil {
			return Client{}, fmt.Errorf("%s must be an integer", field.name)
		}
		*field.dst = value
	}
	if err := c.Validate(); err != nil {
		return Client{}, err
	}
	return c, nil
}
