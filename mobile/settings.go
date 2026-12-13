// SPDX-License-Identifier: MIT

package hushivowg

import (
	"encoding/json"
	"errors"

	"golang.zx2c4.com/wireguard/profile"
)

type settings struct {
	PrivateKey      string `json:"privateKey"`
	ServerPublicKey string `json:"serverPublicKey"`
	Host            string `json:"host"`
	Port            int    `json:"port"`

	Address    string   `json:"address"`
	DNS        []string `json:"dns"`
	Domains    []string `json:"domains"`
	IPRules    []string `json:"ipRules"`
	DomainMode string   `json:"domainMode"`
}

func parseSettings(config string) (settings, profile.Client, error) {
	var input struct {
		settings
		profile.Fields
	}
	if json.Unmarshal([]byte(config), &input) != nil {
		return settings{}, profile.Client{}, errors.New("HUSHIVOWG_INVALID_CONFIG")
	}
	client, err := input.Fields.Resolve()
	if err != nil {
		return settings{}, profile.Client{}, errors.New("HUSHIVOWG_INVALID_CONFIG")
	}
	return input.settings, client, nil
}
