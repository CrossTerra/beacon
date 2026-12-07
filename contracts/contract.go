// Package contracts exposes the public capability vocabulary to Beacon.
package contracts

import (
	_ "embed"
	"encoding/json"
)

//go:embed capabilities.json
var capabilities []byte

//go:embed manifest.json
var manifest []byte

type Capability struct {
	Name               string
	Features           []string
	RequiredForPairing bool `json:"required_for_pairing"`
}

func Capabilities() []Capability {
	var c struct{ Capabilities []Capability }
	if err := json.Unmarshal(capabilities, &c); err != nil {
		panic(err)
	}
	return c.Capabilities
}

// AnyOfFeatures names features whose listed capabilities are alternatives.
// All other features require every capability that lists them.
func AnyOfFeatures() []string {
	var c struct {
		AnyOf []string `json:"any_of_features"`
	}
	if err := json.Unmarshal(capabilities, &c); err != nil {
		panic(err)
	}
	return c.AnyOf
}

func Format() int {
	var m struct{ Format int }
	if err := json.Unmarshal(manifest, &m); err != nil || m.Format < 1 {
		panic("invalid embedded contract format")
	}
	return m.Format
}
