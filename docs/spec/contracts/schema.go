// Package contracts embeds the canonical ScenarioBundle schema for offline use.
package contracts

import (
	"bytes"
	_ "embed"
)

//go:embed scenario.schema.json
var scenarioSchema []byte

// JSON returns a copy of the canonical schema, without a second generated copy.
func JSON() []byte { return bytes.Clone(scenarioSchema) }
