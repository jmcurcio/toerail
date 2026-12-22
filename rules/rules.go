// Package rules embeds the Opengrep rules.
package rules

import _ "embed"

//go:embed injection.yaml
var Injection []byte
