// SPDX-License-Identifier: MIT

// Package lifecycle is a zero-dependency drop-in Falsim bridge for
// github.com/antithesishq/antithesis-sdk-go/lifecycle. Calling SetupComplete
// emits the "setup_complete" control signal, which pairs directly with
// `falsim cluster explore --warm-until-signal setup_complete`.
package lifecycle

import "github.com/antithesishq/antithesis-sdk-go/internal/wire"

func sanitizeSignal(name string) string {
	return wire.SanitizeID(name, "event")
}

// SetupComplete notifies Falsim that cluster initialization is complete by
// emitting the "setup_complete" control signal.
func SetupComplete(details map[string]any) {
	wire.Signal("setup_complete", wire.FormatDetails(details))
}

// SendEvent emits a named Falsim control signal with deterministic JSON details.
func SendEvent(eventName string, details map[string]any) {
	wire.Signal(sanitizeSignal(eventName), wire.FormatDetails(details))
}
