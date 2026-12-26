// Command nectere-fides-gate runs the zero-LLM-token deterministic
// Fides standing admission/release gate and witness engine over stdin/stdout
// NDJSON (or --oneshot).
package main

import (
	"os"

	"github.com/WillBeebe/nectere-extensions/helpers"
	"github.com/WillBeebe/nectere/sdk/exthelper"
)

func main() {
	os.Exit(exthelper.RunCLI(
		"nectere-fides-gate",
		helpers.NewFidesGateEngine(),
		os.Args[1:],
		os.Stdin,
		os.Stdout,
		os.Stderr,
	))
}
