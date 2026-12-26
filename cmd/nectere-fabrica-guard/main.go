// Command nectere-fabrica-guard runs the zero-LLM-token deterministic
// read-only Fabrica budget and strict-grant auditor over stdin/stdout NDJSON
// (or --oneshot).
package main

import (
	"os"

	"github.com/WillBeebe/nectere-extensions/helpers"
	"github.com/WillBeebe/nectere/sdk/exthelper"
)

func main() {
	os.Exit(exthelper.RunCLI(
		"nectere-fabrica-guard",
		helpers.NewFabricaGuardEngine(),
		os.Args[1:],
		os.Stdin,
		os.Stdout,
		os.Stderr,
	))
}
