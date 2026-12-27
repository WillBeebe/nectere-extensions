// Command nectere-concordia runs the zero-LLM-token deterministic
// Concordia aggregation verifier and witness engine over stdin/stdout NDJSON
// (or --oneshot).
package main

import (
	"os"

	verifier "github.com/WillBeebe/nectere-extensions/concordia"
	"github.com/WillBeebe/nectere/sdk/exthelper"
)

func main() {
	os.Exit(exthelper.RunCLI(
		"nectere-concordia",
		verifier.NewConcordiaVerifierEngine(),
		os.Args[1:],
		os.Stdin,
		os.Stdout,
		os.Stderr,
	))
}
