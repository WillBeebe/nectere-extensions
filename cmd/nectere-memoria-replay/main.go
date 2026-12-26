// Command nectere-memoria-replay runs the zero-LLM-token deterministic
// Memoria collective vote replay verifier and witness engine over
// stdin/stdout NDJSON (or --oneshot).
package main

import (
	"os"

	memoriaengine "github.com/WillBeebe/nectere-extensions/cmd/nectere-memoria-replay/engine"
	"github.com/WillBeebe/nectere/sdk/exthelper"
)

func main() {
	os.Exit(exthelper.RunCLI(
		"nectere-memoria-replay",
		memoriaengine.NewMemoriaReplayEngine(),
		os.Args[1:],
		os.Stdin,
		os.Stdout,
		os.Stderr,
	))
}
