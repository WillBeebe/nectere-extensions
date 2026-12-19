// Command nectere-speculum-witness runs the zero-LLM-token, zero-os/exec
// deterministic Speculum/Testis/Tessera build reproduction witness engine
// over stdin/stdout NDJSON (or --oneshot).
package main

import (
	"os"

	speculumengine "github.com/WillBeebe/nectere-extensions/cmd/nectere-speculum-witness/engine"
	"github.com/WillBeebe/nectere/exthelper"
)

func main() {
	os.Exit(exthelper.RunCLI(
		"nectere-speculum-witness",
		speculumengine.NewSpeculumWitnessEngine(),
		os.Args[1:],
		os.Stdin,
		os.Stdout,
		os.Stderr,
	))
}
