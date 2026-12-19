// Command nectere-conspectus-witness runs the zero-LLM-token deterministic
// Conspectus workspace checkpoint witness engine over stdin/stdout NDJSON
// (or --oneshot).
package main

import (
	"os"

	"github.com/WillBeebe/nectere-extensions/helpers"
	"github.com/WillBeebe/nectere/exthelper"
)

func main() {
	os.Exit(exthelper.RunCLI(
		"nectere-conspectus-witness",
		helpers.NewConspectusWitnessEngine(),
		os.Args[1:],
		os.Stdin,
		os.Stdout,
		os.Stderr,
	))
}
