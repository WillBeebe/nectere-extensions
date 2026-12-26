// Command nectere-pacer runs the zero-LLM-token deterministic
// AIMD queue/quota throughput pacer over stdin/stdout NDJSON (or --oneshot).
package main

import (
	"os"

	"github.com/WillBeebe/nectere-extensions/helpers"
	"github.com/WillBeebe/nectere/sdk/exthelper"
)

func main() {
	os.Exit(exthelper.RunCLI(
		"nectere-pacer",
		helpers.NewPacerEngine(),
		os.Args[1:],
		os.Stdin,
		os.Stdout,
		os.Stderr,
	))
}
