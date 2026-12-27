package verifier

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestConcordiaModuleDependencyBoundaries(t *testing.T) {
	rawMod, err := os.ReadFile("go.mod")
	check(t, err == nil, "read concordia/go.mod: %v", err)
	modText := string(rawMod)

	for _, required := range []string{
		"module github.com/WillBeebe/nectere-extensions/concordia",
		"github.com/WillBeebe/concordia ",
		"github.com/WillBeebe/nectere/sdk v0.1.0",
	} {
		check(t, strings.Contains(modText, required), "concordia/go.mod missing %q:\n%s", required, modText)
	}
	for _, forbidden := range []string{
		"github.com/WillBeebe/nectere/v2",
		"github.com/WillBeebe/nectere v",
		"github.com/WillBeebe/catena-kit/",
		"\nreplace ",
		"\nreplace(",
	} {
		check(t, !strings.Contains(modText, forbidden), "concordia/go.mod must NOT contain %q:\n%s", forbidden, modText)
	}

	env := append(os.Environ(), "GOWORK=off", "GOPROXY=off")

	// Verify resolved module graph contains nectere/sdk and zero nectere/v2 or legacy nectere v1.
	modCmd := exec.Command("go", "list", "-mod=readonly", "-m", "all")
	modCmd.Env = env
	modOut, err := modCmd.CombinedOutput()
	check(t, err == nil, "go list -mod=readonly -m all failed: %v\n%s", err, modOut)
	var sawSDKMod bool
	for line := range strings.SplitSeq(strings.TrimSpace(string(modOut)), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		m := fields[0]
		if m == "github.com/WillBeebe/nectere/sdk" {
			sawSDKMod = true
		}
		check(t, m != "github.com/WillBeebe/nectere/v2", "concordia module graph must NOT include github.com/WillBeebe/nectere/v2 (%q)", line)
		check(t, m != "github.com/WillBeebe/nectere", "concordia module graph must NOT include legacy github.com/WillBeebe/nectere (%q)", line)
	}
	check(t, sawSDKMod, "concordia module graph missing github.com/WillBeebe/nectere/sdk:\n%s", modOut)

	// Verify full production + test dependency closure uses nectere/sdk/exthelper
	// and imports zero nectere/v2 packages (including v2/exthelper and host internals).
	depsCmd := exec.Command("go", "list", "-mod=readonly", "-test", "-deps", "./...")
	depsCmd.Env = env
	depsOut, err := depsCmd.CombinedOutput()
	check(t, err == nil, "go list -mod=readonly -test -deps ./... failed: %v\n%s", err, depsOut)
	var sawSDKPkg bool
	for _, pkg := range strings.Fields(string(depsOut)) {
		if pkg == "github.com/WillBeebe/nectere/sdk/exthelper" {
			sawSDKPkg = true
		}
		check(t, !strings.HasPrefix(pkg, "github.com/WillBeebe/nectere/v2"), "concordia closure must NOT import nectere/v2 package %q", pkg)
		isV1Nectere := pkg == "github.com/WillBeebe/nectere" || (strings.HasPrefix(pkg, "github.com/WillBeebe/nectere/") &&
			pkg != "github.com/WillBeebe/nectere/sdk" &&
			!strings.HasPrefix(pkg, "github.com/WillBeebe/nectere/sdk/"))
		check(t, !isV1Nectere, "concordia closure must NOT import v1 nectere package %q", pkg)
		check(t, !strings.HasPrefix(pkg, "github.com/WillBeebe/catena-kit/"), "concordia closure must NOT import legacy catena-kit package %q", pkg)
	}
	check(t, sawSDKPkg, "concordia closure missing github.com/WillBeebe/nectere/sdk/exthelper")
}
