package helpers

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestModuleDependencyBoundaries(t *testing.T) {
	rootGoMod, err := os.ReadFile(filepath.Join("..", "go.mod"))
	check(t, err == nil, "read root go.mod: %v", err)
	rootText := string(rootGoMod)

	for _, forbidden := range []string{
		"github.com/WillBeebe/concordia",
		"github.com/WillBeebe/catena-kit/",
		"github.com/WillBeebe/nectere v",
		"\nreplace ",
		"\nreplace(",
	} {
		check(t, !strings.Contains(rootText, forbidden), "root go.mod must NOT contain %q:\n%s", forbidden, rootText)
	}
	for _, required := range []string{
		"github.com/WillBeebe/nectere/v2 ",
		"github.com/WillBeebe/nexum/v3 ",
		"github.com/WillBeebe/speculum ",
	} {
		check(t, strings.Contains(rootText, required), "root go.mod missing %q:\n%s", required, rootText)
	}

	// Verify `go list -deps ./...` and `go list -test -deps ./...` on root module
	// pull ZERO packages from concordia, catena-kit/*, or legacy nectere v1.
	cmd := exec.Command("go", "list", "-test", "-deps", "./...")
	cmd.Dir = ".."
	if os.Getenv("GOWORK") == "" {
		cmd.Env = append(os.Environ(), "GOWORK=off")
	}
	out, err := cmd.CombinedOutput()
	check(t, err == nil, "go list -test -deps ./... failed: %v\n%s", err, out)
	for _, pkg := range strings.Fields(string(out)) {
		check(t, pkg != "github.com/WillBeebe/concordia" && !strings.HasPrefix(pkg, "github.com/WillBeebe/concordia/"), "root package graph must NOT import github.com/WillBeebe/concordia (found %q)", pkg)
		check(t, !strings.HasPrefix(pkg, "github.com/WillBeebe/catena-kit/"), "root package graph must NOT import legacy catena-kit (%q)", pkg)
		isV1Nectere := pkg == "github.com/WillBeebe/nectere" || (strings.HasPrefix(pkg, "github.com/WillBeebe/nectere/") &&
			!strings.HasPrefix(pkg, "github.com/WillBeebe/nectere/v2/") &&
			pkg != "github.com/WillBeebe/nectere/sdk" &&
			!strings.HasPrefix(pkg, "github.com/WillBeebe/nectere/sdk/"))
		check(t, !isV1Nectere, "root package graph must NOT import v1 nectere (%q)", pkg)
		check(t, pkg != "github.com/WillBeebe/nectere/v2/exthelper" && !strings.HasPrefix(pkg, "github.com/WillBeebe/nectere/v2/exthelper/"), "root package graph must NOT import v2 exthelper shim (%q)", pkg)
		if pkg == "github.com/WillBeebe/nectere/v2" || strings.HasPrefix(pkg, "github.com/WillBeebe/nectere/v2/") {
			basePkg := strings.TrimSuffix(pkg, ".test")
			check(t, basePkg == "github.com/WillBeebe/nectere/v2/fides", "root package graph may import ONLY github.com/WillBeebe/nectere/v2/fides from nectere/v2 (found %q)", pkg)
		}
	}

	// Verify nested concordia sub-module isolates github.com/WillBeebe/concordia on nectere/sdk with zero nectere/v2 or replace directives.
	concordiaGoMod, err := os.ReadFile(filepath.Join("..", "concordia", "go.mod"))
	check(t, err == nil, "read concordia/go.mod: %v", err)
	cText := string(concordiaGoMod)
	check(t, strings.Contains(cText, "module github.com/WillBeebe/nectere-extensions/concordia"), "unexpected concordia module path:\n%s", cText)
	check(t, strings.Contains(cText, "github.com/WillBeebe/concordia "), "concordia/go.mod missing concordia dep:\n%s", cText)
	check(t, strings.Contains(cText, "github.com/WillBeebe/nectere/sdk v0.1.0"), "concordia/go.mod missing nectere/sdk dep:\n%s", cText)
	check(t, !strings.Contains(cText, "github.com/WillBeebe/nectere/v2"), "concordia/go.mod must NOT depend on nectere/v2:\n%s", cText)
	check(t, !strings.Contains(cText, "github.com/WillBeebe/nectere v"), "concordia/go.mod must NOT depend on v1 nectere:\n%s", cText)
	check(t, !strings.Contains(cText, "\nreplace ") && !strings.Contains(cText, "\nreplace("), "concordia/go.mod must not contain replace directives:\n%s", cText)

	// Verify build.sh uses zero Python.
	buildSh, err := os.ReadFile(filepath.Join("..", "build.sh"))
	check(t, err == nil, "read build.sh: %v", err)
	check(t, !strings.Contains(string(buildSh), "python"), "build.sh must not invoke python")

	// Verify retired packages and legacy binaries are removed.
	for _, removed := range []string{
		filepath.Join("..", "cmd", "nectere-concordia"),
		filepath.Join("..", "cmd", "nectere-conspectus-witness"),
		filepath.Join("..", "packages", "conspectus-checkpoint-witness"),
		filepath.Join("..", "packages", "vestigium-stale-revalidator"),
	} {
		_, statErr := os.Stat(removed)
		check(t, os.IsNotExist(statErr), "retired/moved path must not exist: %s", removed)
	}

	// Verify consolidated package catalog count is 14.
	entries, err := os.ReadDir(filepath.Join("..", "packages"))
	check(t, err == nil, "readdir packages: %v", err)
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	check(t, len(dirs) == 14, "packages dir count = %d (%v), want 14", len(dirs), dirs)
	check(t, slices.Contains(dirs, "speculum-repro-witness") && slices.Contains(dirs, "concordia-aggregation-verifier"), "expected core packages missing: %v", dirs)
}
