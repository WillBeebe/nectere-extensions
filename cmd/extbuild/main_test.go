package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestExtBuild_ContainmentAndModes(t *testing.T) {
	repoDir, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs repoDir: %v", err)
	}

	// Output inside checkout must be rejected with exit code 2.
	inside := filepath.Join(repoDir, "tmp-out-forbidden")
	err = runBuild(buildOptions{repoDir: repoDir, outDir: inside, mode: "all", skipGit: true, revision: "abc123"})
	if err == nil || !strings.Contains(err.Error(), "outside the checkout") {
		t.Fatalf("expected outside-checkout rejection, got %v", err)
	}

	// Relative output path rejected.
	err = runBuild(buildOptions{repoDir: repoDir, outDir: "relative-out", mode: "all", skipGit: true, revision: "abc123"})
	if err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("expected absolute path rejection, got %v", err)
	}

	// Invalid mode rejected.
	err = runBuild(buildOptions{repoDir: repoDir, outDir: t.TempDir(), mode: "--bogus", skipGit: true, revision: "abc123"})
	if err == nil || !strings.Contains(err.Error(), "unsupported mode") {
		t.Fatalf("expected invalid mode rejection, got %v", err)
	}

	// Non-empty output directory rejected.
	nonEmpty := t.TempDir()
	if err := os.WriteFile(filepath.Join(nonEmpty, "keep.txt"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write keep.txt: %v", err)
	}
	err = runBuild(buildOptions{repoDir: repoDir, outDir: nonEmpty, mode: "all", skipGit: true, revision: "abc123"})
	if err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected non-empty rejection, got %v", err)
	}
}

func TestExtBuild_PackageAllProfilesAndV2(t *testing.T) {
	repoDir, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs repoDir: %v", err)
	}

	var builtTargets []string
	stubCompile := func(_ string, target helperTarget, goos, goarch, outPath string) error {
		builtTargets = append(builtTargets, target.moduleDir+":"+target.cmdName+":"+goos+"/"+goarch)
		return os.WriteFile(outPath, []byte("stub-binary"), 0o755)
	}

	// 1. Full build ("all"): 14 packages, 9 helpers x 4 platforms = 36 builds, concordia uses moduleDir="concordia".
	outAll := filepath.Join(t.TempDir(), "dist-all")
	if err := runBuild(buildOptions{
		repoDir:     repoDir,
		outDir:      outAll,
		mode:        "all",
		skipGit:     true,
		revision:    "0123456789abcdef0123456789abcdef01234567",
		compileFunc: stubCompile,
	}); err != nil {
		t.Fatalf("runBuild(all) failed: %v", err)
	}
	entries, err := os.ReadDir(outAll)
	if err != nil {
		t.Fatalf("readdir outAll: %v", err)
	}
	if len(entries) != 14 {
		t.Fatalf("outAll package count = %d, want 14", len(entries))
	}
	if len(builtTargets) != 9*4 {
		t.Fatalf("builtTargets count = %d, want %d", len(builtTargets), 9*4)
	}
	if !slices.Contains(builtTargets, "concordia:nectere-concordia:linux/amd64") {
		t.Fatalf("concordia-aggregation-verifier did not compile from nested moduleDir=concordia: %v", builtTargets)
	}
	if !slices.Contains(builtTargets, ":nectere-speculum-witness:darwin/arm64") {
		t.Fatalf("speculum-repro-witness missing from compiled targets")
	}

	// Inspect generated manifests for speculum-repro-witness and legatus-audit-publisher.
	var specManifest extensionManifest
	rawSpec, err := os.ReadFile(filepath.Join(outAll, "speculum-repro-witness", "nectere-extension.json"))
	if err != nil {
		t.Fatalf("read speculum manifest: %v", err)
	}
	if err := json.Unmarshal(rawSpec, &specManifest); err != nil {
		t.Fatalf("parse speculum manifest: %v", err)
	}
	if specManifest.Version != "2.0.0" || specManifest.Nectere.Min != "2.0.0" || specManifest.Nexum.Min != "3.9.0" || specManifest.Protocol != 1 {
		t.Fatalf("unexpected speculum manifest: %+v", specManifest)
	}
	if !slices.Equal(specManifest.Capabilities, []string{"zero-token-helper", "verifier/witness"}) {
		t.Fatalf("unexpected speculum capabilities: %v", specManifest.Capabilities)
	}

	var legManifest extensionManifest
	rawLeg, err := os.ReadFile(filepath.Join(outAll, "legatus-audit-publisher", "nectere-extension.json"))
	if err != nil {
		t.Fatalf("read legatus manifest: %v", err)
	}
	if err := json.Unmarshal(rawLeg, &legManifest); err != nil {
		t.Fatalf("parse legatus manifest: %v", err)
	}
	if len(legManifest.Files) != 2 || legManifest.Files[1].Path != "skills/legatus-audit-publisher/schema/agent-report-v1.json" {
		t.Fatalf("unexpected legatus skill files: %+v", legManifest.Files)
	}

	// 2. --profiles-only: 5 non-binary packages (4 agents + 1 skill), 0 binary compiles.
	builtTargets = nil
	outProfiles := filepath.Join(t.TempDir(), "dist-profiles")
	if err := runBuild(buildOptions{
		repoDir:     repoDir,
		outDir:      outProfiles,
		mode:        "--profiles-only",
		skipGit:     true,
		revision:    "0123456789abcdef0123456789abcdef01234567",
		compileFunc: stubCompile,
	}); err != nil {
		t.Fatalf("runBuild(--profiles-only) failed: %v", err)
	}
	profEntries, err := os.ReadDir(outProfiles)
	if err != nil {
		t.Fatalf("readdir outProfiles: %v", err)
	}
	if len(profEntries) != 5 {
		t.Fatalf("outProfiles package count = %d, want 5", len(profEntries))
	}
	if len(builtTargets) != 0 {
		t.Fatalf("--profiles-only compiled %d binaries, want 0", len(builtTargets))
	}

	// 3. --nectere-v2: 8 packages (5 baseline + speculum + portus + fides), 5 helpers x 4 = 20 compiles.
	builtTargets = nil
	outV2 := filepath.Join(t.TempDir(), "dist-v2")
	if err := runBuild(buildOptions{
		repoDir:     repoDir,
		outDir:      outV2,
		mode:        "--nectere-v2",
		skipGit:     true,
		revision:    "0123456789abcdef0123456789abcdef01234567",
		compileFunc: stubCompile,
	}); err != nil {
		t.Fatalf("runBuild(--nectere-v2) failed: %v", err)
	}
	v2Entries, err := os.ReadDir(outV2)
	if err != nil {
		t.Fatalf("readdir outV2: %v", err)
	}
	if len(v2Entries) != 8 {
		t.Fatalf("outV2 package count = %d, want 8", len(v2Entries))
	}
	if len(builtTargets) != 5*4 {
		t.Fatalf("v2 builtTargets = %d, want 20", len(builtTargets))
	}
}

func TestExtBuild_RejectsSymlinkAndUndeclaredFiles(t *testing.T) {
	// Symlink inside package directory fails closed.
	symPkg := t.TempDir()
	agentDir := filepath.Join(symPkg, "agents", "demo")
	if err := os.MkdirAll(agentDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentDir, "agent.md"), []byte("# demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hosts", filepath.Join(symPkg, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := buildManifest(symPkg, "demo", "rev1", ""); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection, got %v", err)
	}

	// Undeclared extra file inside package fails closed.
	extraPkg := t.TempDir()
	agentDir2 := filepath.Join(extraPkg, "agents", "demo")
	if err := os.MkdirAll(agentDir2, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentDir2, "agent.md"), []byte("# demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extraPkg, "stray.txt"), []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := buildManifest(extraPkg, "demo", "rev1", ""); err == nil || !strings.Contains(err.Error(), "undeclared") {
		t.Fatalf("expected undeclared file rejection, got %v", err)
	}
}
