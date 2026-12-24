// Command extbuild packages unsigned Nectere Extensions release directories,
// generates validated nectere-extension.json manifests, and cross-compiles
// zero-token helper binaries (including the isolated concordia sub-module)
// for darwin/linux on amd64/arm64 using pure stdlib Go.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

const maxManifestFiles = 128

type helperTarget struct {
	cmdName   string
	moduleDir string
	pkgPath   string
}

var helperTargets = map[string]helperTarget{
	"concordia-aggregation-verifier": {cmdName: "nectere-concordia", moduleDir: "concordia", pkgPath: "./cmd/nectere-concordia"},
	"fabrica-budget-guard":           {cmdName: "nectere-fabrica-guard", pkgPath: "./cmd/nectere-fabrica-guard"},
	"fides-standing-gate":            {cmdName: "nectere-fides-gate", pkgPath: "./cmd/nectere-fides-gate"},
	"instantia-refutation-witness":   {cmdName: "nectere-instantia-witness", pkgPath: "./cmd/nectere-instantia-witness"},
	"memoria-vote-replay":            {cmdName: "nectere-memoria-replay", pkgPath: "./cmd/nectere-memoria-replay"},
	"portus-transfer-witness":        {cmdName: "nectere-portus-witness", pkgPath: "./cmd/nectere-portus-witness"},
	"speculum-repro-witness":         {cmdName: "nectere-speculum-witness", pkgPath: "./cmd/nectere-speculum-witness"},
	"throughput-pacer-daemon":        {cmdName: "nectere-pacer", pkgPath: "./cmd/nectere-pacer"},
	"zero-token-gate-witness":        {cmdName: "nectere-gate-witness", pkgPath: "./cmd/nectere-gate-witness"},
}

var witnessPackages = map[string]bool{
	"concordia-aggregation-verifier": true,
	"federated-verifier-guild":       true,
	"fides-standing-gate":            true,
	"instantia-refutation-witness":   true,
	"memoria-vote-replay":            true,
	"portus-transfer-witness":        true,
	"speculum-repro-witness":         true,
	"zero-token-gate-witness":        true,
}

// nectereV2Packages lists the 8 Nectere v2 lock-seq-4 packages:
// 5 live pinned baseline packages + 3 rebased witnesses (speculum, portus, fides).
var nectereV2Packages = []string{
	"emergent-knowledge-crystallizer",
	"federated-verifier-guild",
	"fides-standing-gate",
	"mobile-accord-concierge",
	"portus-transfer-witness",
	"speculum-repro-witness",
	"throughput-pacer-daemon",
	"zero-token-gate-witness",
}

var buildPlatforms = [][2]string{
	{"darwin", "amd64"},
	{"darwin", "arm64"},
	{"linux", "amd64"},
	{"linux", "arm64"},
}

type versionRange struct {
	Min          string `json:"min"`
	MaxExclusive string `json:"max_exclusive"`
}

type manifestFile struct {
	Path   string `json:"path"`
	Target string `json:"target,omitempty"`
	SHA256 string `json:"sha256"`
}

type extensionManifest struct {
	Schema       int            `json:"schema"`
	Name         string         `json:"name"`
	Version      string         `json:"version"`
	Revision     string         `json:"revision"`
	Nectere      versionRange   `json:"nectere"`
	Nexum        versionRange   `json:"nexum"`
	Capabilities []string       `json:"capabilities"`
	Entry        string         `json:"entry"`
	Protocol     int            `json:"protocol,omitempty"`
	Files        []manifestFile `json:"files"`
}

type agentConfig struct {
	CommandSpec struct {
		Command string `json:"command"`
	} `json:"command_spec"`
}

type buildOptions struct {
	repoDir     string
	outDir      string
	mode        string
	skipGit     bool
	revision    string
	compileFunc func(repoDir string, target helperTarget, goos, goarch, outPath string) error
}

type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

func main() {
	code := runCLI(os.Args[1:], os.Stderr)
	os.Exit(code)
}

func runCLI(args []string, stderr io.Writer) int {
	if len(args) < 1 || len(args) > 2 {
		fmt.Fprintln(stderr, "usage: extbuild <absolute-empty-output-dir> [all|--profiles-only|--nectere-v2]")
		return 2
	}
	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(stderr, "extbuild: getwd: %v\n", err)
		return 1
	}
	mode := "all"
	if len(args) == 2 {
		mode = args[1]
	}
	err = runBuild(buildOptions{
		repoDir: wd,
		outDir:  args[0],
		mode:    mode,
	})
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		var ee *exitError
		if errors.As(err, &ee) {
			return ee.code
		}
		return 1
	}
	return 0
}

func runBuild(opts buildOptions) error {
	switch opts.mode {
	case "all", "--profiles-only", "--nectere-v2":
	default:
		return &exitError{code: 2, msg: fmt.Sprintf("unsupported mode %q (want all, --profiles-only, or --nectere-v2)", opts.mode)}
	}
	if !filepath.IsAbs(opts.outDir) {
		return &exitError{code: 2, msg: "output directory must be an absolute path"}
	}
	outside, err := isOutsideRepo(opts.repoDir, opts.outDir)
	if err != nil {
		return &exitError{code: 2, msg: fmt.Sprintf("resolve output directory: %v", err)}
	}
	if !outside {
		return &exitError{code: 2, msg: "output directory must be outside the checkout"}
	}

	revision := opts.revision
	if !opts.skipGit {
		dirty, err := gitStatusPorcelain(opts.repoDir)
		if err != nil {
			return fmt.Errorf("git status: %w", err)
		}
		if dirty != "" {
			return &exitError{code: 1, msg: "dirty source tree"}
		}
		revision, err = gitHeadRevision(opts.repoDir)
		if err != nil {
			return fmt.Errorf("git rev-parse HEAD: %w", err)
		}
	}

	if err := os.MkdirAll(opts.outDir, 0o755); err != nil {
		return fmt.Errorf("mkdir output dir: %w", err)
	}
	existing, err := os.ReadDir(opts.outDir)
	if err != nil {
		return fmt.Errorf("read output dir: %w", err)
	}
	if len(existing) > 0 {
		return &exitError{code: 2, msg: "output directory must be empty"}
	}

	pkgNames, err := selectPackages(opts.repoDir, opts.mode)
	if err != nil {
		return err
	}

	compile := opts.compileFunc
	if compile == nil {
		compile = compileHelperBinary
	}

	for _, name := range pkgNames {
		srcDir := filepath.Join(opts.repoDir, "packages", name)
		info, err := os.Lstat(srcDir)
		if err != nil || !info.IsDir() {
			return fmt.Errorf("missing package: packages/%s", name)
		}
		isHelper := isRegularFile(filepath.Join(srcDir, "agents", name, "agent.json"))
		if opts.mode == "--profiles-only" && isHelper {
			continue
		}

		dstDir := filepath.Join(opts.outDir, name)
		if err := copyPackageTree(srcDir, dstDir); err != nil {
			return fmt.Errorf("%s: copy package: %w", name, err)
		}

		target, mapped := helperTargets[name]
		if !mapped && isHelper {
			return fmt.Errorf("unmapped helper package: %s", name)
		}

		manifest, err := buildManifest(dstDir, name, revision, target.cmdName)
		if err != nil {
			return err
		}
		manifestBytes, err := marshalManifest(manifest)
		if err != nil {
			return fmt.Errorf("%s: encode manifest: %w", name, err)
		}
		if err := os.WriteFile(filepath.Join(dstDir, "nectere-extension.json"), manifestBytes, 0o644); err != nil {
			return fmt.Errorf("%s: write manifest: %w", name, err)
		}

		if !mapped {
			continue
		}
		for _, plat := range buildPlatforms {
			goos, goarch := plat[0], plat[1]
			outBin := filepath.Join(dstDir, "targets", goos, goarch, "bin", target.cmdName)
			if err := os.MkdirAll(filepath.Dir(outBin), 0o755); err != nil {
				return fmt.Errorf("%s: mkdir target bin dir: %w", name, err)
			}
			if err := compile(opts.repoDir, target, goos, goarch, outBin); err != nil {
				return fmt.Errorf("%s (%s/%s): %w", name, goos, goarch, err)
			}
		}
	}

	if !opts.skipGit {
		endRev, err := gitHeadRevision(opts.repoDir)
		if err != nil {
			return fmt.Errorf("git rev-parse HEAD (post-build): %w", err)
		}
		dirty, err := gitStatusPorcelain(opts.repoDir)
		if err != nil {
			return fmt.Errorf("git status (post-build): %w", err)
		}
		if endRev != revision || dirty != "" {
			return &exitError{code: 1, msg: "source changed during build"}
		}
	}
	return nil
}

func selectPackages(repoDir, mode string) ([]string, error) {
	if mode == "--nectere-v2" {
		return slices.Clone(nectereV2Packages), nil
	}
	entries, err := os.ReadDir(filepath.Join(repoDir, "packages"))
	if err != nil {
		return nil, fmt.Errorf("read packages directory: %w", err)
	}
	var names []string
	for _, ent := range entries {
		if ent.IsDir() {
			names = append(names, ent.Name())
		}
	}
	slices.Sort(names)
	return names, nil
}

func resolveRealPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	var missing []string
	cur := abs
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			slices.Reverse(missing)
			return filepath.Join(append([]string{resolved}, missing...)...), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		missing = append(missing, filepath.Base(cur))
		cur = parent
	}
}

func isOutsideRepo(repoDir, outDir string) (bool, error) {
	repoReal, err := resolveRealPath(repoDir)
	if err != nil {
		return false, err
	}
	outReal, err := resolveRealPath(outDir)
	if err != nil {
		return false, err
	}
	if outReal == repoReal || strings.HasPrefix(outReal, repoReal+string(filepath.Separator)) {
		return false, nil
	}
	return true, nil
}

func copyPackageTree(srcDir, dstDir string) error {
	return filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || (!info.IsDir() && !info.Mode().IsRegular()) {
			return fmt.Errorf("unsafe symlink or non-regular entry: %s", filepath.ToSlash(rel))
		}
		target := dstDir
		if rel != "." {
			target = filepath.Join(dstDir, rel)
		}
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, info.Mode().Perm())
	})
}

func buildManifest(dir, name, revision, expectedCmd string) (extensionManifest, error) {
	var actualFiles []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == dir {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		relPosix := filepath.ToSlash(rel)
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || (!info.IsDir() && !info.Mode().IsRegular()) {
			return fmt.Errorf("%s: unsafe symlink or non-regular entry: %s", name, relPosix)
		}
		if info.Mode().IsRegular() {
			actualFiles = append(actualFiles, relPosix)
		}
		return nil
	})
	if err != nil {
		return extensionManifest{}, err
	}
	slices.Sort(actualFiles)

	type candidate struct {
		cap  string
		path string
	}
	candidates := []candidate{
		{"agent", filepath.Join(dir, "agents", name, "agent.md")},
		{"zero-token-helper", filepath.Join(dir, "agents", name, "agent.json")},
		{"skill", filepath.Join(dir, "skills", name, "SKILL.md")},
		{"pipeline-component", filepath.Join(dir, "pipelines", "components", name+".yaml")},
	}
	var matched []candidate
	for _, c := range candidates {
		if isRegularFile(c.path) {
			matched = append(matched, c)
		}
	}
	if len(matched) != 1 {
		return extensionManifest{}, fmt.Errorf("%s: expected exactly one primary entrypoint, found %d", name, len(matched))
	}

	primary := matched[0].cap
	entryAbs := matched[0].path
	entryRelPath, err := filepath.Rel(dir, entryAbs)
	if err != nil {
		return extensionManifest{}, err
	}
	entryRel := filepath.ToSlash(entryRelPath)

	caps := []string{primary}
	if witnessPackages[name] {
		if primary != "agent" && primary != "zero-token-helper" {
			return extensionManifest{}, fmt.Errorf("%s: verifier/witness requires agent or zero-token-helper primary capability", name)
		}
		caps = append(caps, "verifier/witness")
	}

	manifest := extensionManifest{
		Schema:       1,
		Name:         name,
		Version:      "2.0.0",
		Revision:     revision,
		Nectere:      versionRange{Min: "2.0.0", MaxExclusive: "3.0.0"},
		Nexum:        versionRange{Min: "3.9.0", MaxExclusive: "4.0.0"},
		Capabilities: caps,
		Entry:        entryRel,
	}

	files := []manifestFile{{Path: entryRel, SHA256: ""}}
	declared := map[string]bool{entryRel: true}

	switch {
	case primary == "zero-token-helper":
		manifest.Protocol = 1
		raw, err := os.ReadFile(entryAbs)
		if err != nil {
			return extensionManifest{}, fmt.Errorf("%s: read agent.json: %w", name, err)
		}
		var cfg agentConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return extensionManifest{}, fmt.Errorf("%s: parse agent.json: %w", name, err)
		}
		wantCmd := "bin/" + expectedCmd
		if expectedCmd == "" || cfg.CommandSpec.Command != wantCmd {
			return extensionManifest{}, fmt.Errorf("%s: command_spec.command %q does not match %q", name, cfg.CommandSpec.Command, wantCmd)
		}
		for _, plat := range buildPlatforms {
			files = append(files, manifestFile{
				Path:   cfg.CommandSpec.Command,
				Target: plat[0] + "/" + plat[1],
				SHA256: "",
			})
		}
	case expectedCmd != "":
		return extensionManifest{}, fmt.Errorf("%s: non-helper package unexpectedly mapped to command %q", name, expectedCmd)
	case primary == "skill":
		supportRoot := filepath.Join(dir, "skills", name)
		supportFiles, err := collectSupportFiles(dir, supportRoot, entryRel)
		if err != nil {
			return extensionManifest{}, err
		}
		for _, rel := range supportFiles {
			files = append(files, manifestFile{Path: rel, SHA256: ""})
			declared[rel] = true
		}
	case primary == "pipeline-component":
		supportRoot := filepath.Join(dir, "pipelines", "components", name)
		if info, err := os.Stat(supportRoot); err == nil && info.IsDir() {
			supportFiles, err := collectSupportFiles(dir, supportRoot, "")
			if err != nil {
				return extensionManifest{}, err
			}
			for _, rel := range supportFiles {
				files = append(files, manifestFile{Path: rel, SHA256: ""})
				declared[rel] = true
			}
		}
	}

	var unexpected []string
	for _, rel := range actualFiles {
		if !declared[rel] {
			unexpected = append(unexpected, rel)
		}
	}
	if len(unexpected) > 0 {
		return extensionManifest{}, fmt.Errorf("%s: unexpected undeclared files: %v", name, unexpected)
	}
	if len(files) > maxManifestFiles {
		return extensionManifest{}, fmt.Errorf("%s: too many files (%d > %d)", name, len(files), maxManifestFiles)
	}
	manifest.Files = files
	return manifest, nil
}

func collectSupportFiles(pkgRoot, supportRoot, skipRel string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(supportRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(pkgRoot, path)
		if err != nil {
			return err
		}
		relPosix := filepath.ToSlash(rel)
		if relPosix == skipRel {
			return nil
		}
		out = append(out, relPosix)
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.Sort(out)
	return out, nil
}

func marshalManifest(m extensionManifest) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func compileHelperBinary(repoDir string, target helperTarget, goos, goarch, outPath string) error {
	buildDir := repoDir
	if target.moduleDir != "" {
		buildDir = filepath.Join(repoDir, target.moduleDir)
	}
	cmd := exec.Command(
		"go", "build",
		"-mod=readonly",
		"-trimpath",
		"-buildvcs=true",
		"-ldflags=-s -w",
		"-o", outPath,
		target.pkgPath,
	)
	cmd.Dir = buildDir
	cmd.Env = append(os.Environ(),
		"GOWORK=off",
		"CGO_ENABLED=0",
		"GOOS="+goos,
		"GOARCH="+goarch,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("go build %s (dir=%s): %w\n%s", target.pkgPath, buildDir, err, string(out))
	}
	return nil
}

func gitStatusPorcelain(repoDir string) (string, error) {
	cmd := exec.Command("git", "status", "--porcelain")
	cmd.Dir = repoDir
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func gitHeadRevision(repoDir string) (string, error) {
	cmd := exec.Command("git", "rev-parse", "HEAD")
	cmd.Dir = repoDir
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func isRegularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}
