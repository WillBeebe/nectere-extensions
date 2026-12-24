// Command extbuild packages unsigned Nectere Extensions release directories,
// generates validated nectere-extension.json manifests, and cross-compiles
// zero-token helper binaries (including the isolated concordia sub-module)
// for darwin/linux on amd64/arm64 using thin OS adapters over Fari 5 extbuildw5.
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
	"strings"
	"unicode/utf8"

	"github.com/WillBeebe/nectere-extensions/cmd/extbuild/internal/extbuildw5"
)

type helperTarget struct {
	cmdName   string
	moduleDir string
	pkgPath   string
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

func boundedArg(s string, maxBytes int) (val string, tooLong bool, validUTF8 bool) {
	validUTF8 = utf8.ValidString(s)
	tooLong = len(s) > maxBytes
	if validUTF8 && !tooLong {
		val = s
	}
	return val, tooLong, validUTF8
}

func checkBuildErr(res extbuildw5.BuildErrorRec) error {
	if res.Ok {
		return nil
	}
	return &exitError{code: int(res.ExitCode), msg: res.Message}
}

func runCLI(args []string, stderr io.Writer) int {
	var arg1 string
	if len(args) >= 2 {
		arg1 = args[1]
	}
	modeArg, modeTooLong, modeValid := boundedArg(arg1, 64)
	cliRes, err := extbuildw5.TryDecideCliMode(int64(len(args)), modeArg, modeTooLong, modeValid)
	if err != nil {
		fmt.Fprintf(stderr, "extbuild: %v\n", err)
		return 1
	}
	if !cliRes.Ok {
		fmt.Fprintln(stderr, cliRes.Message)
		return int(cliRes.ExitCode)
	}
	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(stderr, "extbuild: getwd: %v\n", err)
		return 1
	}
	err = runBuild(buildOptions{
		repoDir: wd,
		outDir:  args[0],
		mode:    cliRes.Mode,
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
	modeStr, modeTooLong, modeValid := boundedArg(opts.mode, 64)
	outAbs := filepath.IsAbs(opts.outDir)

	var resolveErr bool
	var resolveMsg string
	var repoReal, outReal string
	var pathsOverLimit bool

	rReal, err := resolveRealPath(opts.repoDir)
	if err != nil {
		resolveErr = true
		resolveMsg = clampValidUTF8(err.Error(), 512)
	} else {
		oReal, err := resolveRealPath(opts.outDir)
		if err != nil {
			resolveErr = true
			resolveMsg = clampValidUTF8(err.Error(), 512)
		} else if len(rReal) > 4096 || len(oReal) > 4096 || !utf8.ValidString(rReal) || !utf8.ValidString(oReal) {
			pathsOverLimit = true
		} else {
			repoReal = rReal
			outReal = oReal
		}
	}

	revision := opts.revision
	var gitDirty bool
	if !opts.skipGit {
		dirty, err := gitStatusPorcelain(opts.repoDir)
		if err != nil {
			return fmt.Errorf("git status: %w", err)
		}
		gitDirty = dirty != ""
	}

	preRes, err := extbuildw5.TryValidatePreBuild(extbuildw5.PreBuildCheckIn{
		Mode:           modeStr,
		ModeTooLong:    modeTooLong,
		ModeValidUtf8:  modeValid,
		OutIsAbs:       outAbs,
		PathResolveErr: resolveErr,
		PathResolveMsg: resolveMsg,
		RepoReal:       repoReal,
		OutReal:        outReal,
		PathSep:        string(filepath.Separator),
		PathsOverLimit: pathsOverLimit,
		SkipGit:        opts.skipGit,
		GitDirty:       gitDirty,
	})
	if err != nil {
		return err
	}
	if err := checkBuildErr(preRes); err != nil {
		return err
	}

	if !opts.skipGit {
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
	emptyRes, err := extbuildw5.TryValidateOutputDirEmpty(int64(len(existing)))
	if err != nil {
		return err
	}
	if err := checkBuildErr(emptyRes); err != nil {
		return err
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
		if len(name) > 256 || !utf8.ValidString(name) {
			return fmt.Errorf("invalid package name length/encoding: %q", name)
		}
		srcDir := filepath.Join(opts.repoDir, "packages", name)
		info, statErr := os.Lstat(srcDir)
		srcIsDir := statErr == nil && info.IsDir()
		isHelper := srcIsDir && isRegularFile(filepath.Join(srcDir, "agents", name, "agent.json"))

		step, err := extbuildw5.TryPlanPackageStep(opts.mode, name, srcIsDir, isHelper)
		if err != nil {
			return err
		}
		if !step.Ok {
			return errors.New(step.Message)
		}
		if step.Skip {
			continue
		}

		dstDir := filepath.Join(opts.outDir, name)
		if err := copyPackageTree(srcDir, dstDir); err != nil {
			return fmt.Errorf("%s: copy package: %w", name, err)
		}

		manifest, err := buildManifest(dstDir, name, revision, step.ExpectedCmd)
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

		if !step.ShouldCompile {
			continue
		}
		target := helperTarget{cmdName: step.ExpectedCmd, moduleDir: step.ModuleDir, pkgPath: step.PkgPath}
		for _, plat := range step.Platforms {
			outBin := filepath.Join(dstDir, "targets", plat.Goos, plat.Goarch, "bin", target.cmdName)
			if err := os.MkdirAll(filepath.Dir(outBin), 0o755); err != nil {
				return fmt.Errorf("%s: mkdir target bin dir: %w", name, err)
			}
			if err := compile(opts.repoDir, target, plat.Goos, plat.Goarch, outBin); err != nil {
				return fmt.Errorf("%s (%s/%s): %w", name, plat.Goos, plat.Goarch, err)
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
		postRes, err := extbuildw5.TryValidatePostBuildGit(opts.skipGit, endRev == revision, dirty != "")
		if err != nil {
			return err
		}
		if err := checkBuildErr(postRes); err != nil {
			return err
		}
	}
	return nil
}

func selectPackages(repoDir, mode string) ([]string, error) {
	var names []string
	var overflow bool
	if mode != "--nectere-v2" {
		entries, err := os.ReadDir(filepath.Join(repoDir, "packages"))
		if err != nil {
			return nil, fmt.Errorf("read packages directory: %w", err)
		}
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			if len(names) >= 256 {
				overflow = true
				break
			}
			nm := ent.Name()
			if len(nm) > 256 || !utf8.ValidString(nm) {
				return nil, fmt.Errorf("invalid package directory name: %q", nm)
			}
			names = append(names, nm)
		}
	}
	plan, err := extbuildw5.TrySelectPackages(mode, names, overflow)
	if err != nil {
		return nil, err
	}
	if !plan.Ok {
		return nil, errors.New(plan.Message)
	}
	return plan.Packages, nil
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
			for i, j := 0, len(missing)-1; i < j; i, j = i+1, j-1 {
				missing[i], missing[j] = missing[j], missing[i]
			}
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

func copyPackageTree(srcDir, dstDir string) error {
	return filepath.WalkDir(srcDir, func(path string, _ fs.DirEntry, walkErr error) error {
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
	if len(name) > 256 || !utf8.ValidString(name) {
		return extensionManifest{}, fmt.Errorf("%s: package name invalid or exceeds limit", name)
	}
	if len(expectedCmd) > 128 || !utf8.ValidString(expectedCmd) {
		return extensionManifest{}, fmt.Errorf("%s: command name invalid or exceeds limit", name)
	}
	var actualFiles []string
	var actualOverflow bool
	err := filepath.WalkDir(dir, func(path string, _ fs.DirEntry, walkErr error) error {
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
			if len(relPosix) > 512 || !utf8.ValidString(relPosix) {
				return fmt.Errorf("%s: file path invalid or exceeds 512 bytes: %s", name, relPosix)
			}
			if len(actualFiles) >= 256 {
				actualOverflow = true
			} else {
				actualFiles = append(actualFiles, relPosix)
			}
		}
		return nil
	})
	if err != nil {
		return extensionManifest{}, err
	}

	hasAgentMD := isRegularFile(filepath.Join(dir, "agents", name, "agent.md"))
	hasAgentJSON := isRegularFile(filepath.Join(dir, "agents", name, "agent.json"))
	hasSkillMD := isRegularFile(filepath.Join(dir, "skills", name, "SKILL.md"))
	hasPipelineYAML := isRegularFile(filepath.Join(dir, "pipelines", "components", name+".yaml"))

	var agentCfgCmd string
	if !hasAgentMD && hasAgentJSON && !hasSkillMD && !hasPipelineYAML {
		raw, err := os.ReadFile(filepath.Join(dir, "agents", name, "agent.json"))
		if err != nil {
			return extensionManifest{}, fmt.Errorf("%s: read agent.json: %w", name, err)
		}
		var cfg agentConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return extensionManifest{}, fmt.Errorf("%s: parse agent.json: %w", name, err)
		}
		if len(cfg.CommandSpec.Command) > 256 || !utf8.ValidString(cfg.CommandSpec.Command) {
			return extensionManifest{}, fmt.Errorf("%s: command_spec.command invalid or exceeds 256 bytes", name)
		}
		agentCfgCmd = cfg.CommandSpec.Command
	}

	var supportFiles []string
	var supportOverflow bool
	if !hasAgentMD && !hasAgentJSON && hasSkillMD && !hasPipelineYAML {
		var err error
		supportFiles, supportOverflow, err = collectSupportFiles(dir, filepath.Join(dir, "skills", name), "skills/"+name+"/SKILL.md")
		if err != nil {
			return extensionManifest{}, err
		}
	} else if !hasAgentMD && !hasAgentJSON && !hasSkillMD && hasPipelineYAML {
		supportRoot := filepath.Join(dir, "pipelines", "components", name)
		if info, statErr := os.Stat(supportRoot); statErr == nil && info.IsDir() {
			var err error
			supportFiles, supportOverflow, err = collectSupportFiles(dir, supportRoot, "")
			if err != nil {
				return extensionManifest{}, err
			}
		}
	}

	plan, err := extbuildw5.TryBuildManifestPlan(extbuildw5.ManifestPlanIn{
		Name:                 name,
		NameEmpty:            name == "",
		ExpectedCmd:          expectedCmd,
		ExpectedCmdEmpty:     expectedCmd == "",
		HasAgentMd:           hasAgentMD,
		HasAgentJson:         hasAgentJSON,
		HasSkillMd:           hasSkillMD,
		HasPipelineYaml:      hasPipelineYAML,
		AgentCfgCommand:      agentCfgCmd,
		AgentCfgCmdEmpty:     agentCfgCmd == "",
		ActualFiles:          actualFiles,
		ActualFilesOverflow:  actualOverflow,
		SupportFiles:         supportFiles,
		SupportFilesOverflow: supportOverflow,
	})
	if err != nil {
		return extensionManifest{}, err
	}
	if !plan.Ok {
		return extensionManifest{}, errors.New(plan.Message)
	}

	files := make([]manifestFile, 0, len(plan.Files))
	for _, f := range plan.Files {
		files = append(files, manifestFile{
			Path:   f.Path,
			Target: f.Target,
		})
	}
	return extensionManifest{
		Schema:       int(plan.Schema),
		Name:         plan.Name,
		Version:      plan.Version,
		Revision:     revision,
		Nectere:      versionRange{Min: plan.NectereMin, MaxExclusive: plan.NectereMaxExclusive},
		Nexum:        versionRange{Min: plan.NexumMin, MaxExclusive: plan.NexumMaxExclusive},
		Capabilities: plan.Capabilities,
		Entry:        plan.Entry,
		Protocol:     int(plan.Protocol),
		Files:        files,
	}, nil
}

func collectSupportFiles(pkgRoot, supportRoot, skipRel string) ([]string, bool, error) {
	var out []string
	var overflow bool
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
		if len(relPosix) > 512 || !utf8.ValidString(relPosix) {
			return fmt.Errorf("support file path invalid or exceeds 512 bytes: %s", relPosix)
		}
		if len(out) >= 256 {
			overflow = true
		} else {
			out = append(out, relPosix)
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return out, overflow, nil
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

func clampValidUTF8(s string, maxBytes int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "?")
	}
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
