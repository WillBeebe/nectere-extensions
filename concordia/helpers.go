// Package verifier implements the standalone Concordia federated aggregation
// verifier and zero-token witness engine in an isolated nested Go module so
// root github.com/WillBeebe/nectere-extensions keeps zero Concordia dependency.
package verifier

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/WillBeebe/nectere-extensions/concordia/internal/concordiaw5"
	"github.com/WillBeebe/nectere/sdk/exthelper"
)

// GateCheckSpec describes one deterministic pass/fail verification check.
type GateCheckSpec struct {
	Name           string   `json:"name"`
	Kind           string   `json:"kind"`
	Required       *bool    `json:"required,omitempty"`
	Argv           []string `json:"argv,omitempty"`
	WorkDir        string   `json:"work_dir,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	ExpectedExit   int      `json:"expected_exit,omitempty"`
	Path           string   `json:"path,omitempty"`
	Slot           string   `json:"slot,omitempty"`
	MinBytes       int      `json:"min_bytes,omitempty"`
	MaxBytes       int      `json:"max_bytes,omitempty"`
	MaxLines       int      `json:"max_lines,omitempty"`
	ExpectedSHA256 string   `json:"expected_sha256,omitempty"`
	MustContain    []string `json:"must_contain,omitempty"`
	MustNotContain []string `json:"must_not_contain,omitempty"`
	RequiredKeys   []string `json:"required_keys,omitempty"`
	InlineContent  string   `json:"inline_content,omitempty"`
}

// GateCheckResult captures the deterministic pass/fail evidence for one check.
type GateCheckResult struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Required   bool   `json:"required"`
	Passed     bool   `json:"passed"`
	ExitCode   int    `json:"exit_code,omitempty"`
	DurationMs int64  `json:"duration_ms"`
	Detail     string `json:"detail,omitempty"`
	Output     string `json:"output,omitempty"`
}

// GateWitnessResult is the structured output of one managed artifact-check turn.
type GateWitnessResult struct {
	SwarmID         string            `json:"swarm_id,omitempty"`
	TaskName        string            `json:"task_name,omitempty"`
	Passed          bool              `json:"passed"`
	Dissent         bool              `json:"dissent"`
	ChecksTotal     int               `json:"checks_total"`
	ChecksPassed    int               `json:"checks_passed"`
	ChecksFailed    int               `json:"checks_failed"`
	ReviewSubmitted bool              `json:"review_submitted"`
	Assessment      string            `json:"assessment"`
	Results         []GateCheckResult `json:"results"`
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func derefOr(p *bool, def bool) bool {
	if p != nil {
		return *p
	}
	return def
}

func setIfNonEmpty(m map[string]any, k, v string) {
	if v != "" {
		m[k] = v
	}
}

func boundedField(s string, maxBytes int) (val string, empty bool, tooLong bool) {
	empty = s == ""
	tooLong = len(s) > maxBytes || !utf8.ValidString(s)
	if !tooLong {
		val = s
	}
	return val, empty, tooLong
}

func clampUTF8(s string, maxBytes int) string {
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

func truncateString(s string, maxLen int) string {
	plan, err := concordiaw5.TryComputeTruncatePlan(int64(len(s)), int64(maxLen))
	if err != nil {
		if maxLen > 0 && len(s) > maxLen {
			return s[:maxLen]
		}
		return s
	}
	if !plan.NeedsTruncate {
		return s
	}
	keep := int(plan.KeepBytes)
	if keep < 0 {
		keep = 0
	}
	if keep > len(s) {
		keep = len(s)
	}
	if plan.AppendEllipsis {
		return s[:keep] + "..."
	}
	return s[:keep]
}

func countLines(s string) int {
	trimmedNewlines := 0
	if s != "" {
		trimmedNewlines = strings.Count(strings.TrimSuffix(s, "\n"), "\n")
	}
	n, err := concordiaw5.TryComputeLineCount(s == "", int64(trimmedNewlines))
	if err != nil {
		if s == "" {
			return 0
		}
		return trimmedNewlines + 1
	}
	return int(n)
}

func postWitnessReview(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName string, dissent bool, assessment string, park bool, reportHash string) error {
	args := map[string]any{"task_name": taskName, "dissent": dissent, "assessment": assessment}
	setIfNonEmpty(args, "expected_report_hash", reportHash)
	setIfNonEmpty(args, "swarm_id", swarmID)
	if park {
		args["park"] = true
	}
	_, err := client.CallMCP(ctx, "nex_witness_review", args)
	return err
}

func evaluateContentAssertions(content string, chk GateCheckSpec) error {
	wantHash := strings.ToLower(strings.TrimSpace(chk.ExpectedSHA256))
	wantHashVal, wantHashEmpty, wantHashTooLong := boundedField(wantHash, 128)
	var actualSHA string
	if !wantHashEmpty {
		sum := sha256.Sum256([]byte(content))
		actualSHA = hex.EncodeToString(sum[:])
	}

	var hasMissing bool
	var missingNeedle string
	var missingTooLong bool
	for _, needle := range chk.MustContain {
		if needle != "" && !strings.Contains(content, needle) {
			hasMissing = true
			missingNeedle, _, missingTooLong = boundedField(needle, 256)
			break
		}
	}

	var hasForbidden bool
	var forbiddenNeedle string
	var forbiddenTooLong bool
	for _, banned := range chk.MustNotContain {
		if banned != "" && strings.Contains(content, banned) {
			hasForbidden = true
			forbiddenNeedle, _, forbiddenTooLong = boundedField(banned, 256)
			break
		}
	}

	var lines int64
	if chk.MaxLines > 0 {
		lines = int64(countLines(content))
	}

	dec, err := concordiaw5.TryEvaluateContentAssertionsPolicy(concordiaw5.ContentAssertionIn{
		ContentBytes:           int64(len(content)),
		ContentLines:           lines,
		MinBytes:               int64(chk.MinBytes),
		MaxBytes:               int64(chk.MaxBytes),
		MaxLines:               int64(chk.MaxLines),
		ExpectedSha256:         wantHashVal,
		ExpectedSha256Empty:    wantHashEmpty,
		ExpectedSha256TooLong:  wantHashTooLong,
		ActualSha256:           actualSHA,
		HasMissingNeedle:       hasMissing,
		MissingNeedle:          missingNeedle,
		MissingNeedleTooLong:   missingTooLong,
		HasForbiddenNeedle:     hasForbidden,
		ForbiddenNeedle:        forbiddenNeedle,
		ForbiddenNeedleTooLong: forbiddenTooLong,
	})
	if err != nil {
		return err
	}
	if !dec.Ok {
		return errors.New(dec.Message)
	}
	return nil
}
