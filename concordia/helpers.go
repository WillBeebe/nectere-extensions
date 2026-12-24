// Package verifier implements the standalone Concordia federated aggregation
// verifier and zero-token witness engine in an isolated nested Go module so
// root github.com/WillBeebe/nectere-extensions keeps zero Concordia dependency.
package verifier

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/WillBeebe/nectere/v2/exthelper"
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

func truncateString(s string, maxLen int) string {
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}

func countLines(s string) int {
	if s == "" {
		return 0
	}
	return strings.Count(strings.TrimSuffix(s, "\n"), "\n") + 1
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
	if chk.MinBytes > 0 && len(content) < chk.MinBytes {
		return fmt.Errorf("size %d < min_bytes %d", len(content), chk.MinBytes)
	}
	if chk.MaxBytes > 0 && len(content) > chk.MaxBytes {
		return fmt.Errorf("size %d > max_bytes %d", len(content), chk.MaxBytes)
	}
	if chk.MaxLines > 0 {
		if lines := countLines(content); lines > chk.MaxLines {
			return fmt.Errorf("lines %d > max_lines %d", lines, chk.MaxLines)
		}
	}
	if wantHash := strings.ToLower(strings.TrimSpace(chk.ExpectedSHA256)); wantHash != "" {
		sum := sha256.Sum256([]byte(content))
		if got := hex.EncodeToString(sum[:]); got != wantHash {
			return fmt.Errorf("sha256 mismatch: got %s want %s", got, wantHash)
		}
	}
	for _, needle := range chk.MustContain {
		if needle != "" && !strings.Contains(content, needle) {
			return fmt.Errorf("output missing required substring %q", needle)
		}
	}
	for _, banned := range chk.MustNotContain {
		if banned != "" && strings.Contains(content, banned) {
			return fmt.Errorf("output contains forbidden substring %q", banned)
		}
	}
	return nil
}
