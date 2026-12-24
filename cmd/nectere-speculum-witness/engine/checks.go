package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/nectere/v2/exthelper"
)

// ArtifactCheckSpec mirrors helpers.GateCheckSpec for managed executable witness turns.
type ArtifactCheckSpec struct {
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

// ArtifactCheckResult captures deterministic pass/fail evidence for one managed check.
type ArtifactCheckResult struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Required   bool   `json:"required"`
	Passed     bool   `json:"passed"`
	ExitCode   int    `json:"exit_code,omitempty"`
	DurationMs int64  `json:"duration_ms"`
	Detail     string `json:"detail,omitempty"`
	Output     string `json:"output,omitempty"`
}

// ArtifactWitnessResult mirrors helpers.GateWitnessResult for managed checks turns.
type ArtifactWitnessResult struct {
	SwarmID         string                `json:"swarm_id,omitempty"`
	TaskName        string                `json:"task_name,omitempty"`
	Passed          bool                  `json:"passed"`
	Dissent         bool                  `json:"dissent"`
	ChecksTotal     int                   `json:"checks_total"`
	ChecksPassed    int                   `json:"checks_passed"`
	ChecksFailed    int                   `json:"checks_failed"`
	ReviewSubmitted bool                  `json:"review_submitted"`
	Assessment      string                `json:"assessment"`
	Results         []ArtifactCheckResult `json:"results"`
}

// handleArtifactChecks satisfies Nectere's managed executable witness contract
// (extcheck/cli.go and deliverExecutableReview). It permits ONLY artifact_check
// (inline or authenticated digest-verified MCP reads) and rejects command,
// file_exists, json_valid, and ambient filesystem path reads fail-closed.
func (e *SpeculumWitnessEngine) handleArtifactChecks(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash string, payload SpeculumWitnessPayload, reqPark bool) (exthelper.TurnResponse, error) {
	submitReview := derefOr(payload.SubmitReview, client != nil && taskName != "")
	if submitReview && (client == nil || taskName == "" || reportHash == "") {
		return exthelper.TurnResponse{Action: "error", Summary: "sidecar client, task_name, and expected_report_hash required for nex_witness_review"}, errors.New("speculum-witness: sidecar client, task_name, and expected_report_hash are required to submit nex_witness_review")
	}
	results := make([]ArtifactCheckResult, 0, len(payload.Checks))
	passedAllRequired, passedCount, failedCount, mcpCalls := true, 0, 0, 0
	for idx, chk := range payload.Checks {
		res, calls := runSpeculumArtifactCheck(ctx, client, swarmID, taskName, firstNonEmpty(chk.Name, fmt.Sprintf("check_%d", idx+1)), chk)
		mcpCalls += calls
		results = append(results, res)
		if res.Passed {
			passedCount++
		} else {
			failedCount++
			passedAllRequired = passedAllRequired && !res.Required
		}
	}
	dissent := !passedAllRequired
	assessment := formatArtifactGateAssessment(taskName, passedCount, len(results), results, payload.ChallengeNote)
	out := ArtifactWitnessResult{
		SwarmID: swarmID, TaskName: taskName, Passed: passedAllRequired, Dissent: dissent,
		ChecksTotal: len(results), ChecksPassed: passedCount, ChecksFailed: failedCount,
		Assessment: assessment, Results: results,
	}
	if submitReview {
		if err := ctx.Err(); err != nil {
			return exthelper.TurnResponse{Action: "review_failed", Summary: "context cancelled before nex_witness_review", Data: out, MCPCalls: mcpCalls}, err
		}
		if err := postWitnessReview(ctx, client, swarmID, taskName, dissent, assessment, derefOr(payload.Park, reqPark), reportHash); err != nil {
			return exthelper.TurnResponse{Action: "review_failed", Summary: "artifact checks ran but nex_witness_review failed", Data: out, MCPCalls: mcpCalls + 1}, err
		}
		mcpCalls++
		out.ReviewSubmitted = true
	}
	action := "approve"
	if dissent {
		action = "dissent"
	}
	return exthelper.TurnResponse{
		Action: action, Data: out, MCPCalls: mcpCalls,
		Summary: fmt.Sprintf("speculum-repro-witness %s on %s (%d/%d checks passed, review_submitted=%v)", action, firstNonEmpty(taskName, "<local>"), passedCount, len(results), out.ReviewSubmitted),
	}, nil
}

func runSpeculumArtifactCheck(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, name string, chk ArtifactCheckSpec) (res ArtifactCheckResult, mcpCalls int) {
	start := time.Now()
	defer func() { res.DurationMs = time.Since(start).Milliseconds() }()
	kind := strings.ToLower(strings.TrimSpace(chk.Kind))
	res = ArtifactCheckResult{Name: name, Kind: kind, Required: derefOr(chk.Required, true)}
	if kind != "artifact_check" {
		res.Detail = fmt.Sprintf("unsupported check kind %q (speculum-repro-witness allows artifact_check only)", chk.Kind)
		return
	}
	if strings.TrimSpace(chk.Path) != "" {
		res.Detail = "filesystem path reads are not permitted by speculum-repro-witness checks"
		return
	}
	var content string
	var err error
	if chk.InlineContent != "" {
		content = chk.InlineContent
	} else {
		var raw []byte
		raw, mcpCalls, err = readVerifiedMCPArtifact(ctx, client, swarmID, taskName, strings.TrimSpace(chk.Slot))
		if err == nil {
			content = string(raw)
		}
	}
	if err == nil {
		err = evaluateContentAssertions(content, chk)
	}
	if err != nil {
		res.Detail = err.Error()
		return
	}
	res.Passed = true
	res.Detail = fmt.Sprintf("artifact_check verified (%d bytes)", len(content))
	return
}

func evaluateContentAssertions(content string, chk ArtifactCheckSpec) error {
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
		if got := sha256Hex([]byte(content)); got != wantHash {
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

func readVerifiedMCPArtifact(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, slot string) ([]byte, int, error) {
	if client == nil || taskName == "" {
		return nil, 0, errors.New("artifact read requires sidecar client and task_name")
	}
	args := map[string]any{"task_name": taskName, "max_bytes": exthelper.MaxProtocolLineBytes}
	setIfNonEmpty(args, "swarm_id", swarmID)
	setIfNonEmpty(args, "slot", slot)
	callRes, err := client.CallMCP(ctx, "nex_artifact_read", args)
	if err != nil {
		return nil, 1, fmt.Errorf("nex_artifact_read(%s): %w", firstNonEmpty(slot, "default"), err)
	}
	if callRes == nil {
		return nil, 1, errors.New("missing artifact response")
	}
	item, _ := callRes.StructuredContent.(map[string]any)
	content, hasContent := item["content"].(string)
	truncated, hasTruncation := item["truncated"].(bool)
	digest, _ := item["digest"].(string)
	if !hasContent || !hasTruncation || truncated || !isLowerHex64(digest) || digest != sha256Hex([]byte(content)) {
		return nil, 1, errors.New("artifact response lacks complete digest-verified content")
	}
	return []byte(content), 1, nil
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

func formatArtifactGateAssessment(taskName string, passed, total int, results []ArtifactCheckResult, note string) string {
	var b strings.Builder
	verdict := "APPROVE"
	if slices.ContainsFunc(results, func(r ArtifactCheckResult) bool { return r.Required && !r.Passed }) {
		verdict = "DISSENT"
	}
	fmt.Fprintf(&b, "%s (%s): %d/%d checks passed for %s.", verdict, AgentName, passed, total, firstNonEmpty(taskName, "target"))
	if n := strings.TrimSpace(note); n != "" {
		b.WriteString(" " + n)
	}
	for _, r := range results {
		st := "FAIL"
		if r.Passed {
			st = "PASS"
		}
		fmt.Fprintf(&b, "\n- [%s] %s (%s, %dms): %s", st, r.Name, r.Kind, r.DurationMs, r.Detail)
	}
	return truncateString(b.String(), MaxAssessmentBytes)
}
