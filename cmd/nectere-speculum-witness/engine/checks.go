package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/WillBeebe/nectere-extensions/cmd/nectere-speculum-witness/engine/internal/speculumw5/speculumcore"
	"github.com/WillBeebe/nectere/sdk/exthelper"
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
	return runArtifactChecksTurn(ctx, client, swarmID, taskName, reportHash, payload.Checks, payload.SubmitReview, payload.Park, payload.ChallengeNote, reqPark, AgentName, "speculum-witness")
}

func runArtifactChecksTurn(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash string, checks []ArtifactCheckSpec, submitReviewPtr, parkPtr *bool, note string, reqPark bool, agentLabel, errPrefix string) (exthelper.TurnResponse, error) {
	pre, err := speculumcore.TryPrecheckSpeculumVerify(speculumcore.VerifyPrecheckIn{
		HasClient: client != nil, TaskNameEmpty: taskName == "", ReportHashEmpty: reportHash == "",
		SubmitReviewSet: submitReviewPtr != nil, SubmitReviewVal: submitReviewPtr != nil && *submitReviewPtr,
		HasJob: false, RequireFilesSet: true, RequireFilesVal: false,
		SharedPathEmpty: true, OwnerPathEmpty: true, WitnessPathEmpty: true,
	})
	if err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "fari precheck failed"}, fariInternalError("speculumcore", "PrecheckSpeculumVerify", err)
	}
	if pre.FatalTurn {
		return exthelper.TurnResponse{Action: "error", Summary: pre.FatalSummary}, errors.New(strings.ReplaceAll(pre.FatalErr, "speculum-witness", errPrefix))
	}
	submitReview := pre.SubmitReview

	results := make([]ArtifactCheckResult, 0, len(checks))
	tallyIn := make([]speculumcore.CheckTallyItemIn, 0, len(checks))
	mcpCalls := 0
	for idx, chk := range checks {
		res, calls := runArtifactCheckWithLabel(ctx, client, swarmID, taskName, firstNonEmpty(chk.Name, fmt.Sprintf("check_%d", idx+1)), chk, agentLabel)
		mcpCalls += calls
		results = append(results, res)
		tallyIn = append(tallyIn, speculumcore.CheckTallyItemIn{Required: res.Required, Passed: res.Passed})
	}
	var tally speculumcore.CheckTallyOut
	if len(tallyIn) == 0 {
		var err error
		tally, err = speculumcore.TryEvalChecksTally(nil, false)
		if err != nil {
			return exthelper.TurnResponse{Action: "error", Summary: "fari tally failed"}, fariInternalError("speculumcore", "EvalChecksTally", err)
		}
	} else {
		tally = speculumcore.CheckTallyOut{Ok: true, Verdict: "APPROVE"}
		for start := 0; start < len(tallyIn); start += 1024 {
			end := min(start+1024, len(tallyIn))
			var err error
			tally, err = speculumcore.TryEvalChecksTallyChunk(tally, tallyIn[start:end])
			if err != nil {
				return exthelper.TurnResponse{Action: "error", Summary: "fari tally failed"}, fariInternalError("speculumcore", "EvalChecksTallyChunk", err)
			}
		}
	}
	if !tally.Ok {
		return exthelper.TurnResponse{Action: "error", Summary: "fari tally failed"}, fmt.Errorf("%s: checks tally failed", errPrefix)
	}
	passedCount := int(tally.Passed)
	failedCount := int(tally.Total - tally.Passed)
	dissent := tally.Dissent
	assessment := formatGateAssessmentForLabel(agentLabel, taskName, passedCount, len(results), results, note, dissent)
	out := ArtifactWitnessResult{
		SwarmID: swarmID, TaskName: taskName, Passed: !dissent, Dissent: dissent,
		ChecksTotal: len(results), ChecksPassed: passedCount, ChecksFailed: failedCount,
		Assessment: assessment, Results: results,
	}
	if submitReview {
		if err := ctx.Err(); err != nil {
			return exthelper.TurnResponse{Action: "review_failed", Summary: "context cancelled before nex_witness_review", Data: out, MCPCalls: mcpCalls}, err
		}
		if err := postWitnessReview(ctx, client, swarmID, taskName, dissent, assessment, derefOr(parkPtr, reqPark), reportHash); err != nil {
			return exthelper.TurnResponse{Action: "review_failed", Summary: "artifact checks ran but nex_witness_review failed", Data: out, MCPCalls: mcpCalls + 1}, err
		}
		mcpCalls++
		out.ReviewSubmitted = true
	}
	action := strings.ToLower(tally.Verdict)
	summaryLabel := agentLabel
	if errPrefix == "conspectus-witness" {
		summaryLabel = errPrefix
	}
	return exthelper.TurnResponse{
		Action: action, Data: out, MCPCalls: mcpCalls,
		Summary: fmt.Sprintf("%s %s on %s (%d/%d checks passed, review_submitted=%v)", summaryLabel, action, firstNonEmpty(taskName, "<local>"), passedCount, len(results), out.ReviewSubmitted),
	}, nil
}

func runSpeculumArtifactCheck(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, name string, chk ArtifactCheckSpec) (res ArtifactCheckResult, mcpCalls int) {
	return runArtifactCheckWithLabel(ctx, client, swarmID, taskName, name, chk, AgentName)
}

func runArtifactCheckWithLabel(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, name string, chk ArtifactCheckSpec, label string) (res ArtifactCheckResult, mcpCalls int) {
	start := time.Now()
	defer func() { res.DurationMs = time.Since(start).Milliseconds() }()
	kind := strings.ToLower(strings.TrimSpace(chk.Kind))
	res = ArtifactCheckResult{Name: name, Kind: kind, Required: derefOr(chk.Required, true)}
	kStr, kEmpty, kTooLong, kUTF8 := prepBoundedStr(kind, 64)
	specErr, ferr := speculumcore.TryValidateArtifactCheckSpec(kStr, kEmpty, kTooLong, kUTF8, strings.TrimSpace(chk.Path) == "")
	if ferr != nil {
		res.Detail = fariInternalError("speculumcore", "ValidateArtifactCheckSpec", ferr).Error()
		return
	}
	if !specErr.Ok {
		switch specErr.Code {
		case "unsupported_kind":
			res.Detail = fmt.Sprintf("unsupported check kind %q (%s allows artifact_check only)", chk.Kind, label)
		case "path_forbidden":
			res.Detail = fmt.Sprintf("filesystem path reads are not permitted by %s checks", label)
		default:
			res.Detail = specErr.Message
		}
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
	lines := countLines(content)
	actualSHA := sha256Hex([]byte(content))
	wantSHA := strings.ToLower(strings.TrimSpace(chk.ExpectedSHA256))
	wsStr, wsEmpty, wsTooLong, wsUTF8 := prepBoundedStr(wantSHA, 128)
	var firstMissing, firstBanned string
	for _, needle := range chk.MustContain {
		if needle != "" && !strings.Contains(content, needle) {
			firstMissing = needle
			break
		}
	}
	for _, banned := range chk.MustNotContain {
		if banned != "" && strings.Contains(content, banned) {
			firstBanned = banned
			break
		}
	}
	res, err := speculumcore.TryEvaluateContentAssertions(speculumcore.ContentAssertIn{
		ContentBytes: int64(len(content)), ContentLines: int64(lines), ActualSha256: actualSHA,
		MinBytes: int64(chk.MinBytes), MaxBytes: int64(chk.MaxBytes), MaxLines: int64(chk.MaxLines),
		ExpectedSha256Lower: wsStr, ExpectedShaEmpty: wsEmpty, ExpectedShaTooLong: wsTooLong, ExpectedShaUtf8Ok: wsUTF8,
		MissingRequiredSubstr: firstMissing != "", MissingSubstrEmpty: firstMissing == "",
		FoundBannedSubstr: firstBanned != "", BannedSubstrEmpty: firstBanned == "",
	})
	if err != nil {
		return fariInternalError("speculumcore", "EvaluateContentAssertions", err)
	}
	if res.Ok {
		return nil
	}
	switch res.Code {
	case "min_bytes":
		return fmt.Errorf("size %d < min_bytes %d", len(content), chk.MinBytes)
	case "max_bytes":
		return fmt.Errorf("size %d > max_bytes %d", len(content), chk.MaxBytes)
	case "max_lines":
		return fmt.Errorf("lines %d > max_lines %d", lines, chk.MaxLines)
	case "sha256_mismatch":
		return fmt.Errorf("sha256 mismatch: got %s want %s", actualSHA, wantSHA)
	case "must_contain":
		return fmt.Errorf("output missing required substring %q", firstMissing)
	case "must_not_contain":
		return fmt.Errorf("output contains forbidden substring %q", firstBanned)
	default:
		return errors.New(res.Message)
	}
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

func formatGateAssessmentForLabel(label, taskName string, passed, total int, results []ArtifactCheckResult, note string, dissent bool) string {
	var b strings.Builder
	verdict := "APPROVE"
	if dissent {
		verdict = "DISSENT"
	}
	fmt.Fprintf(&b, "%s (%s): %d/%d checks passed for %s.", verdict, label, passed, total, firstNonEmpty(taskName, "target"))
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
