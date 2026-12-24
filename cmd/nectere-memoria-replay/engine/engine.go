package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/nectere/v2/exthelper"
)

// MemoriaCheckSpec mirrors Nectere's managed executable witness check wire schema.
type MemoriaCheckSpec struct {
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

// MemoriaCheckResult captures deterministic pass/fail evidence for one witness check.
type MemoriaCheckResult struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Required   bool   `json:"required"`
	Passed     bool   `json:"passed"`
	ExitCode   int    `json:"exit_code,omitempty"`
	DurationMs int64  `json:"duration_ms"`
	Detail     string `json:"detail,omitempty"`
	Output     string `json:"output,omitempty"`
}

// MemoriaWitnessResult is the structured output of one managed artifact_check turn.
type MemoriaWitnessResult struct {
	SwarmID         string               `json:"swarm_id,omitempty"`
	TaskName        string               `json:"task_name,omitempty"`
	Passed          bool                 `json:"passed"`
	Dissent         bool                 `json:"dissent"`
	ChecksTotal     int                  `json:"checks_total"`
	ChecksPassed    int                  `json:"checks_passed"`
	ChecksFailed    int                  `json:"checks_failed"`
	ReviewSubmitted bool                 `json:"review_submitted"`
	Assessment      string               `json:"assessment"`
	Results         []MemoriaCheckResult `json:"results"`
}

// MemoriaWriterPacket represents one contributor's 12-observation packet (memory.cjs).
type MemoriaWriterPacket struct {
	Schema string  `json:"schema"`
	Group  string  `json:"group"`
	ID     string  `json:"id"`
	Counts []int64 `json:"counts"`
}

// MemoriaHandoffQuery represents one student handoff evaluation query.
type MemoriaHandoffQuery struct {
	Room                 int       `json:"room"`
	ExpectedRoom         *int      `json:"expected_room,omitempty"`
	Cell                 *int      `json:"cell,omitempty"`
	History              string    `json:"history"`
	Logits               []float64 `json:"logits"`
	Temperature          *float64  `json:"temperature,omitempty"`
	ClaimedPrediction    string    `json:"claimed_prediction,omitempty"`
	ClaimedProbabilities []float64 `json:"claimed_probabilities,omitempty"`
	Answer               *int      `json:"answer,omitempty"`
}

// MemoriaReplayPayload configures one deterministic Memoria replay or managed witness turn.
type MemoriaReplayPayload struct {
	Action             string             `json:"action,omitempty"`
	SwarmID            string             `json:"swarm_id,omitempty"`
	TaskName           string             `json:"task_name,omitempty"`
	ExpectedReportHash string             `json:"expected_report_hash,omitempty"`
	SubmitReview       *bool              `json:"submit_review,omitempty"`
	Park               *bool              `json:"park,omitempty"`
	ChallengeNote      string             `json:"challenge_note,omitempty"`
	Slot               string             `json:"slot,omitempty"`
	Checks             []MemoriaCheckSpec `json:"checks,omitempty"`

	// verify_pool parameters
	PoolRoot            string                `json:"pool_root,omitempty"`
	Group               string                `json:"group,omitempty"`
	Version             string                `json:"version,omitempty"`
	ExpectedVersion     string                `json:"expected_version,omitempty"`
	ExpectedPrevious    MemoriaNullableString `json:"expected_previous,omitzero"`
	ExpectedBase        MemoriaNullableString `json:"expected_base,omitzero"`
	ExpectedSchema      string                `json:"expected_schema,omitempty"`
	ExpectedRegistrySHA string                `json:"expected_registry_sha256,omitempty"`
	Snapshot            json.RawMessage       `json:"snapshot,omitempty"`
	SnapshotBase64      string                `json:"snapshot_base64,omitempty"`
	Registry            json.RawMessage       `json:"registry,omitempty"`
	RegistryBase64      string                `json:"registry_base64,omitempty"`
	Packets             []MemoriaWriterPacket `json:"packets,omitempty"`
	VerifyChain         bool                  `json:"verify_chain,omitempty"`
	History             string                `json:"history,omitempty"`

	// score_precision parameters
	Counts          []int64 `json:"counts,omitempty"`
	RequestedDigits *int    `json:"requested_digits,omitempty"`
	AllowAbstain    bool    `json:"allow_abstain,omitempty"`

	// evaluate_handoff parameters
	VoteSnapshot         json.RawMessage       `json:"vote_snapshot,omitempty"`
	VoteSnapshotBase64   string                `json:"vote_snapshot_base64,omitempty"`
	VoteSnapshotPath     string                `json:"vote_snapshot_path,omitempty"`
	VoteSnapshotSHA256   string                `json:"vote_snapshot_sha256,omitempty"`
	ExpectedSource       string                `json:"expected_source,omitempty"`
	Room                 *int                  `json:"room,omitempty"`
	ExpectedRoom         *int                  `json:"expected_room,omitempty"`
	Cell                 *int                  `json:"cell,omitempty"`
	Logits               []float64             `json:"logits,omitempty"`
	Temperature          *float64              `json:"temperature,omitempty"`
	ClaimedPrediction    string                `json:"claimed_prediction,omitempty"`
	ClaimedProbabilities []float64             `json:"claimed_probabilities,omitempty"`
	Answer               *int                  `json:"answer,omitempty"`
	Queries              []MemoriaHandoffQuery `json:"queries,omitempty"`
}

// MemoriaPoolResult captures deterministic verification and optional packet-replay output.
type MemoriaPoolResult struct {
	Group               string                  `json:"group"`
	Schema              string                  `json:"schema"`
	Version             string                  `json:"version,omitempty"`
	Previous            *string                 `json:"previous"`
	RegistrySHA256      string                  `json:"registry_sha256,omitempty"`
	Writers             int64                   `json:"writers"`
	WriterIDs           []string                `json:"writer_ids,omitempty"`
	Counts              [MemoriaCells]int64     `json:"counts"`
	ChainDepth          int                     `json:"chain_depth,omitempty"`
	PacketsReplayed     int                     `json:"packets_replayed,omitempty"`
	ReplayedVersion     string                  `json:"replayed_version,omitempty"`
	ReplayedRegistrySHA string                  `json:"replayed_registry_sha256,omitempty"`
	ReplayedWriters     int64                   `json:"replayed_writers,omitempty"`
	Query               *MemoriaCollectiveQuery `json:"query,omitempty"`
}

// MemoriaPrecisionResult captures deterministic precision.places(a,b,c) scoring output.
type MemoriaPrecisionResult struct {
	Counts      [3]int64  `json:"counts"`
	Total       int64     `json:"total"`
	AutoPlaces  int       `json:"auto_places"`
	Places      int       `json:"places"`
	Abstain     bool      `json:"abstain"`
	Unique      bool      `json:"unique"`
	Leader      string    `json:"leader,omitempty"`
	Rates       [3]int64  `json:"rates,omitempty"`
	Percentages [3]string `json:"percentages,omitempty"`
	Prompt      string    `json:"prompt,omitempty"`
}

// MemoriaHandoffQueryResult captures one student-teacher handoff evaluation including
// paired swapped-room comparison.
type MemoriaHandoffQueryResult struct {
	Read               MemoriaHandoffRead `json:"read"`
	SwappedRoom        int                `json:"swapped_room"`
	SwappedPrediction  string             `json:"swapped_prediction"`
	SwappedProbs       [3]float64         `json:"swapped_probabilities"`
	DiffersFromSwapped bool               `json:"differs_from_swapped"`
	TeacherPrediction  string             `json:"teacher_prediction"`
	DiffersFromTeacher bool               `json:"differs_from_teacher"`
	BarePrediction     string             `json:"bare_prediction"`
	Correct            *bool              `json:"correct,omitempty"`
	SwappedCorrect     *bool              `json:"swapped_correct,omitempty"`
	LogLoss            *float64           `json:"log_loss,omitempty"`
}

// MemoriaHandoffResult captures vote snapshot verification and frozen T=8 handoff scoring.
type MemoriaHandoffResult struct {
	Snapshot                MemoriaVoteSnapshotInfo     `json:"snapshot"`
	Temperature             float64                     `json:"temperature"`
	FrozenTemp              bool                        `json:"frozen_temperature"`
	QueriesTotal            int                         `json:"queries_total"`
	DiffersFromSwappedCount int                         `json:"differs_from_swapped_count"`
	DiffersFromTeacherCount int                         `json:"differs_from_teacher_count"`
	TieCount                int                         `json:"tie_count"`
	CorrectCount            *int                        `json:"correct_count,omitempty"`
	SwappedCorrectCount     *int                        `json:"swapped_correct_count,omitempty"`
	MeanLogLoss             *float64                    `json:"mean_log_loss,omitempty"`
	Primary                 *MemoriaHandoffQueryResult  `json:"primary,omitempty"`
	Results                 []MemoriaHandoffQueryResult `json:"results,omitempty"`
}

// MemoriaReplayResult is the structured output of one Memoria replay turn.
type MemoriaReplayResult struct {
	Action          string                  `json:"action"`
	MethodDomain    string                  `json:"method_domain"`
	SwarmID         string                  `json:"swarm_id,omitempty"`
	TaskName        string                  `json:"task_name,omitempty"`
	Passed          bool                    `json:"passed"`
	Dissent         bool                    `json:"dissent"`
	Abstain         bool                    `json:"abstain,omitempty"`
	Pool            *MemoriaPoolResult      `json:"pool,omitempty"`
	Precision       *MemoriaPrecisionResult `json:"precision,omitempty"`
	Handoff         *MemoriaHandoffResult   `json:"handoff,omitempty"`
	ReviewSubmitted bool                    `json:"review_submitted"`
	Assessment      string                  `json:"assessment,omitempty"`
	Error           string                  `json:"error,omitempty"`
}

// MemoriaReplayEngine implements the zero-token extension "memoria-vote-replay".
type MemoriaReplayEngine struct{}

// NewMemoriaReplayEngine constructs a deterministic Memoria replay and witness engine.
func NewMemoriaReplayEngine() *MemoriaReplayEngine { return &MemoriaReplayEngine{} }

func (e *MemoriaReplayEngine) Name() string { return memoriaAgentName }

func (e *MemoriaReplayEngine) Capabilities() []string {
	return []string{"verify_pool", "score_precision", "evaluate_handoff", "artifact_check", "nex_witness_review"}
}

func (e *MemoriaReplayEngine) HandleTurn(ctx context.Context, client exthelper.SidecarClient, auth exthelper.ExecAuthEnvelope, req exthelper.TurnRequest) (exthelper.TurnResponse, error) {
	rawPayload := bytes.TrimSpace(req.Payload)
	if len(rawPayload) == 0 {
		if p := strings.TrimSpace(req.Prompt); strings.HasPrefix(p, "{") {
			rawPayload = []byte(p)
		}
	}
	if len(rawPayload) == 0 {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "memoria-vote-replay payload is required"}, errors.New("memoria-vote-replay: payload is required (fail closed)")
	}
	var payload MemoriaReplayPayload
	if err := memoriaDecodeEnvelope(rawPayload, &payload); err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "invalid memoria-vote-replay payload"}, fmt.Errorf("memoria-vote-replay: parse payload: %w", err)
	}

	swarmID := firstNonEmpty(payload.SwarmID, req.SwarmID, auth.SwarmID)
	taskName := firstNonEmpty(payload.TaskName, req.TaskName)
	wsRoot := firstNonEmpty(req.WorkspaceRoot, auth.WorkspaceRoot)
	reportHash := strings.TrimSpace(payload.ExpectedReportHash)
	action := strings.ToLower(strings.TrimSpace(payload.Action))

	if action != "" && len(payload.Checks) > 0 {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "cannot combine action and checks"}, errors.New("memoria-vote-replay: cannot combine action and checks in one turn")
	}
	if action == "" && len(payload.Checks) == 0 {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "action or checks is required"}, errors.New("memoria-vote-replay: action or checks is required (fail closed)")
	}
	if action == "" {
		return e.handleArtifactChecks(ctx, client, swarmID, taskName, reportHash, payload, req.Park)
	}

	switch action {
	case "verify_pool":
		return e.handleVerifyPool(ctx, client, swarmID, taskName, wsRoot, reportHash, payload, req.Park)
	case "score_precision":
		return e.handleScorePrecision(ctx, client, swarmID, taskName, reportHash, payload, req.Park)
	case "evaluate_handoff":
		return e.handleEvaluateHandoff(ctx, client, swarmID, taskName, wsRoot, reportHash, payload, req.Park)
	default:
		return exthelper.TurnResponse{Action: "error", Summary: "unsupported memoria-vote-replay action"}, fmt.Errorf("memoria-vote-replay: unsupported action %q", payload.Action)
	}
}

func (e *MemoriaReplayEngine) handleVerifyPool(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, wsRoot, reportHash string, payload MemoriaReplayPayload, reqPark bool) (exthelper.TurnResponse, error) {
	submitReview := derefOr(payload.SubmitReview, client != nil && taskName != "")
	if submitReview && (client == nil || taskName == "" || reportHash == "") {
		return exthelper.TurnResponse{Action: "error", Summary: "sidecar client, task_name, and expected_report_hash required for nex_witness_review"}, errors.New("memoria-vote-replay: sidecar client, task_name, and expected_report_hash are required to submit nex_witness_review")
	}
	out := MemoriaReplayResult{Action: "verify_pool", MethodDomain: MemoriaMethodDomain, SwarmID: swarmID, TaskName: taskName}
	poolRes, mcpCalls, verifyErr := executeVerifyPool(ctx, client, swarmID, taskName, wsRoot, payload)
	out.Pool = poolRes
	return finishMemoriaTurn(ctx, client, swarmID, taskName, reportHash, "verify_pool", out, verifyErr, mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
}

func (e *MemoriaReplayEngine) handleScorePrecision(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash string, payload MemoriaReplayPayload, reqPark bool) (exthelper.TurnResponse, error) {
	submitReview := derefOr(payload.SubmitReview, client != nil && taskName != "")
	if submitReview && (client == nil || taskName == "" || reportHash == "") {
		return exthelper.TurnResponse{Action: "error", Summary: "sidecar client, task_name, and expected_report_hash required for nex_witness_review"}, errors.New("memoria-vote-replay: sidecar client, task_name, and expected_report_hash are required to submit nex_witness_review")
	}
	out := MemoriaReplayResult{Action: "score_precision", MethodDomain: MemoriaMethodDomain, SwarmID: swarmID, TaskName: taskName}
	precRes, mcpCalls, verifyErr := executeScorePrecision(ctx, client, swarmID, taskName, payload)
	out.Precision = precRes
	if precRes != nil && precRes.Abstain {
		out.Abstain = true
		if verifyErr == nil && !payload.AllowAbstain {
			verifyErr = errors.New("memoria: precision tie — abstain (no unique leader within 0..5 decimal places)")
		}
	}
	return finishMemoriaTurn(ctx, client, swarmID, taskName, reportHash, "score_precision", out, verifyErr, mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
}

func (e *MemoriaReplayEngine) handleEvaluateHandoff(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, wsRoot, reportHash string, payload MemoriaReplayPayload, reqPark bool) (exthelper.TurnResponse, error) {
	submitReview := derefOr(payload.SubmitReview, client != nil && taskName != "")
	if submitReview && (client == nil || taskName == "" || reportHash == "") {
		return exthelper.TurnResponse{Action: "error", Summary: "sidecar client, task_name, and expected_report_hash required for nex_witness_review"}, errors.New("memoria-vote-replay: sidecar client, task_name, and expected_report_hash are required to submit nex_witness_review")
	}
	out := MemoriaReplayResult{Action: "evaluate_handoff", MethodDomain: MemoriaMethodDomain, SwarmID: swarmID, TaskName: taskName}
	handoffRes, mcpCalls, verifyErr := executeEvaluateHandoff(ctx, client, swarmID, taskName, wsRoot, payload)
	out.Handoff = handoffRes
	return finishMemoriaTurn(ctx, client, swarmID, taskName, reportHash, "evaluate_handoff", out, verifyErr, mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
}

func finishMemoriaTurn(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash, action string, out MemoriaReplayResult, verifyErr error, mcpCalls int, submitReview, park bool, note string) (exthelper.TurnResponse, error) {
	if verifyErr != nil {
		out.Passed, out.Dissent, out.Error = false, true, verifyErr.Error()
	} else {
		out.Passed, out.Dissent = true, false
	}
	out.Assessment = formatMemoriaAssessment(action, taskName, out, note)

	if submitReview {
		if err := ctx.Err(); err != nil {
			return exthelper.TurnResponse{Action: "review_failed", Summary: "context cancelled before nex_witness_review", Data: out, MCPCalls: mcpCalls}, err
		}
		if err := postWitnessReview(ctx, client, swarmID, taskName, out.Dissent, out.Assessment, park, reportHash); err != nil {
			return exthelper.TurnResponse{Action: "review_failed", Summary: "memoria verification ran but nex_witness_review failed", Data: out, MCPCalls: mcpCalls + 1}, err
		}
		mcpCalls++
		out.ReviewSubmitted = true
		verdict := "approve"
		if out.Dissent {
			verdict = "dissent"
		}
		return exthelper.TurnResponse{
			Action: verdict, Data: out, MCPCalls: mcpCalls,
			Summary: fmt.Sprintf("memoria-vote-replay %s on %s (action=%s, review_submitted=true)", verdict, firstNonEmpty(taskName, "<local>"), action),
		}, nil
	}

	if verifyErr != nil {
		rejectAction := "reject"
		if out.Abstain {
			rejectAction = "abstain"
		}
		return exthelper.TurnResponse{
			Action: rejectAction, Data: out, MCPCalls: mcpCalls,
			Summary: fmt.Sprintf("memoria %s %s: %s", action, rejectAction, verifyErr.Error()),
		}, verifyErr
	}
	return exthelper.TurnResponse{
		Action: action, Data: out, MCPCalls: mcpCalls,
		Summary: fmt.Sprintf("memoria %s verified (%s)", action, memoriaOKSummaryDetail(out)),
	}, nil
}

// handleArtifactChecks satisfies Nectere's managed executable witness contract
// (extcheck/cli.go and deliverExecutableReview). It allows only artifact_check
// (inline or authenticated digest-verified MCP reads) and rejects command,
// file_exists, json_valid, and ambient filesystem reads fail-closed.
func (e *MemoriaReplayEngine) handleArtifactChecks(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash string, payload MemoriaReplayPayload, reqPark bool) (exthelper.TurnResponse, error) {
	submitReview := derefOr(payload.SubmitReview, client != nil && taskName != "")
	if submitReview && (client == nil || taskName == "" || reportHash == "") {
		return exthelper.TurnResponse{Action: "error", Summary: "sidecar client, task_name, and expected_report_hash required for nex_witness_review"}, errors.New("memoria-vote-replay: sidecar client, task_name, and expected_report_hash are required to submit nex_witness_review")
	}
	results := make([]MemoriaCheckResult, 0, len(payload.Checks))
	passedAllRequired, passedCount, failedCount, mcpCalls := true, 0, 0, 0
	for idx, chk := range payload.Checks {
		res, calls := runMemoriaArtifactCheck(ctx, client, swarmID, taskName, firstNonEmpty(chk.Name, fmt.Sprintf("check_%d", idx+1)), chk)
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
	assessment := formatMemoriaGateAssessment(taskName, passedCount, len(results), results, payload.ChallengeNote)
	out := MemoriaWitnessResult{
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
		Summary: fmt.Sprintf("memoria-vote-replay %s on %s (%d/%d checks passed, review_submitted=%v)", action, firstNonEmpty(taskName, "<local>"), passedCount, len(results), out.ReviewSubmitted),
	}, nil
}

func runMemoriaArtifactCheck(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, name string, chk MemoriaCheckSpec) (res MemoriaCheckResult, mcpCalls int) {
	start := time.Now()
	defer func() { res.DurationMs = time.Since(start).Milliseconds() }()
	kind := strings.ToLower(strings.TrimSpace(chk.Kind))
	res = MemoriaCheckResult{Name: name, Kind: kind, Required: derefOr(chk.Required, true)}
	if kind != "artifact_check" {
		res.Detail = fmt.Sprintf("unsupported check kind %q (memoria-vote-replay allows artifact_check only)", chk.Kind)
		return
	}
	if strings.TrimSpace(chk.Path) != "" {
		res.Detail = "filesystem path reads are not permitted in memoria-vote-replay artifact_check"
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

func evaluateContentAssertions(content string, chk MemoriaCheckSpec) error {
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

func memoriaOKSummaryDetail(out MemoriaReplayResult) string {
	switch {
	case out.Pool != nil:
		return fmt.Sprintf("group=%s version=%.12s writers=%d", out.Pool.Group, firstNonEmpty(out.Pool.ReplayedVersion, out.Pool.Version), max(out.Pool.ReplayedWriters, out.Pool.Writers))
	case out.Precision != nil:
		return fmt.Sprintf("places=%d leader=%s abstain=%t", out.Precision.Places, firstNonEmpty(out.Precision.Leader, "none"), out.Precision.Abstain)
	case out.Handoff != nil:
		return fmt.Sprintf("snapshot=%.12s T=%.0f queries=%d", out.Handoff.Snapshot.SHA256, out.Handoff.Temperature, out.Handoff.QueriesTotal)
	default:
		return "ok"
	}
}

func formatMemoriaAssessment(action, taskName string, out MemoriaReplayResult, note string) string {
	var b strings.Builder
	verdict := "APPROVE"
	if out.Dissent {
		verdict = "DISSENT"
	}
	fmt.Fprintf(&b, "%s (%s/%s) for %s:", verdict, memoriaAgentName, action, firstNonEmpty(taskName, "target"))
	if out.Dissent {
		fmt.Fprintf(&b, " verification failed: %s", out.Error)
	} else {
		fmt.Fprintf(&b, " verified (%s).", memoriaOKSummaryDetail(out))
	}
	if n := strings.TrimSpace(note); n != "" {
		b.WriteString(" " + n)
	}
	return truncateString(b.String(), 4000)
}

func formatMemoriaGateAssessment(taskName string, passed, total int, results []MemoriaCheckResult, note string) string {
	var b strings.Builder
	verdict := "APPROVE"
	if slices.ContainsFunc(results, func(r MemoriaCheckResult) bool { return r.Required && !r.Passed }) {
		verdict = "DISSENT"
	}
	fmt.Fprintf(&b, "%s (%s): %d/%d checks passed for %s.", verdict, memoriaAgentName, passed, total, firstNonEmpty(taskName, "target"))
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
	return truncateString(b.String(), 4000)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func setIfNonEmpty(m map[string]any, k, v string) {
	if v != "" {
		m[k] = v
	}
}

func derefOr(p *bool, def bool) bool {
	if p != nil {
		return *p
	}
	return def
}

func countLines(s string) int {
	if s == "" {
		return 0
	}
	return strings.Count(strings.TrimSuffix(s, "\n"), "\n") + 1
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
