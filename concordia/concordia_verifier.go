package verifier

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/concordia"
	"github.com/WillBeebe/nectere/v2/exthelper"
)

const (
	// ConcordiaInputSchema matches nectere/internal/aggregation.InputSchema.
	ConcordiaInputSchema = "nectere.concordia-input/v1"
	// ConcordiaMethodDomain matches nectere/internal/swarm.concordiaMethodDomain.
	ConcordiaMethodDomain = "nectere/concordia/v1"
	// ConcordiaAggregationSlot is the reserved evidence slot carrying signed proofs.
	ConcordiaAggregationSlot = "aggregation"
	// ConcordiaOutputSlot is the default primary slot carrying derived agent-report/v1 bytes.
	ConcordiaOutputSlot = "output"

	concordiaPolicyDigestDomain = "nectere/aggregation-policy/v1\x00"
	concordiaAgentName          = "concordia-aggregation-verifier"
)

type concordiaAgentReport struct {
	Schema  string          `json:"schema"`
	Project string          `json:"project"`
	Status  string          `json:"status"`
	Summary string          `json:"summary"`
	Result  concordiaResult `json:"result"`
}

type concordiaResult struct {
	AggregationSHA256 string                     `json:"aggregation_sha256"`
	StudyID           string                     `json:"study_id"`
	MetricName        string                     `json:"metric_name"`
	Unit              string                     `json:"unit,omitempty"`
	DefinitionDigest  string                     `json:"definition_digest"`
	ExpectedLabs      []string                   `json:"expected_labs"`
	ReceivedLabs      []string                   `json:"received_labs"`
	MissingLabs       []string                   `json:"missing_labs"`
	MinLabsRequired   int                        `json:"min_labs_required"`
	MinSamplesPerLab  int64                      `json:"min_samples_per_lab"`
	Aggregate         *concordia.AggregateResult `json:"aggregate,omitempty"`
	DifferentialPriv  bool                       `json:"differential_privacy_used"`
	DisclosureNotice  string                     `json:"disclosure_notice"`
}

type concordiaInputWire struct {
	Schema           *string           `json:"schema"`
	Study            json.RawMessage   `json:"study"`
	Keyring          json.RawMessage   `json:"keyring"`
	Summaries        []json.RawMessage `json:"summaries"`
	MinLabs          *int              `json:"min_labs,omitempty"`
	MinSamplesPerLab *int64            `json:"min_samples_per_lab,omitempty"`
}

// ConcordiaVerifierPayload configures one deterministic Concordia verification
// or managed executable witness turn.
type ConcordiaVerifierPayload struct {
	Action               string          `json:"action,omitempty"`
	SwarmID              string          `json:"swarm_id,omitempty"`
	TaskName             string          `json:"task_name,omitempty"`
	ExpectedReportHash   string          `json:"expected_report_hash,omitempty"`
	PolicySHA256         string          `json:"policy_sha256,omitempty"`
	Input                json.RawMessage `json:"input,omitempty"`
	InputBase64          string          `json:"input_base64,omitempty"`
	ExpectedOutput       json.RawMessage `json:"expected_output,omitempty"`
	ExpectedOutputBase64 string          `json:"expected_output_base64,omitempty"`
	ExpectedOutputSHA256 string          `json:"expected_output_sha256,omitempty"`
	ExpectedProofSHA256  string          `json:"expected_proof_sha256,omitempty"`
	ProofSlot            string          `json:"proof_slot,omitempty"`
	OutputSlot           string          `json:"output_slot,omitempty"`
	SubmitReview         *bool           `json:"submit_review,omitempty"`
	Park                 *bool           `json:"park,omitempty"`
	ChallengeNote        string          `json:"challenge_note,omitempty"`
	Checks               []GateCheckSpec `json:"checks,omitempty"`
}

// ConcordiaVerifyResult is the structured output of one Concordia verification turn.
type ConcordiaVerifyResult struct {
	Action           string          `json:"action"`
	MethodDomain     string          `json:"method_domain"`
	SwarmID          string          `json:"swarm_id,omitempty"`
	TaskName         string          `json:"task_name,omitempty"`
	Passed           bool            `json:"passed"`
	Dissent          bool            `json:"dissent"`
	Partial          bool            `json:"partial,omitempty"`
	PolicySHA256     string          `json:"policy_sha256,omitempty"`
	StudyID          string          `json:"study_id,omitempty"`
	DefinitionDigest string          `json:"definition_digest,omitempty"`
	ProofSHA256      string          `json:"proof_sha256,omitempty"`
	ReportSHA256     string          `json:"report_sha256,omitempty"`
	ReportBase64     string          `json:"report_base64,omitempty"`
	ReportJSON       json.RawMessage `json:"report,omitempty"`
	ExpectedLabs     []string        `json:"expected_labs,omitempty"`
	ReceivedLabs     []string        `json:"received_labs,omitempty"`
	MissingLabs      []string        `json:"missing_labs,omitempty"`
	MinLabsRequired  int             `json:"min_labs_required,omitempty"`
	MinSamplesPerLab int64           `json:"min_samples_per_lab,omitempty"`
	ReviewSubmitted  bool            `json:"review_submitted"`
	Assessment       string          `json:"assessment,omitempty"`
	Error            string          `json:"error,omitempty"`
}

// ConcordiaVerifierEngine implements the signed extension "concordia-aggregation-verifier".
type ConcordiaVerifierEngine struct{}

// NewConcordiaVerifierEngine constructs a deterministic Concordia verifier and witness engine.
func NewConcordiaVerifierEngine() *ConcordiaVerifierEngine {
	return &ConcordiaVerifierEngine{}
}

func (e *ConcordiaVerifierEngine) Name() string { return concordiaAgentName }

func (e *ConcordiaVerifierEngine) Capabilities() []string {
	return []string{"validate_policy", "evaluate", "revalidate", "artifact_check", "nex_witness_review"}
}

// ConcordiaAggregate strictly decodes operator input, verifies each signed summary
// via Concordia against the separately pinned keyring, and returns the exact
// agent-report/v1 JSON bytes matching nectere/internal/aggregation.Aggregate.
func ConcordiaAggregate(input []byte) ([]byte, error) {
	report, err := evaluateConcordia(input)
	if err != nil {
		return nil, err
	}
	return json.Marshal(report)
}

// ConcordiaVerified returns the exact agent-report/v1 bytes only when policySHA256
// is a valid lowercase SHA-256 hex digest matching the canonical policy digest and
// the verified participant threshold has been met.
func ConcordiaVerified(input []byte, policySHA256 string) ([]byte, error) {
	if !isLowerHex64(policySHA256) {
		return nil, errors.New("aggregation: required method needs a lowercase SHA-256 policy digest")
	}
	if len(input) == 0 {
		return nil, errors.New("aggregation: missing proof")
	}
	report, err := evaluateConcordia(input)
	if err != nil {
		return nil, err
	}
	if report.Result.AggregationSHA256 != policySHA256 {
		return nil, errors.New("aggregation: policy digest mismatch")
	}
	if report.Result.Aggregate == nil {
		return nil, errors.New("aggregation: verified summaries are below the required threshold")
	}
	return json.Marshal(report)
}

// ConcordiaPolicyDigest validates a Concordia input document and returns its
// canonical aggregation_sha256 policy digest.
func ConcordiaPolicyDigest(input []byte) (string, error) {
	report, err := evaluateConcordia(input)
	if err != nil {
		return "", err
	}
	return report.Result.AggregationSHA256, nil
}

func (e *ConcordiaVerifierEngine) HandleTurn(ctx context.Context, client exthelper.SidecarClient, auth exthelper.ExecAuthEnvelope, req exthelper.TurnRequest) (exthelper.TurnResponse, error) {
	rawPayload := bytes.TrimSpace(req.Payload)
	if len(rawPayload) == 0 {
		if p := strings.TrimSpace(req.Prompt); strings.HasPrefix(p, "{") {
			rawPayload = []byte(p)
		}
	}
	if len(rawPayload) == 0 {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "concordia-verifier payload is required"}, errors.New("concordia-verifier: payload is required (fail closed)")
	}
	var payload ConcordiaVerifierPayload
	if err := decodeStrictEnvelope(rawPayload, &payload); err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "invalid concordia-verifier payload"}, fmt.Errorf("concordia-verifier: parse payload: %w", err)
	}

	swarmID := firstNonEmpty(payload.SwarmID, req.SwarmID, auth.SwarmID)
	taskName := firstNonEmpty(payload.TaskName, req.TaskName)
	reportHash := strings.TrimSpace(payload.ExpectedReportHash)
	action := strings.ToLower(strings.TrimSpace(payload.Action))

	if action != "" && len(payload.Checks) > 0 {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "cannot combine action and checks"}, errors.New("concordia-verifier: cannot combine action and checks in one turn")
	}
	if action == "" && len(payload.Checks) == 0 {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "action or checks is required"}, errors.New("concordia-verifier: action or checks is required (fail closed)")
	}
	if action == "" {
		return e.handleArtifactChecks(ctx, client, swarmID, taskName, reportHash, payload, req.Park)
	}

	switch action {
	case "validate_policy":
		return e.handleValidatePolicy(ctx, client, swarmID, taskName, payload)
	case "evaluate":
		return e.handleEvaluate(ctx, client, swarmID, taskName, reportHash, payload, req.Park)
	case "revalidate":
		return e.handleRevalidate(ctx, client, swarmID, taskName, reportHash, payload, req.Park)
	default:
		return exthelper.TurnResponse{Action: "error", Summary: "unsupported concordia-verifier action"}, fmt.Errorf("concordia-verifier: unsupported action %q", payload.Action)
	}
}

func (e *ConcordiaVerifierEngine) handleValidatePolicy(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName string, payload ConcordiaVerifierPayload) (exthelper.TurnResponse, error) {
	if payload.SubmitReview != nil && *payload.SubmitReview {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "validate_policy cannot submit witness review"}, errors.New("concordia-verifier: validate_policy cannot submit nex_witness_review (use evaluate or revalidate)")
	}
	if payload.PolicySHA256 != "" && !isLowerHex64(payload.PolicySHA256) {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid policy_sha256 format"}, errors.New("aggregation: required method needs a lowercase SHA-256 policy digest")
	}
	if payload.ExpectedProofSHA256 != "" && !isLowerHex64(payload.ExpectedProofSHA256) {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid expected_proof_sha256 format"}, errors.New("concordia-verifier: expected_proof_sha256 must be lowercase 64-hex SHA-256")
	}

	proofBytes, mcpCalls, err := loadConcordiaProof(ctx, client, swarmID, taskName, payload)
	if err != nil {
		out := ConcordiaVerifyResult{Action: "validate_policy", MethodDomain: ConcordiaMethodDomain, SwarmID: swarmID, TaskName: taskName, Passed: false, Dissent: true, Error: err.Error()}
		return exthelper.TurnResponse{Action: "reject", Data: out, MCPCalls: mcpCalls, Summary: "concordia validate_policy rejected: " + err.Error()}, err
	}
	proofSHA := sha256Hex(proofBytes)
	if payload.ExpectedProofSHA256 != "" && proofSHA != payload.ExpectedProofSHA256 {
		err := fmt.Errorf("concordia-verifier: proof sha256 mismatch: got %s want %s", proofSHA, payload.ExpectedProofSHA256)
		out := ConcordiaVerifyResult{Action: "validate_policy", MethodDomain: ConcordiaMethodDomain, SwarmID: swarmID, TaskName: taskName, Passed: false, Dissent: true, ProofSHA256: proofSHA, Error: err.Error()}
		return exthelper.TurnResponse{Action: "reject", Data: out, MCPCalls: mcpCalls, Summary: "concordia validate_policy rejected: proof digest mismatch"}, err
	}

	report, err := evaluateConcordia(proofBytes)
	if err != nil {
		out := ConcordiaVerifyResult{Action: "validate_policy", MethodDomain: ConcordiaMethodDomain, SwarmID: swarmID, TaskName: taskName, Passed: false, Dissent: true, ProofSHA256: proofSHA, Error: err.Error()}
		return exthelper.TurnResponse{Action: "reject", Data: out, MCPCalls: mcpCalls, Summary: "concordia validate_policy rejected: " + err.Error()}, err
	}
	if payload.PolicySHA256 != "" && report.Result.AggregationSHA256 != payload.PolicySHA256 {
		err := errors.New("aggregation: policy digest mismatch")
		out := ConcordiaVerifyResult{
			Action: "validate_policy", MethodDomain: ConcordiaMethodDomain, SwarmID: swarmID, TaskName: taskName,
			Passed: false, Dissent: true, PolicySHA256: report.Result.AggregationSHA256, ProofSHA256: proofSHA, Error: err.Error(),
		}
		return exthelper.TurnResponse{Action: "reject", Data: out, MCPCalls: mcpCalls, Summary: "concordia validate_policy rejected: policy digest mismatch"}, err
	}

	reportBytes, err := json.Marshal(report)
	if err != nil {
		return exthelper.TurnResponse{Action: "error", MCPCalls: mcpCalls, Summary: "failed to marshal concordia report"}, err
	}
	out := buildVerifyResult("validate_policy", swarmID, taskName, report, proofSHA, reportBytes)
	return exthelper.TurnResponse{
		Action: "validate_policy", Data: out, MCPCalls: mcpCalls,
		Summary: fmt.Sprintf("concordia validate_policy ok (study=%s policy=%.12s partial=%t)", out.StudyID, out.PolicySHA256, out.Partial),
	}, nil
}

func (e *ConcordiaVerifierEngine) handleEvaluate(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash string, payload ConcordiaVerifierPayload, reqPark bool) (exthelper.TurnResponse, error) {
	submitReview := derefOr(payload.SubmitReview, client != nil && taskName != "")
	if !isLowerHex64(payload.PolicySHA256) {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "evaluate requires lowercase SHA-256 policy_sha256"}, errors.New("aggregation: required method needs a lowercase SHA-256 policy digest")
	}
	if payload.ExpectedProofSHA256 != "" && !isLowerHex64(payload.ExpectedProofSHA256) {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid expected_proof_sha256 format"}, errors.New("concordia-verifier: expected_proof_sha256 must be lowercase 64-hex SHA-256")
	}
	if submitReview && (client == nil || taskName == "" || reportHash == "") {
		return exthelper.TurnResponse{Action: "error", Summary: "sidecar client, task_name, and expected_report_hash required for nex_witness_review"}, errors.New("concordia-verifier: sidecar client, task_name, and expected_report_hash are required to submit nex_witness_review")
	}

	proofBytes, mcpCalls, loadErr := loadConcordiaProof(ctx, client, swarmID, taskName, payload)
	out := ConcordiaVerifyResult{Action: "evaluate", MethodDomain: ConcordiaMethodDomain, SwarmID: swarmID, TaskName: taskName, PolicySHA256: payload.PolicySHA256}
	var verifyErr error
	if loadErr != nil {
		verifyErr = loadErr
	} else {
		proofSHA := sha256Hex(proofBytes)
		out.ProofSHA256 = proofSHA
		if payload.ExpectedProofSHA256 != "" && proofSHA != payload.ExpectedProofSHA256 {
			verifyErr = fmt.Errorf("concordia-verifier: proof sha256 mismatch: got %s want %s", proofSHA, payload.ExpectedProofSHA256)
		} else {
			report, reportBytes, err := verifyConcordiaPinned(proofBytes, payload.PolicySHA256)
			if err != nil {
				verifyErr = err
			} else {
				out = buildVerifyResult("evaluate", swarmID, taskName, report, proofSHA, reportBytes)
			}
		}
	}

	return finishConcordiaTurn(ctx, client, swarmID, taskName, reportHash, "evaluate", out, verifyErr, mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
}

func (e *ConcordiaVerifierEngine) handleRevalidate(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash string, payload ConcordiaVerifierPayload, reqPark bool) (exthelper.TurnResponse, error) {
	submitReview := derefOr(payload.SubmitReview, client != nil && taskName != "")
	if !isLowerHex64(payload.PolicySHA256) {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "revalidate requires lowercase SHA-256 policy_sha256"}, errors.New("aggregation: required method needs a lowercase SHA-256 policy digest")
	}
	if payload.ExpectedProofSHA256 != "" && !isLowerHex64(payload.ExpectedProofSHA256) {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid expected_proof_sha256 format"}, errors.New("concordia-verifier: expected_proof_sha256 must be lowercase 64-hex SHA-256")
	}
	if payload.ExpectedOutputSHA256 != "" && !isLowerHex64(payload.ExpectedOutputSHA256) {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid expected_output_sha256 format"}, errors.New("concordia-verifier: expected_output_sha256 must be lowercase 64-hex SHA-256")
	}
	if submitReview && (client == nil || taskName == "" || reportHash == "") {
		return exthelper.TurnResponse{Action: "error", Summary: "sidecar client, task_name, and expected_report_hash required for nex_witness_review"}, errors.New("concordia-verifier: sidecar client, task_name, and expected_report_hash are required to submit nex_witness_review")
	}

	// Step 1: Load and verify proof BEFORE reading any output artifact (fail closed).
	proofBytes, mcpCalls, loadErr := loadConcordiaProof(ctx, client, swarmID, taskName, payload)
	out := ConcordiaVerifyResult{Action: "revalidate", MethodDomain: ConcordiaMethodDomain, SwarmID: swarmID, TaskName: taskName, PolicySHA256: payload.PolicySHA256}
	var verifyErr error
	var derivedBytes []byte
	if loadErr != nil {
		verifyErr = loadErr
	} else {
		proofSHA := sha256Hex(proofBytes)
		out.ProofSHA256 = proofSHA
		if payload.ExpectedProofSHA256 != "" && proofSHA != payload.ExpectedProofSHA256 {
			verifyErr = fmt.Errorf("concordia-verifier: proof sha256 mismatch: got %s want %s", proofSHA, payload.ExpectedProofSHA256)
		} else {
			report, reportBytes, err := verifyConcordiaPinned(proofBytes, payload.PolicySHA256)
			if err != nil {
				verifyErr = err
			} else {
				out = buildVerifyResult("revalidate", swarmID, taskName, report, proofSHA, reportBytes)
				derivedBytes = reportBytes
			}
		}
	}

	// Step 2: Only after proof verification succeeds, read and byte-compare stored output.
	if verifyErr == nil {
		actualOutput, hasOutput, outCalls, outErr := loadConcordiaOutput(ctx, client, swarmID, taskName, payload)
		mcpCalls += outCalls
		switch {
		case outErr != nil:
			verifyErr = outErr
		case hasOutput:
			if !bytes.Equal(actualOutput, derivedBytes) {
				verifyErr = errors.New("task output does not match verified aggregate")
			} else if payload.ExpectedOutputSHA256 != "" && out.ReportSHA256 != payload.ExpectedOutputSHA256 {
				verifyErr = fmt.Errorf("task output sha256 mismatch: got %s want %s", out.ReportSHA256, payload.ExpectedOutputSHA256)
			}
		case payload.ExpectedOutputSHA256 != "":
			if out.ReportSHA256 != payload.ExpectedOutputSHA256 {
				verifyErr = fmt.Errorf("task output sha256 mismatch: got %s want %s", out.ReportSHA256, payload.ExpectedOutputSHA256)
			}
		default:
			verifyErr = errors.New("aggregation: missing task output")
		}
	}

	return finishConcordiaTurn(ctx, client, swarmID, taskName, reportHash, "revalidate", out, verifyErr, mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
}

func finishConcordiaTurn(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash, action string, out ConcordiaVerifyResult, verifyErr error, mcpCalls int, submitReview, park bool, note string) (exthelper.TurnResponse, error) {
	if verifyErr != nil {
		out.Passed = false
		out.Dissent = true
		out.ReportBase64 = ""
		out.ReportJSON = nil
		out.Error = verifyErr.Error()
	} else {
		out.Passed = true
		out.Dissent = false
	}
	out.Assessment = formatConcordiaAssessment(action, taskName, out, note)

	if submitReview {
		if err := ctx.Err(); err != nil {
			return exthelper.TurnResponse{Action: "review_failed", Summary: "context cancelled before nex_witness_review", Data: out, MCPCalls: mcpCalls}, err
		}
		if err := postWitnessReview(ctx, client, swarmID, taskName, out.Dissent, out.Assessment, park, reportHash); err != nil {
			return exthelper.TurnResponse{Action: "review_failed", Summary: "concordia verification ran but nex_witness_review failed", Data: out, MCPCalls: mcpCalls + 1}, err
		}
		mcpCalls++
		out.ReviewSubmitted = true
		verdict := "approve"
		if out.Dissent {
			verdict = "dissent"
		}
		return exthelper.TurnResponse{
			Action: verdict, Data: out, MCPCalls: mcpCalls,
			Summary: fmt.Sprintf("concordia-verifier %s on %s (action=%s, review_submitted=true)", verdict, firstNonEmpty(taskName, "<local>"), action),
		}, nil
	}

	if verifyErr != nil {
		return exthelper.TurnResponse{
			Action: "reject", Data: out, MCPCalls: mcpCalls,
			Summary: fmt.Sprintf("concordia %s rejected: %s", action, verifyErr.Error()),
		}, verifyErr
	}
	return exthelper.TurnResponse{
		Action: action, Data: out, MCPCalls: mcpCalls,
		Summary: fmt.Sprintf("concordia %s verified (study=%s policy=%.12s report=%.12s)", action, out.StudyID, out.PolicySHA256, out.ReportSHA256),
	}, nil
}

// handleArtifactChecks satisfies Nectere's managed executable witness contract
// (extcheck/cli.go and deliverExecutableReview). Unlike zero-token-gate-witness,
// this engine permits only artifact_check (inline or authenticated MCP reads)
// and rejects command execution and ambient filesystem reads fail-closed.
func (e *ConcordiaVerifierEngine) handleArtifactChecks(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash string, payload ConcordiaVerifierPayload, reqPark bool) (exthelper.TurnResponse, error) {
	submitReview := derefOr(payload.SubmitReview, client != nil && taskName != "")
	if submitReview && (client == nil || taskName == "" || reportHash == "") {
		return exthelper.TurnResponse{Action: "error", Summary: "sidecar client, task_name, and expected_report_hash required for nex_witness_review"}, errors.New("concordia-verifier: sidecar client, task_name, and expected_report_hash are required to submit nex_witness_review")
	}
	results := make([]GateCheckResult, 0, len(payload.Checks))
	passedAllRequired, passedCount, failedCount, mcpCalls := true, 0, 0, 0
	for idx, chk := range payload.Checks {
		res, calls := runConcordiaArtifactCheck(ctx, client, swarmID, taskName, firstNonEmpty(chk.Name, fmt.Sprintf("check_%d", idx+1)), chk)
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
	assessment := formatConcordiaGateAssessment(taskName, passedCount, len(results), results, payload.ChallengeNote)
	out := GateWitnessResult{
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
		Summary: fmt.Sprintf("concordia-verifier %s on %s (%d/%d checks passed, review_submitted=%v)", action, firstNonEmpty(taskName, "<local>"), passedCount, len(results), out.ReviewSubmitted),
	}, nil
}

func runConcordiaArtifactCheck(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, name string, chk GateCheckSpec) (res GateCheckResult, mcpCalls int) {
	start := time.Now()
	defer func() { res.DurationMs = time.Since(start).Milliseconds() }()
	kind := strings.ToLower(strings.TrimSpace(chk.Kind))
	res = GateCheckResult{Name: name, Kind: kind, Required: derefOr(chk.Required, true)}
	if kind != "artifact_check" {
		res.Detail = fmt.Sprintf("unsupported check kind %q (concordia-aggregation-verifier allows artifact_check only)", chk.Kind)
		return
	}
	if strings.TrimSpace(chk.Path) != "" {
		res.Detail = "filesystem path reads are not permitted by concordia-aggregation-verifier"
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

func loadConcordiaProof(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName string, payload ConcordiaVerifierPayload) ([]byte, int, error) {
	hasRaw := len(bytes.TrimSpace(payload.Input)) > 0
	hasB64 := strings.TrimSpace(payload.InputBase64) != ""
	if hasRaw && hasB64 {
		return nil, 0, errors.New("concordia-verifier: specify only one of input or input_base64")
	}
	if hasRaw {
		return bytes.Clone(payload.Input), 0, nil
	}
	if hasB64 {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payload.InputBase64))
		if err != nil {
			return nil, 0, fmt.Errorf("concordia-verifier: invalid input_base64: %w", err)
		}
		if len(decoded) == 0 {
			return nil, 0, errors.New("aggregation: missing proof")
		}
		return decoded, 0, nil
	}
	if client != nil && taskName != "" {
		slot := firstNonEmpty(payload.ProofSlot, ConcordiaAggregationSlot)
		return readVerifiedMCPArtifact(ctx, client, swarmID, taskName, slot)
	}
	return nil, 0, errors.New("aggregation: missing proof")
}

func loadConcordiaOutput(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName string, payload ConcordiaVerifierPayload) ([]byte, bool, int, error) {
	hasRaw := len(bytes.TrimSpace(payload.ExpectedOutput)) > 0
	hasB64 := strings.TrimSpace(payload.ExpectedOutputBase64) != ""
	if hasRaw && hasB64 {
		return nil, false, 0, errors.New("concordia-verifier: specify only one of expected_output or expected_output_base64")
	}
	if hasRaw {
		return bytes.Clone(payload.ExpectedOutput), true, 0, nil
	}
	if hasB64 {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payload.ExpectedOutputBase64))
		if err != nil {
			return nil, false, 0, fmt.Errorf("concordia-verifier: invalid expected_output_base64: %w", err)
		}
		if len(decoded) == 0 {
			return nil, false, 0, errors.New("aggregation: missing task output")
		}
		return decoded, true, 0, nil
	}
	if client != nil && taskName != "" {
		slot := firstNonEmpty(payload.OutputSlot, ConcordiaOutputSlot)
		raw, calls, err := readVerifiedMCPArtifact(ctx, client, swarmID, taskName, slot)
		if err != nil {
			return nil, false, calls, err
		}
		return raw, true, calls, nil
	}
	return nil, false, 0, nil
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

func buildVerifyResult(action, swarmID, taskName string, report *concordiaAgentReport, proofSHA string, reportBytes []byte) ConcordiaVerifyResult {
	return ConcordiaVerifyResult{
		Action:           action,
		MethodDomain:     ConcordiaMethodDomain,
		SwarmID:          swarmID,
		TaskName:         taskName,
		Passed:           true,
		Dissent:          false,
		Partial:          report.Result.Aggregate == nil,
		PolicySHA256:     report.Result.AggregationSHA256,
		StudyID:          report.Result.StudyID,
		DefinitionDigest: report.Result.DefinitionDigest,
		ProofSHA256:      proofSHA,
		ReportSHA256:     sha256Hex(reportBytes),
		ReportBase64:     base64.StdEncoding.EncodeToString(reportBytes),
		ReportJSON:       json.RawMessage(bytes.Clone(reportBytes)),
		ExpectedLabs:     slices.Clone(report.Result.ExpectedLabs),
		ReceivedLabs:     slices.Clone(report.Result.ReceivedLabs),
		MissingLabs:      slices.Clone(report.Result.MissingLabs),
		MinLabsRequired:  report.Result.MinLabsRequired,
		MinSamplesPerLab: report.Result.MinSamplesPerLab,
	}
}

func formatConcordiaAssessment(action, taskName string, out ConcordiaVerifyResult, note string) string {
	var b strings.Builder
	verdict := "APPROVE"
	if out.Dissent {
		verdict = "DISSENT"
	}
	fmt.Fprintf(&b, "%s (%s/%s) for %s:", verdict, concordiaAgentName, action, firstNonEmpty(taskName, "target"))
	if out.Dissent {
		fmt.Fprintf(&b, " verification failed: %s", out.Error)
	} else {
		fmt.Fprintf(&b, " verified study=%s policy_sha256=%s proof_sha256=%s report_sha256=%s (%d/%d labs).",
			out.StudyID, out.PolicySHA256, out.ProofSHA256, out.ReportSHA256, len(out.ReceivedLabs), len(out.ExpectedLabs))
	}
	if n := strings.TrimSpace(note); n != "" {
		b.WriteString(" " + n)
	}
	return truncateString(b.String(), 4000)
}

func formatConcordiaGateAssessment(taskName string, passed, total int, results []GateCheckResult, note string) string {
	var b strings.Builder
	verdict := "APPROVE"
	if slices.ContainsFunc(results, func(r GateCheckResult) bool { return r.Required && !r.Passed }) {
		verdict = "DISSENT"
	}
	fmt.Fprintf(&b, "%s (%s): %d/%d checks passed for %s.", verdict, concordiaAgentName, passed, total, firstNonEmpty(taskName, "target"))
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

func verifyConcordiaPinned(input []byte, policySHA256 string) (*concordiaAgentReport, []byte, error) {
	if !isLowerHex64(policySHA256) {
		return nil, nil, errors.New("aggregation: required method needs a lowercase SHA-256 policy digest")
	}
	if len(input) == 0 {
		return nil, nil, errors.New("aggregation: missing proof")
	}
	report, err := evaluateConcordia(input)
	if err != nil {
		return nil, nil, err
	}
	if report.Result.AggregationSHA256 != policySHA256 {
		return nil, nil, errors.New("aggregation: policy digest mismatch")
	}
	if report.Result.Aggregate == nil {
		return nil, nil, errors.New("aggregation: verified summaries are below the required threshold")
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return nil, nil, err
	}
	return report, raw, nil
}

// evaluateConcordia mirrors nectere/internal/aggregation.evaluate byte-for-byte.
func evaluateConcordia(input []byte) (*concordiaAgentReport, error) {
	var wire concordiaInputWire
	if err := strictDecode(input, &wire); err != nil {
		return nil, fmt.Errorf("aggregation: invalid input JSON: %w", err)
	}
	if wire.Schema == nil || *wire.Schema != ConcordiaInputSchema {
		return nil, fmt.Errorf("aggregation: schema must be %q", ConcordiaInputSchema)
	}
	if len(wire.Study) == 0 || len(wire.Keyring) == 0 || wire.Summaries == nil {
		return nil, errors.New("aggregation: study, keyring, and summaries are required")
	}
	study, err := concordia.DecodeStudyJSON(wire.Study)
	if err != nil {
		return nil, fmt.Errorf("aggregation: study: %w", err)
	}
	keyring, err := concordia.DecodeKeyringJSON(wire.Keyring)
	if err != nil {
		return nil, fmt.Errorf("aggregation: keyring: %w", err)
	}
	summaries := make([]concordia.LabSummary, 0, len(wire.Summaries))
	for i, raw := range wire.Summaries {
		s, err := concordia.DecodeSummaryJSON(raw)
		if err != nil {
			return nil, fmt.Errorf("aggregation: summary %d: %w", i, err)
		}
		summaries = append(summaries, s)
	}
	var opts concordia.AggregateOptions
	if wire.MinLabs != nil {
		opts.MinLabs = *wire.MinLabs
	}
	if wire.MinSamplesPerLab != nil {
		opts.MinSamplesPerLab = *wire.MinSamplesPerLab
	}
	if opts.MinLabs < 0 || opts.MinSamplesPerLab < 0 {
		return nil, errors.New("aggregation: policy floors cannot be negative")
	}

	// Concordia verifies all provided summaries before it returns ErrTooFewLabs.
	// Retain that verified-but-insufficient result as an explicit partial report.
	agg, aggErr := concordia.Aggregate(study, keyring, summaries, opts)
	partial := errors.Is(aggErr, concordia.ErrTooFewLabs)
	if aggErr != nil && !partial {
		return nil, fmt.Errorf("aggregation: Concordia verification failed: %w", aggErr)
	}
	digest, err := study.Digest()
	if err != nil {
		return nil, err
	}
	pinned, err := keyring.ValidateAndMap()
	if err != nil {
		return nil, err
	}
	expected := make([]string, 0, len(pinned))
	for lab := range pinned {
		expected = append(expected, lab)
	}
	slices.Sort(expected)
	received := make([]string, 0, len(summaries))
	for _, s := range summaries {
		received = append(received, s.LabID)
	}
	slices.Sort(received)
	got := make(map[string]bool, len(received))
	for _, lab := range received {
		got[lab] = true
	}
	missing := make([]string, 0)
	for _, lab := range expected {
		if !got[lab] {
			missing = append(missing, lab)
		}
	}
	minLabs := study.MinLabs
	if opts.MinLabs > minLabs {
		minLabs = opts.MinLabs
	}
	minSamples := study.MinSamplesPerLab
	if opts.MinSamplesPerLab > minSamples {
		minSamples = opts.MinSamplesPerLab
	}
	canonicalKeys := make([]concordia.PinnedLabKey, 0, len(expected))
	for _, lab := range expected {
		pub := pinned[lab]
		canonicalKeys = append(canonicalKeys, concordia.PinnedLabKey{
			LabID:     lab,
			KeyID:     concordia.PublicKeyID(pub),
			PublicKey: base64.StdEncoding.EncodeToString(pub),
		})
	}
	policy := struct {
		Study            concordia.StudyDefinition `json:"study"`
		Keyring          concordia.Keyring         `json:"keyring"`
		MinLabs          int                       `json:"min_labs"`
		MinSamplesPerLab int64                     `json:"min_samples_per_lab"`
	}{study, concordia.Keyring{Schema: keyring.Schema, Labs: canonicalKeys}, minLabs, minSamples}
	policyJSON, err := json.Marshal(policy)
	if err != nil {
		return nil, fmt.Errorf("aggregation: encode policy: %w", err)
	}
	hasher := sha256.New()
	hasher.Write([]byte(concordiaPolicyDigestDomain))
	hasher.Write(policyJSON)
	policyDigest := hex.EncodeToString(hasher.Sum(nil))

	status := "ok"
	var summaryText string
	var aggregate *concordia.AggregateResult
	if partial {
		status = "attention"
		summaryText = fmt.Sprintf("Verified %d of %d lab summaries. At least %d are required to report a mean.", len(received), len(expected), minLabs)
	} else {
		aggregate = &agg
		summaryText = fmt.Sprintf("Verified %d of %d lab summaries. The sample-weighted mean is %s %s across %d samples.", len(received), len(expected), agg.WeightedMeanDecimal, agg.Unit, agg.TotalCount)
		if len(missing) > 0 {
			status = "attention"
		}
	}
	report := concordiaAgentReport{
		Schema:  "agent-report/v1",
		Project: "nectere",
		Status:  status,
		Summary: summaryText,
		Result: concordiaResult{
			AggregationSHA256: policyDigest,
			StudyID:           study.StudyID,
			MetricName:        study.MetricName,
			Unit:              study.Unit,
			DefinitionDigest:  digest,
			ExpectedLabs:      expected,
			ReceivedLabs:      received,
			MissingLabs:       missing,
			MinLabsRequired:   minLabs,
			MinSamplesPerLab:  minSamples,
			Aggregate:         aggregate,
			DifferentialPriv:  false,
			DisclosureNotice:  concordia.DisclosureNotice,
		},
	}
	return &report, nil
}

// strictDecode rejects duplicate/case-variant keys, unknown fields, invalid
// UTF-8, nulls, excess nesting, and trailing JSON before typed decoding.
func strictDecode(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := validateJSONValue(dec, tok, 0, false, false); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

// decodeStrictEnvelope rejects invalid UTF-8, duplicate/non-lowercase keys,
// unknown fields, excess nesting, and trailing JSON on the outer turn payload.
func decodeStrictEnvelope(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := validateJSONValue(dec, tok, 0, true, true); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func validateJSONValue(dec *json.Decoder, tok json.Token, depth int, allowNull, skipRawPayloadFields bool) error {
	if depth > 64 {
		return errors.New("JSON nesting exceeds 64 levels")
	}
	if tok == nil {
		if allowNull {
			return nil
		}
		return errors.New("null values are not allowed")
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kt.(string)
			if !ok {
				return errors.New("object key must be a string")
			}
			lower := strings.ToLower(key)
			if key != lower || seen[lower] {
				return fmt.Errorf("duplicate or non-lowercase JSON key %q", key)
			}
			seen[lower] = true
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if skipRawPayloadFields && depth == 0 && (key == "input" || key == "expected_output") {
				if err := skipJSONValue(dec, vt, depth+1); err != nil {
					return err
				}
				continue
			}
			if err := validateJSONValue(dec, vt, depth+1, allowNull, false); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		for dec.More() {
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := validateJSONValue(dec, vt, depth+1, allowNull, false); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return nil
}

func skipJSONValue(dec *json.Decoder, tok json.Token, depth int) error {
	if depth > 64 {
		return errors.New("JSON nesting exceeds 64 levels")
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		for dec.More() {
			if _, err := dec.Token(); err != nil {
				return err
			}
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := skipJSONValue(dec, vt, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		for dec.More() {
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := skipJSONValue(dec, vt, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
