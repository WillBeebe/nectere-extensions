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
	"github.com/WillBeebe/nectere-extensions/concordia/internal/concordiaw5"
	"github.com/WillBeebe/nectere/sdk/exthelper"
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

func (e *ConcordiaVerifierEngine) Name() string {
	name, err := concordiaw5.TryAgentName()
	if err != nil {
		return concordiaAgentName
	}
	return name
}

func (e *ConcordiaVerifierEngine) Capabilities() []string {
	caps, err := concordiaw5.TryEngineCapabilities()
	if err != nil {
		return []string{"validate_policy", "evaluate", "revalidate", "artifact_check", "nex_witness_review"}
	}
	return caps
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
	pVal, _, pTooLong := boundedField(policySHA256, 128)
	if pTooLong || !isLowerHex64(pVal) {
		return nil, errors.New("aggregation: required method needs a lowercase SHA-256 policy digest")
	}
	if len(input) == 0 {
		return nil, errors.New("aggregation: missing proof")
	}
	report, err := evaluateConcordia(input)
	if err != nil {
		return nil, err
	}
	dec, err := concordiaw5.TryVerifyPinnedPolicy(pVal, pTooLong, report.Result.AggregationSHA256, report.Result.Aggregate != nil)
	if err != nil {
		return nil, err
	}
	if !dec.Ok {
		return nil, errors.New(dec.Message)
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
		disp, err := concordiaw5.TryDecideTurnDispatch(false, "", true, false, 0)
		if err != nil {
			return exthelper.TurnResponse{Action: "fail_closed", Summary: err.Error()}, err
		}
		return exthelper.TurnResponse{Action: disp.TurnAction, Summary: disp.Summary}, errors.New(disp.Message)
	}
	var payload ConcordiaVerifierPayload
	if err := decodeStrictEnvelope(rawPayload, &payload); err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "invalid concordia-verifier payload"}, fmt.Errorf("concordia-verifier: parse payload: %w", err)
	}

	swarmID := firstNonEmpty(payload.SwarmID, req.SwarmID, auth.SwarmID)
	taskName := firstNonEmpty(payload.TaskName, req.TaskName)
	reportHash := strings.TrimSpace(payload.ExpectedReportHash)
	actionNorm := strings.ToLower(strings.TrimSpace(payload.Action))
	actionVal, actionEmpty, actionTooLong := boundedField(actionNorm, 64)

	disp, err := concordiaw5.TryDecideTurnDispatch(true, actionVal, actionEmpty, actionTooLong, int64(len(payload.Checks)))
	if err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "concordia dispatch error"}, err
	}
	if !disp.Ok {
		if actionNorm != "" && actionTooLong {
			return exthelper.TurnResponse{Action: disp.TurnAction, Summary: disp.Summary}, fmt.Errorf("concordia-verifier: unsupported action %q", payload.Action)
		}
		return exthelper.TurnResponse{Action: disp.TurnAction, Summary: disp.Summary}, errors.New(disp.Message)
	}

	pVal, pEmpty, pTooLong := boundedField(payload.PolicySHA256, 128)
	proofVal, proofEmpty, proofTooLong := boundedField(payload.ExpectedProofSHA256, 128)
	outVal, outEmpty, outTooLong := boundedField(payload.ExpectedOutputSHA256, 128)
	pre, err := concordiaw5.TryValidateActionPreconditions(concordiaw5.ActionPrecondIn{
		Route:              disp.Route,
		HasClient:          client != nil,
		TaskNameEmpty:      taskName == "",
		ReportHashEmpty:    reportHash == "",
		HasSubmitReview:    payload.SubmitReview != nil,
		SubmitReviewVal:    derefOr(payload.SubmitReview, false),
		HasPark:            payload.Park != nil,
		ParkVal:            derefOr(payload.Park, false),
		ReqPark:            req.Park,
		PolicySha:          pVal,
		PolicyShaEmpty:     pEmpty,
		PolicyShaTooLong:   pTooLong,
		ExpProofSha:        proofVal,
		ExpProofShaEmpty:   proofEmpty,
		ExpProofShaTooLong: proofTooLong,
		ExpOutSha:          outVal,
		ExpOutShaEmpty:     outEmpty,
		ExpOutShaTooLong:   outTooLong,
	})
	if err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "concordia precondition validation failed"}, err
	}
	if !pre.Ok {
		return exthelper.TurnResponse{Action: pre.TurnAction, Summary: pre.Summary}, errors.New(pre.Message)
	}

	switch disp.Route {
	case "artifact_checks":
		return e.handleArtifactChecks(ctx, client, swarmID, taskName, reportHash, payload, pre)
	case "validate_policy":
		return e.handleValidatePolicy(ctx, client, swarmID, taskName, payload)
	case "evaluate":
		return e.handleEvaluate(ctx, client, swarmID, taskName, reportHash, payload, pre)
	case "revalidate":
		return e.handleRevalidate(ctx, client, swarmID, taskName, reportHash, payload, pre)
	default:
		return exthelper.TurnResponse{Action: "error", Summary: "unsupported concordia-verifier action"}, fmt.Errorf("concordia-verifier: unsupported action %q", payload.Action)
	}
}

func (e *ConcordiaVerifierEngine) handleValidatePolicy(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName string, payload ConcordiaVerifierPayload) (exthelper.TurnResponse, error) {
	proofBytes, mcpCalls, err := loadConcordiaProof(ctx, client, swarmID, taskName, payload)
	if err != nil {
		out := ConcordiaVerifyResult{Action: "validate_policy", MethodDomain: ConcordiaMethodDomain, SwarmID: swarmID, TaskName: taskName, Passed: false, Dissent: true, Error: err.Error()}
		return exthelper.TurnResponse{Action: "reject", Data: out, MCPCalls: mcpCalls, Summary: "concordia validate_policy rejected: " + err.Error()}, err
	}
	proofSHA := sha256Hex(proofBytes)
	expProofVal, expProofEmpty, expProofTooLong := boundedField(payload.ExpectedProofSHA256, 128)
	if expProofTooLong {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid expected_proof_sha256 format"}, errors.New("concordia-verifier: expected_proof_sha256 must be lowercase 64-hex SHA-256")
	}
	proofDec, err := concordiaw5.TryVerifyProofDigest(expProofEmpty, expProofVal, proofSHA)
	if err != nil {
		return exthelper.TurnResponse{Action: "error", MCPCalls: mcpCalls, Summary: "proof digest check error"}, err
	}
	if !proofDec.Ok {
		out := ConcordiaVerifyResult{Action: "validate_policy", MethodDomain: ConcordiaMethodDomain, SwarmID: swarmID, TaskName: taskName, Passed: false, Dissent: true, ProofSHA256: proofSHA, Error: proofDec.Message}
		return exthelper.TurnResponse{Action: proofDec.TurnAction, Data: out, MCPCalls: mcpCalls, Summary: "concordia validate_policy rejected: " + proofDec.Summary}, errors.New(proofDec.Message)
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

func (e *ConcordiaVerifierEngine) handleEvaluate(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash string, payload ConcordiaVerifierPayload, pre concordiaw5.ActionPrecondOut) (exthelper.TurnResponse, error) {
	proofBytes, mcpCalls, loadErr := loadConcordiaProof(ctx, client, swarmID, taskName, payload)
	out := ConcordiaVerifyResult{Action: "evaluate", MethodDomain: ConcordiaMethodDomain, SwarmID: swarmID, TaskName: taskName, PolicySHA256: payload.PolicySHA256}
	var verifyErr error
	if loadErr != nil {
		verifyErr = loadErr
	} else {
		proofSHA := sha256Hex(proofBytes)
		out.ProofSHA256 = proofSHA
		expProofVal, expProofEmpty, _ := boundedField(payload.ExpectedProofSHA256, 128)
		proofDec, decErr := concordiaw5.TryVerifyProofDigest(expProofEmpty, expProofVal, proofSHA)
		if decErr != nil {
			verifyErr = decErr
		} else if !proofDec.Ok {
			verifyErr = errors.New(proofDec.Message)
		} else {
			report, reportBytes, err := verifyConcordiaPinned(proofBytes, payload.PolicySHA256)
			if err != nil {
				verifyErr = err
			} else {
				out = buildVerifyResult("evaluate", swarmID, taskName, report, proofSHA, reportBytes)
			}
		}
	}

	return finishConcordiaTurn(ctx, client, swarmID, taskName, reportHash, "evaluate", out, verifyErr, mcpCalls, pre.SubmitReview, pre.Park, payload.ChallengeNote)
}

func (e *ConcordiaVerifierEngine) handleRevalidate(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash string, payload ConcordiaVerifierPayload, pre concordiaw5.ActionPrecondOut) (exthelper.TurnResponse, error) {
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
		expProofVal, expProofEmpty, _ := boundedField(payload.ExpectedProofSHA256, 128)
		proofDec, decErr := concordiaw5.TryVerifyProofDigest(expProofEmpty, expProofVal, proofSHA)
		if decErr != nil {
			verifyErr = decErr
		} else if !proofDec.Ok {
			verifyErr = errors.New(proofDec.Message)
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
		if outErr != nil {
			verifyErr = outErr
		} else {
			expOutVal, expOutEmpty, _ := boundedField(payload.ExpectedOutputSHA256, 128)
			bytesEq := hasOutput && bytes.Equal(actualOutput, derivedBytes)
			revalDec, decErr := concordiaw5.TryDecideRevalidateOutput(hasOutput, bytesEq, out.ReportSHA256, expOutVal, expOutEmpty)
			if decErr != nil {
				verifyErr = decErr
			} else if !revalDec.Ok {
				verifyErr = errors.New(revalDec.Message)
			}
		}
	}

	return finishConcordiaTurn(ctx, client, swarmID, taskName, reportHash, "revalidate", out, verifyErr, mcpCalls, pre.SubmitReview, pre.Park, payload.ChallengeNote)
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

	var ctxErr, postErr error
	if submitReview {
		ctxErr = ctx.Err()
		if ctxErr == nil {
			postErr = postWitnessReview(ctx, client, swarmID, taskName, out.Dissent, out.Assessment, park, reportHash)
			mcpCalls++
		}
	}

	plan, err := concordiaw5.TryDecideTurnFinish(concordiaw5.FinishTurnPlanIn{
		Action:        clampUTF8(action, 32),
		TaskName:      clampUTF8(taskName, 256),
		TaskNameEmpty: taskName == "",
		VerifyOk:      verifyErr == nil,
		VerifyErr:     clampUTF8(out.Error, 1024),
		StudyId:       clampUTF8(out.StudyID, 256),
		PolicySha:     clampUTF8(out.PolicySHA256, 128),
		ProofSha:      clampUTF8(out.ProofSHA256, 128),
		ReportSha:     clampUTF8(out.ReportSHA256, 128),
		SubmitReview:  submitReview,
		ReviewCtxErr:  ctxErr != nil,
		ReviewPostErr: postErr != nil,
	})
	if err != nil {
		return exthelper.TurnResponse{Action: "error", Data: out, MCPCalls: mcpCalls, Summary: err.Error()}, err
	}
	out.ReviewSubmitted = plan.ReviewSubmitted

	var retErr error
	if plan.ReturnErr {
		switch {
		case ctxErr != nil:
			retErr = ctxErr
		case postErr != nil:
			retErr = postErr
		default:
			retErr = verifyErr
		}
	}
	return exthelper.TurnResponse{
		Action:   plan.TurnAction,
		Data:     out,
		MCPCalls: mcpCalls,
		Summary:  plan.TurnSummary,
	}, retErr
}

// handleArtifactChecks satisfies Nectere's managed executable witness contract.
func (e *ConcordiaVerifierEngine) handleArtifactChecks(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash string, payload ConcordiaVerifierPayload, pre concordiaw5.ActionPrecondOut) (exthelper.TurnResponse, error) {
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
	assessment := formatConcordiaGateAssessment(taskName, passedAllRequired, passedCount, len(results), results, payload.ChallengeNote)

	var ctxErr, postErr error
	if pre.SubmitReview {
		ctxErr = ctx.Err()
		if ctxErr == nil {
			postErr = postWitnessReview(ctx, client, swarmID, taskName, !passedAllRequired, assessment, pre.Park, reportHash)
			mcpCalls++
		}
	}

	plan, err := concordiaw5.TryDecideGateWitnessOutcome(concordiaw5.GateWitnessPlanIn{
		TaskName:          clampUTF8(taskName, 256),
		TaskNameEmpty:     taskName == "",
		PassedAllRequired: passedAllRequired,
		PassedCount:       int64(passedCount),
		TotalCount:        int64(len(results)),
		FailedCount:       int64(failedCount),
		SubmitReview:      pre.SubmitReview,
		ReviewCtxErr:      ctxErr != nil,
		ReviewPostErr:     postErr != nil,
	})
	if err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: err.Error(), MCPCalls: mcpCalls}, err
	}

	out := GateWitnessResult{
		SwarmID:         swarmID,
		TaskName:        taskName,
		Passed:          plan.Passed,
		Dissent:         plan.Dissent,
		ChecksTotal:     len(results),
		ChecksPassed:    passedCount,
		ChecksFailed:    failedCount,
		ReviewSubmitted: plan.ReviewSubmitted,
		Assessment:      assessment,
		Results:         results,
	}
	var retErr error
	if plan.ReturnErr {
		if ctxErr != nil {
			retErr = ctxErr
		} else {
			retErr = postErr
		}
	}
	return exthelper.TurnResponse{
		Action:   plan.TurnAction,
		Data:     out,
		MCPCalls: mcpCalls,
		Summary:  plan.TurnSummary,
	}, retErr
}

func runConcordiaArtifactCheck(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, name string, chk GateCheckSpec) (res GateCheckResult, mcpCalls int) {
	start := time.Now()
	defer func() { res.DurationMs = time.Since(start).Milliseconds() }()

	kindNorm := strings.ToLower(strings.TrimSpace(chk.Kind))
	kindVal, _, kindTooLong := boundedField(kindNorm, 64)
	srcDec, decErr := concordiaw5.TryDecideArtifactCheckSource(
		kindVal,
		kindTooLong,
		chk.Required != nil,
		derefOr(chk.Required, true),
		strings.TrimSpace(chk.Path) != "",
		chk.InlineContent != "",
	)
	res = GateCheckResult{Name: name, Kind: kindNorm, Required: derefOr(chk.Required, true)}
	if decErr != nil {
		res.Detail = decErr.Error()
		return
	}
	res.Required = srcDec.Required
	if !srcDec.Ok {
		if kindTooLong {
			res.Detail = fmt.Sprintf("unsupported check kind %q (concordia-aggregation-verifier allows artifact_check only)", chk.Kind)
		} else {
			res.Detail = srcDec.Message
		}
		return
	}

	var content string
	var err error
	if srcDec.Source == "inline" {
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
	dec, err := concordiaw5.TryDecideProofSource(hasRaw, hasB64, client != nil, taskName == "")
	if err != nil {
		return nil, 0, err
	}
	if !dec.Ok {
		return nil, 0, errors.New(dec.Message)
	}
	switch dec.Source {
	case "raw":
		return bytes.Clone(payload.Input), 0, nil
	case "base64":
		decoded, bErr := base64.StdEncoding.DecodeString(strings.TrimSpace(payload.InputBase64))
		if bErr != nil {
			return nil, 0, fmt.Errorf("concordia-verifier: invalid input_base64: %w", bErr)
		}
		if len(decoded) == 0 {
			return nil, 0, errors.New("aggregation: missing proof")
		}
		return decoded, 0, nil
	default:
		slot := firstNonEmpty(payload.ProofSlot, ConcordiaAggregationSlot)
		return readVerifiedMCPArtifact(ctx, client, swarmID, taskName, slot)
	}
}

func loadConcordiaOutput(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName string, payload ConcordiaVerifierPayload) ([]byte, bool, int, error) {
	hasRaw := len(bytes.TrimSpace(payload.ExpectedOutput)) > 0
	hasB64 := strings.TrimSpace(payload.ExpectedOutputBase64) != ""
	dec, err := concordiaw5.TryDecideOutputSource(hasRaw, hasB64, client != nil, taskName == "")
	if err != nil {
		return nil, false, 0, err
	}
	if !dec.Ok {
		return nil, false, 0, errors.New(dec.Message)
	}
	switch dec.Source {
	case "raw":
		return bytes.Clone(payload.ExpectedOutput), true, 0, nil
	case "base64":
		decoded, bErr := base64.StdEncoding.DecodeString(strings.TrimSpace(payload.ExpectedOutputBase64))
		if bErr != nil {
			return nil, false, 0, fmt.Errorf("concordia-verifier: invalid expected_output_base64: %w", bErr)
		}
		if len(decoded) == 0 {
			return nil, false, 0, errors.New("aggregation: missing task output")
		}
		return decoded, true, 0, nil
	case "mcp":
		slot := firstNonEmpty(payload.OutputSlot, ConcordiaOutputSlot)
		raw, calls, rErr := readVerifiedMCPArtifact(ctx, client, swarmID, taskName, slot)
		if rErr != nil {
			return nil, false, calls, rErr
		}
		return raw, true, calls, nil
	default:
		return nil, false, 0, nil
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

	dVal, _, dTooLong := boundedField(digest, 128)
	actualSHA := sha256Hex([]byte(content))
	dec, decErr := concordiaw5.TryVerifyMcpArtifactMeta(hasContent, hasTruncation, truncated, dVal, dTooLong, actualSHA)
	if decErr != nil {
		return nil, 1, decErr
	}
	if !dec.Ok {
		return nil, 1, errors.New(dec.Message)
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
	trimmedNote := strings.TrimSpace(note)
	outStr, err := concordiaw5.TryFormatConcordiaAssessment(concordiaw5.ConcordiaAssessIn{
		Action:        clampUTF8(action, 32),
		TaskName:      clampUTF8(taskName, 256),
		TaskNameEmpty: taskName == "",
		Dissent:       out.Dissent,
		ErrMsg:        clampUTF8(out.Error, 1024),
		StudyId:       clampUTF8(out.StudyID, 256),
		PolicySha:     clampUTF8(out.PolicySHA256, 128),
		ProofSha:      clampUTF8(out.ProofSHA256, 128),
		ReportSha:     clampUTF8(out.ReportSHA256, 128),
		ReceivedCount: int64(len(out.ReceivedLabs)),
		ExpectedCount: int64(len(out.ExpectedLabs)),
		NoteTrimmed:   clampUTF8(trimmedNote, 4096),
		NoteNonempty:  trimmedNote != "",
	})
	if err == nil {
		return outStr
	}
	return truncateString(err.Error(), 4000)
}

func formatConcordiaGateAssessment(taskName string, passedAllRequired bool, passed, total int, results []GateCheckResult, note string) string {
	var b strings.Builder
	verdict := "APPROVE"
	if !passedAllRequired {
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
	pVal, _, pTooLong := boundedField(policySHA256, 128)
	if pTooLong || !isLowerHex64(pVal) {
		return nil, nil, errors.New("aggregation: required method needs a lowercase SHA-256 policy digest")
	}
	if len(input) == 0 {
		return nil, nil, errors.New("aggregation: missing proof")
	}
	report, err := evaluateConcordia(input)
	if err != nil {
		return nil, nil, err
	}
	dec, err := concordiaw5.TryVerifyPinnedPolicy(pVal, pTooLong, report.Result.AggregationSHA256, report.Result.Aggregate != nil)
	if err != nil {
		return nil, nil, err
	}
	if !dec.Ok {
		return nil, nil, errors.New(dec.Message)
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
	var schemaStr string
	var schemaPresent bool
	var schemaTooLong bool
	if wire.Schema != nil {
		schemaPresent = true
		schemaStr, _, schemaTooLong = boundedField(*wire.Schema, 128)
	}
	var minLabsFloor int64
	if wire.MinLabs != nil {
		minLabsFloor = int64(*wire.MinLabs)
	}
	var minSamplesFloor int64
	if wire.MinSamplesPerLab != nil {
		minSamplesFloor = *wire.MinSamplesPerLab
	}
	hdrDec, err := concordiaw5.TryValidateInputHeader(
		schemaPresent,
		schemaStr,
		schemaTooLong,
		len(wire.Study) > 0,
		len(wire.Keyring) > 0,
		wire.Summaries != nil,
		minLabsFloor,
		minSamplesFloor,
	)
	if err != nil {
		return nil, err
	}
	if !hdrDec.Ok {
		return nil, errors.New(hdrDec.Message)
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
	var expectedOverflow bool
	for lab := range pinned {
		if len(lab) > 256 || !utf8.ValidString(lab) {
			return nil, fmt.Errorf("aggregation: invalid expected lab ID %q", lab)
		}
		if len(expected) >= 256 {
			expectedOverflow = true
			break
		}
		expected = append(expected, lab)
	}
	received := make([]string, 0, len(summaries))
	var receivedOverflow bool
	for _, s := range summaries {
		if len(s.LabID) > 256 || !utf8.ValidString(s.LabID) {
			return nil, fmt.Errorf("aggregation: invalid summary lab ID %q", s.LabID)
		}
		if len(received) >= 256 {
			receivedOverflow = true
			break
		}
		received = append(received, s.LabID)
	}

	meta, err := concordiaw5.TryComputeEvalReportMeta(concordiaw5.EvalReportMetaIn{
		ExpectedLabs:     expected,
		ExpectedOverflow: expectedOverflow,
		ReceivedLabs:     received,
		ReceivedOverflow: receivedOverflow,
		StudyMinLabs:     int64(study.MinLabs),
		OptMinLabs:       int64(opts.MinLabs),
		StudyMinSamples:  study.MinSamplesPerLab,
		OptMinSamples:    opts.MinSamplesPerLab,
		Partial:          partial,
		WeightedMeanDec:  clampUTF8(agg.WeightedMeanDecimal, 128),
		Unit:             clampUTF8(agg.Unit, 128),
		TotalCount:       agg.TotalCount,
	})
	if err != nil {
		return nil, err
	}
	if !meta.Ok {
		return nil, errors.New(meta.Message)
	}

	canonicalKeys := make([]concordia.PinnedLabKey, 0, len(meta.ExpectedLabs))
	for _, lab := range meta.ExpectedLabs {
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
	}{study, concordia.Keyring{Schema: keyring.Schema, Labs: canonicalKeys}, int(meta.MinLabsRequired), meta.MinSamplesPerLab}
	policyJSON, err := json.Marshal(policy)
	if err != nil {
		return nil, fmt.Errorf("aggregation: encode policy: %w", err)
	}
	hasher := sha256.New()
	hasher.Write([]byte(concordiaPolicyDigestDomain))
	hasher.Write(policyJSON)
	policyDigest := hex.EncodeToString(hasher.Sum(nil))

	var aggregate *concordia.AggregateResult
	if !partial {
		aggregate = &agg
	}
	report := concordiaAgentReport{
		Schema:  "agent-report/v1",
		Project: "nectere",
		Status:  meta.Status,
		Summary: meta.Summary,
		Result: concordiaResult{
			AggregationSHA256: policyDigest,
			StudyID:           study.StudyID,
			MetricName:        study.MetricName,
			Unit:              study.Unit,
			DefinitionDigest:  digest,
			ExpectedLabs:      meta.ExpectedLabs,
			ReceivedLabs:      meta.ReceivedLabs,
			MissingLabs:       meta.MissingLabs,
			MinLabsRequired:   int(meta.MinLabsRequired),
			MinSamplesPerLab:  meta.MinSamplesPerLab,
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
	tDec, err := concordiaw5.TryValidateJsonTokenRule(int64(depth), allowNull, tok == nil, false, true, false, "")
	if err != nil {
		return err
	}
	if !tDec.Ok {
		return errors.New(tDec.Message)
	}
	if tok == nil {
		return nil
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
			key, keyIsStr := kt.(string)
			lower := strings.ToLower(key)
			dupOrUpper := keyIsStr && (key != lower || seen[lower])
			kDec, err := concordiaw5.TryValidateJsonTokenRule(int64(depth), allowNull, false, true, keyIsStr, dupOrUpper, clampUTF8(key, 256))
			if err != nil {
				return err
			}
			if !kDec.Ok {
				return errors.New(kDec.Message)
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
	dDec, err := concordiaw5.TryValidateJsonDepth(int64(depth))
	if err != nil {
		return err
	}
	if !dDec.Ok {
		return errors.New(dDec.Message)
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
	sVal, _, tooLong := boundedField(s, 128)
	if tooLong {
		return false
	}
	ok, err := concordiaw5.TryIsLowerHex64(sVal)
	return err == nil && ok
}
