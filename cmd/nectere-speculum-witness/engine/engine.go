// Package engine implements the zero-LLM-token, zero-os/exec Speculum/Witness/Tessera
// build reproduction and Conspectus workspace checkpoint witness engine for Nectere.
package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/WillBeebe/nectere-extensions/cmd/nectere-speculum-witness/engine/internal/speculumw5/filespolicy"
	"github.com/WillBeebe/nectere-extensions/cmd/nectere-speculum-witness/engine/internal/speculumw5/speculumcore"
	"github.com/WillBeebe/nectere/sdk/exthelper"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/tessera"
	"github.com/WillBeebe/speculum/witness"
)

const (
	// AgentName is the Nectere executable extension identifier.
	AgentName = "speculum-repro-witness"
	// MethodDomain identifies Speculum reproduction witness verification turns.
	MethodDomain = "nectere/speculum/v1"
	// DefaultEvidenceSlot is the default MCP artifact slot for reproduction evidence.
	DefaultEvidenceSlot = "reproduction"
	// MaxAssessmentBytes bounds emitted witness review assessments.
	MaxAssessmentBytes = 4000

	// VerdictUnavailable indicates the owner attestation and artifact verified,
	// while the independent witness reply was absent.
	VerdictUnavailable = "unavailable"
	// VerdictPolicyValid indicates validate_policy passed all pin and challenge checks.
	VerdictPolicyValid = "policy_valid"
)

// Machine-readable failure reason codes extending speculum.ReasonCode.
const (
	ReasonPairFingerprintMismatch = "pair_fingerprint_mismatch"
	ReasonIdentityPinMismatch     = "identity_pin_mismatch"
	ReasonFormaRecipeInvalid      = "forma_recipe_invalid"
	ReasonChallengeExpired        = "challenge_expired"
	ReasonChallengeInvalid        = "challenge_invalid"
	ReasonWitnessUnavailable      = "witness_unavailable"
	ReasonSameArtifactFile        = "same_artifact_file"
	ReasonPathEscape              = "path_escape"
	ReasonSymlinkRejected         = "symlink_rejected"
)

// ReproductionEvidence mirrors nectere/internal/reproduction.Evidence.
type ReproductionEvidence struct {
	Owner   *speculum.AttestationEnvelope `json:"owner,omitempty"`
	Witness *speculum.AttestationEnvelope `json:"witness,omitempty"`
}

// SpeculumIssue records one structured verification or policy failure.
type SpeculumIssue struct {
	Side   string `json:"side,omitempty"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// SpeculumWitnessPayload configures one deterministic Speculum reproduction
// verification or managed executable witness turn.
type SpeculumWitnessPayload struct {
	Action             string `json:"action,omitempty"`
	SwarmID            string `json:"swarm_id,omitempty"`
	TaskName           string `json:"task_name,omitempty"`
	ExpectedReportHash string `json:"expected_report_hash,omitempty"`
	WorkDir            string `json:"work_dir,omitempty"`
	NowUTC             string `json:"now_utc,omitempty"`

	// Pinned Tessera pair inputs (exactly one pair source + pair_sha256 required).
	Pair       *tessera.Pair `json:"pair,omitempty"`
	PairWire   string        `json:"pair_wire,omitempty"`
	PairBase64 string        `json:"pair_base64,omitempty"`
	PairPath   string        `json:"pair_path,omitempty"`
	PairSHA256 string        `json:"pair_sha256,omitempty"`
	OwnerID    string        `json:"owner_id,omitempty"`
	WitnessID  string        `json:"witness_id,omitempty"`

	// Pinned source revision and Forma recipe digest / canonical recipe bytes.
	SourceRevision    string `json:"source_revision,omitempty"`
	RecipeDigest      string `json:"recipe_digest,omitempty"`
	FormaRecipe       string `json:"forma_recipe,omitempty"`
	FormaRecipeBase64 string `json:"forma_recipe_base64,omitempty"`
	FormaRecipePath   string `json:"forma_recipe_path,omitempty"`

	// Optional signed Testis single-use challenge (enforces 24h lifetime and binding).
	Request *nex.SignedPacket `json:"request,omitempty"`

	// Dual attestations (inline envelopes, base64, confined paths, or MCP slots).
	OwnerAttestation       *speculum.AttestationEnvelope `json:"owner_attestation,omitempty"`
	OwnerAttestationBase64 string                        `json:"owner_attestation_base64,omitempty"`
	OwnerAttestationPath   string                        `json:"owner_attestation_path,omitempty"`
	OwnerAttestationSlot   string                        `json:"owner_attestation_slot,omitempty"`

	WitnessAttestation       *speculum.AttestationEnvelope `json:"witness_attestation,omitempty"`
	WitnessAttestationBase64 string                        `json:"witness_attestation_base64,omitempty"`
	WitnessAttestationPath   string                        `json:"witness_attestation_path,omitempty"`
	WitnessAttestationSlot   string                        `json:"witness_attestation_slot,omitempty"`

	// Combined reproduction.Evidence JSON bundle (inline, base64, or MCP slot).
	Evidence       json.RawMessage `json:"evidence,omitempty"`
	EvidenceBase64 string          `json:"evidence_base64,omitempty"`
	EvidenceSlot   string          `json:"evidence_slot,omitempty"`

	// Local artifact paths (strictly confined inside workspace_root via os.OpenRoot+O_NOFOLLOW+SameFile).
	OwnerArtifactPath   string `json:"owner_artifact_path,omitempty"`
	WitnessArtifactPath string `json:"witness_artifact_path,omitempty"`
	SharedArtifactPath  string `json:"shared_artifact_path,omitempty"`
	RequireFiles        *bool  `json:"require_files,omitempty"`

	// Witness review submission and managed check controls.
	SubmitReview  *bool               `json:"submit_review,omitempty"`
	Park          *bool               `json:"park,omitempty"`
	ChallengeNote string              `json:"challenge_note,omitempty"`
	Checks        []ArtifactCheckSpec `json:"checks,omitempty"`
}

// SpeculumVerifyResult is the structured output of one Speculum verification turn.
type SpeculumVerifyResult struct {
	Action              string                         `json:"action"`
	MethodDomain        string                         `json:"method_domain"`
	SwarmID             string                         `json:"swarm_id,omitempty"`
	TaskName            string                         `json:"task_name,omitempty"`
	Verdict             string                         `json:"verdict"`
	Status              string                         `json:"status"`
	Passed              bool                           `json:"passed"`
	Dissent             bool                           `json:"dissent"`
	PairSHA256          string                         `json:"pair_sha256,omitempty"`
	OwnerID             string                         `json:"owner_id,omitempty"`
	WitnessID           string                         `json:"witness_id,omitempty"`
	RequestID           string                         `json:"request_id,omitempty"`
	DistinctSigners     bool                           `json:"distinct_signers"`
	SourceRevisionMatch bool                           `json:"source_revision_match"`
	RecipeDigestMatch   bool                           `json:"recipe_digest_match"`
	ArtifactDigestMatch bool                           `json:"artifact_digest_match"`
	FilesCompared       bool                           `json:"files_compared"`
	SourceRevision      string                         `json:"source_revision,omitempty"`
	RecipeDigest        string                         `json:"recipe_digest,omitempty"`
	OwnerSHA256         string                         `json:"owner_sha256,omitempty"`
	OwnerSize           int64                          `json:"owner_size,omitempty"`
	WitnessSHA256       string                         `json:"witness_sha256,omitempty"`
	WitnessSize         int64                          `json:"witness_size,omitempty"`
	FirstDiffOffset     *int64                         `json:"first_diff_offset,omitempty"`
	AttestationA        *speculum.AttestationSummary   `json:"attestation_a,omitempty"`
	AttestationB        *speculum.AttestationSummary   `json:"attestation_b,omitempty"`
	FileChecks          []speculum.FileCheck           `json:"file_checks,omitempty"`
	FileComparison      *speculum.FileComparison       `json:"file_comparison,omitempty"`
	SignedMismatch      *speculum.SignedMismatchDetail `json:"signed_mismatch,omitempty"`
	ReasonCodes         []string                       `json:"reason_codes,omitempty"`
	Issues              []SpeculumIssue                `json:"issues,omitempty"`
	ReviewSubmitted     bool                           `json:"review_submitted"`
	Assessment          string                         `json:"assessment,omitempty"`
	Error               string                         `json:"error,omitempty"`
}

// SpeculumWitnessEngine implements the signed extension "speculum-repro-witness".
type SpeculumWitnessEngine struct {
	now func() time.Time
}

var _ exthelper.Engine = (*SpeculumWitnessEngine)(nil)

// NewSpeculumWitnessEngine constructs a deterministic Speculum reproduction witness engine.
func NewSpeculumWitnessEngine() *SpeculumWitnessEngine {
	return &SpeculumWitnessEngine{now: func() time.Time { return time.Now().UTC() }}
}

// NewSpeculumWitnessEngineWithClock constructs an engine with a caller-supplied UTC clock.
func NewSpeculumWitnessEngineWithClock(clock func() time.Time) *SpeculumWitnessEngine {
	if clock == nil {
		return NewSpeculumWitnessEngine()
	}
	return &SpeculumWitnessEngine{now: clock}
}

func (e *SpeculumWitnessEngine) Name() string { return AgentName }

func (e *SpeculumWitnessEngine) Capabilities() []string {
	return []string{"validate_policy", "verify_reproduction", "verify_checkpoint", "inspect_checkpoint", "artifact_check", "nex_witness_review"}
}

func (e *SpeculumWitnessEngine) currentTime(nowUTC string) (time.Time, error) {
	ts := strings.TrimSpace(nowUTC)
	if ts != "" {
		parsed, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			return time.Time{}, fmt.Errorf("speculum-witness: invalid now_utc: %w", err)
		}
		return parsed.UTC(), nil
	}
	if e != nil && e.now != nil {
		return e.now().UTC(), nil
	}
	return time.Now().UTC(), nil
}

func (e *SpeculumWitnessEngine) HandleTurn(ctx context.Context, client exthelper.SidecarClient, auth exthelper.ExecAuthEnvelope, req exthelper.TurnRequest) (exthelper.TurnResponse, error) {
	rawPayload := bytes.TrimSpace(req.Payload)
	if len(rawPayload) == 0 {
		if p := strings.TrimSpace(req.Prompt); strings.HasPrefix(p, "{") {
			rawPayload = []byte(p)
		}
	}
	if len(rawPayload) == 0 {
		routeEmpty, ferr := speculumcore.TryRouteSpeculumTurn(speculumcore.SpeculumRouteIn{PayloadEmpty: true, PeekUtf8Ok: true, ActionUtf8Ok: true})
		if ferr != nil {
			return exthelper.TurnResponse{Action: "fail_closed", Summary: "speculum routing error"}, fariInternalError("speculumcore", "RouteSpeculumTurn", ferr)
		}
		return exthelper.TurnResponse{Action: routeEmpty.TurnAction, Summary: routeEmpty.Summary}, errors.New(routeEmpty.ErrMsg)
	}
	peekedAction, err := peekStrictAction(rawPayload)
	if err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "invalid speculum-witness payload"}, fmt.Errorf("speculum-witness: parse payload: %w", err)
	}
	pStr, _, pTooLong, pUTF8 := prepBoundedStr(peekedAction, 64)
	cpRoute, cerr := speculumcore.TryRouteSpeculumTurn(speculumcore.SpeculumRouteIn{
		PayloadEmpty: false, PeekAction: pStr, PeekTooLong: pTooLong, PeekUtf8Ok: pUTF8, ActionUtf8Ok: true,
	})
	if cerr != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "speculum routing error"}, fariInternalError("speculumcore", "RouteSpeculumTurn", cerr)
	}
	if cpRoute.Mode == "checkpoint" {
		var cpPayload ConspectusWitnessPayload
		if err := decodeStrictJSON(rawPayload, &cpPayload, true); err != nil {
			return exthelper.TurnResponse{Action: "error", Summary: "invalid speculum-witness checkpoint payload"}, fmt.Errorf("speculum-witness: parse checkpoint payload: %w", err)
		}
		if len(cpPayload.Checks) > 0 {
			return exthelper.TurnResponse{Action: "fail_closed", Summary: "cannot combine action and checks"}, errors.New("speculum-witness: cannot combine action and checks in one turn")
		}
		swarmID := firstNonEmpty(cpPayload.SwarmID, req.SwarmID, auth.SwarmID)
		taskName := firstNonEmpty(cpPayload.TaskName, req.TaskName)
		reportHash := strings.TrimSpace(cpPayload.ExpectedReportHash)
		return handleCheckpointTurn(ctx, client, auth, req, swarmID, taskName, reportHash, peekedAction, cpPayload, AgentName)
	}

	var payload SpeculumWitnessPayload
	if err := decodeStrictJSON(rawPayload, &payload, true); err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "invalid speculum-witness payload"}, fmt.Errorf("speculum-witness: parse payload: %w", err)
	}

	swarmID := firstNonEmpty(payload.SwarmID, req.SwarmID, auth.SwarmID)
	taskName := firstNonEmpty(payload.TaskName, req.TaskName)
	reportHash := strings.TrimSpace(payload.ExpectedReportHash)
	action := strings.ToLower(strings.TrimSpace(payload.Action))
	aStr, _, aTooLong, aUTF8 := prepBoundedStr(action, 64)
	route, rerr := speculumcore.TryRouteSpeculumTurn(speculumcore.SpeculumRouteIn{
		PayloadEmpty: false, PeekAction: pStr, PeekTooLong: pTooLong, PeekUtf8Ok: pUTF8,
		ActionNorm: aStr, ActionTooLong: aTooLong, ActionUtf8Ok: aUTF8,
		ChecksCount:     int64(len(payload.Checks)),
		SubmitReviewSet: payload.SubmitReview != nil,
		SubmitReviewVal: payload.SubmitReview != nil && *payload.SubmitReview,
	})
	if rerr != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "speculum routing error"}, fariInternalError("speculumcore", "RouteSpeculumTurn", rerr)
	}
	if !route.Ok {
		if route.Summary == "unsupported speculum-witness action" {
			return exthelper.TurnResponse{Action: route.TurnAction, Summary: route.Summary}, fmt.Errorf("speculum-witness: unsupported action %q", payload.Action)
		}
		if route.Mode == "validate_policy" {
			return exthelper.TurnResponse{Action: "fail_closed", Summary: "validate_policy cannot submit witness review"}, errors.New("speculum-witness: validate_policy cannot submit nex_witness_review (use verify or verify_reproduction)")
		}
		return exthelper.TurnResponse{Action: route.TurnAction, Summary: route.Summary}, errors.New(route.ErrMsg)
	}
	if route.Mode == "artifact_checks" {
		return e.handleArtifactChecks(ctx, client, swarmID, taskName, reportHash, payload, req.Park)
	}

	workRoot, rootErr := resolveWorkspaceRoot(firstNonEmpty(req.WorkspaceRoot, auth.WorkspaceRoot), payload.WorkDir)
	if rootErr != nil {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid work_dir outside workspace root"}, fmt.Errorf("speculum-witness: %w", rootErr)
	}

	now, err := e.currentTime(payload.NowUTC)
	if err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "invalid now_utc"}, err
	}

	if route.Mode == "validate_policy" {
		return e.handleValidatePolicy(workRoot, swarmID, taskName, now, payload)
	}
	return e.handleVerify(ctx, client, workRoot, swarmID, taskName, reportHash, action, now, payload, req.Park)
}

func resolveWorkspaceRoot(enforcedRoot, payloadWorkDir string) (string, error) {
	base := strings.TrimSpace(enforcedRoot)
	wd := strings.TrimSpace(payloadWorkDir)
	if base == "" {
		return wd, nil
	}
	if wd == "" {
		return base, nil
	}
	if strings.ContainsRune(base, 0) || strings.ContainsRune(wd, 0) {
		return "", errors.New("workspace path contains NUL byte")
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return "", fmt.Errorf("invalid workspace_root: %w", err)
	}
	evalBase, err := filepath.EvalSymlinks(absBase)
	if err != nil {
		return "", fmt.Errorf("resolve workspace_root: %w", err)
	}
	if cleanWD, cerr := filepath.Abs(wd); cerr == nil {
		if evalWD, eerr := filepath.EvalSymlinks(cleanWD); eerr == nil && evalWD == evalBase {
			return evalBase, nil
		}
	}
	rel, err := normalizeRelativePath(absBase, evalBase, wd)
	if err != nil {
		return "", fmt.Errorf("work_dir %q escapes workspace_root: %w", wd, err)
	}
	root, err := os.OpenRoot(evalBase)
	if err != nil {
		return "", err
	}
	defer root.Close()
	parts := strings.Split(filepath.ToSlash(rel), "/")
	cur := root
	var opened []*os.Root
	defer func() {
		for i := len(opened) - 1; i >= 0; i-- {
			_ = opened[i].Close()
		}
	}()
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("work_dir %q escapes workspace_root", wd)
		}
		info, lerr := cur.Lstat(part)
		if lerr != nil {
			return "", fmt.Errorf("work_dir %q: %w", wd, lerr)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", fmt.Errorf("work_dir %q must be a real directory inside workspace_root", wd)
		}
		next, oerr := cur.OpenRoot(part)
		if oerr != nil {
			return "", fmt.Errorf("work_dir %q: %w", wd, oerr)
		}
		opened = append(opened, next)
		cur = next
	}
	return filepath.Join(evalBase, rel), nil
}

type verifiedPolicy struct {
	pair            tessera.Pair
	pairSHA256      string
	sourceRevision  string
	recipeDigest    string
	job             *witness.Job
	challengeIssued *time.Time
}

func (e *SpeculumWitnessEngine) validatePolicyInputs(workRoot string, now time.Time, payload SpeculumWitnessPayload) (verifiedPolicy, []SpeculumIssue) {
	var vp verifiedPolicy
	var issues []SpeculumIssue

	pair, pairPin, pairIssues := loadAndVerifyPair(workRoot, payload)
	issues = append(issues, pairIssues...)
	if len(pairIssues) == 0 {
		vp.pair = pair
		vp.pairSHA256 = pairPin
	}

	srcRev, recipeDig, srIssues := resolveSourceAndRecipe(workRoot, payload)
	issues = append(issues, srIssues...)
	if len(srIssues) == 0 {
		vp.sourceRevision = srcRev
		vp.recipeDigest = recipeDig
	}

	if payload.Request != nil && len(issues) == 0 {
		if !isLowerHex64(vp.sourceRevision) {
			issues = append(issues, SpeculumIssue{
				Code:   ReasonChallengeInvalid,
				Detail: "testis challenge requires source_revision to be a lowercase 64-hex SHA-256 digest",
			})
		} else {
			job, err := witness.Open(witness.Pair(vp.pair), witness.Inputs{Source: vp.sourceRevision, Recipe: vp.recipeDigest}, *payload.Request, now)
			if err != nil {
				issues = append(issues, SpeculumIssue{
					Code:   classifyChallengeError(err),
					Detail: fmt.Sprintf("open testis challenge: %v", err),
				})
			} else {
				vp.job = job
				if issued, perr := time.Parse(time.RFC3339Nano, payload.Request.CreatedAtUTC); perr == nil {
					t := issued.UTC()
					vp.challengeIssued = &t
				}
			}
		}
	}

	return vp, issues
}

func (e *SpeculumWitnessEngine) handleValidatePolicy(workRoot, swarmID, taskName string, now time.Time, payload SpeculumWitnessPayload) (exthelper.TurnResponse, error) {
	vp, issues := e.validatePolicyInputs(workRoot, now, payload)
	if len(issues) > 0 {
		out := buildUnverifiableResult("validate_policy", swarmID, taskName, vp, issues)
		err := errors.New(out.Error)
		return exthelper.TurnResponse{
			Action: "reject", Data: out,
			Summary: "speculum validate_policy rejected: " + truncateString(out.Error, 200),
		}, err
	}
	out := SpeculumVerifyResult{
		Action:              "validate_policy",
		MethodDomain:        MethodDomain,
		SwarmID:             swarmID,
		TaskName:            taskName,
		Verdict:             VerdictPolicyValid,
		Status:              string(speculum.StatusOK),
		Passed:              true,
		Dissent:             false,
		PairSHA256:          vp.pairSHA256,
		OwnerID:             vp.pair.Owner.ID(),
		WitnessID:           vp.pair.Witness.ID(),
		DistinctSigners:     true,
		SourceRevisionMatch: true,
		RecipeDigestMatch:   true,
		SourceRevision:      vp.sourceRevision,
		RecipeDigest:        vp.recipeDigest,
	}
	if vp.job != nil {
		out.RequestID = vp.job.ID()
	}
	out.Assessment = formatSpeculumAssessment("validate_policy", taskName, out, payload.ChallengeNote)
	return exthelper.TurnResponse{
		Action: "validate_policy", Data: out,
		Summary: fmt.Sprintf("speculum validate_policy ok (pair=%.12s recipe=%.12s)", out.PairSHA256, out.RecipeDigest),
	}, nil
}

func makeVerifyPrecheckIn(client exthelper.SidecarClient, taskName, reportHash string, hasJob bool, payload SpeculumWitnessPayload) speculumcore.VerifyPrecheckIn {
	return speculumcore.VerifyPrecheckIn{
		HasClient: client != nil, TaskNameEmpty: taskName == "", ReportHashEmpty: reportHash == "",
		SubmitReviewSet: payload.SubmitReview != nil, SubmitReviewVal: payload.SubmitReview != nil && *payload.SubmitReview,
		HasJob: hasJob, RequireFilesSet: payload.RequireFiles != nil, RequireFilesVal: payload.RequireFiles != nil && *payload.RequireFiles,
		SharedPathEmpty:  strings.TrimSpace(payload.SharedArtifactPath) == "",
		OwnerPathEmpty:   strings.TrimSpace(payload.OwnerArtifactPath) == "",
		WitnessPathEmpty: strings.TrimSpace(payload.WitnessArtifactPath) == "",
	}
}

func (e *SpeculumWitnessEngine) handleVerify(ctx context.Context, client exthelper.SidecarClient, workRoot, swarmID, taskName, reportHash, action string, now time.Time, payload SpeculumWitnessPayload, reqPark bool) (exthelper.TurnResponse, error) {
	preSR, perr := speculumcore.TryPrecheckSpeculumVerify(makeVerifyPrecheckIn(client, taskName, reportHash, false, payload))
	if perr != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "speculum precheck error"}, fariInternalError("speculumcore", "PrecheckSpeculumVerify", perr)
	}
	if preSR.FatalTurn {
		return exthelper.TurnResponse{Action: "error", Summary: preSR.FatalSummary}, errors.New(preSR.FatalErr)
	}
	submitReview := preSR.SubmitReview

	mcpCalls := 0
	vp, issues := e.validatePolicyInputs(workRoot, now, payload)
	if len(issues) > 0 {
		out := buildUnverifiableResult(action, swarmID, taskName, vp, issues)
		return finishSpeculumTurn(ctx, client, swarmID, taskName, reportHash, action, out, errors.New(out.Error), mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
	}

	prePost, pperr := speculumcore.TryPrecheckSpeculumVerify(makeVerifyPrecheckIn(client, taskName, reportHash, vp.job != nil, payload))
	if pperr != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "speculum precheck error"}, fariInternalError("speculumcore", "PrecheckSpeculumVerify", pperr)
	}
	if !prePost.Ok {
		issues = append(issues, SpeculumIssue{Code: prePost.IssueCode, Detail: prePost.IssueDetail})
		out := buildUnverifiableResult(action, swarmID, taskName, vp, issues)
		return finishSpeculumTurn(ctx, client, swarmID, taskName, reportHash, action, out, errors.New(out.Error), mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
	}
	requireFiles := prePost.RequireFiles

	ownerEnv, witnessEnv, witnessSupplied, calls, loadIssues := loadAttestations(ctx, client, workRoot, swarmID, taskName, payload)
	mcpCalls += calls
	if len(loadIssues) > 0 {
		out := buildUnverifiableResult(action, swarmID, taskName, vp, loadIssues)
		return finishSpeculumTurn(ctx, client, swarmID, taskName, reportHash, action, out, errors.New(out.Error), mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
	}

	// Verify owner attestation first.
	if ownerEnv == nil {
		issues = append(issues, SpeculumIssue{Side: "owner", Code: string(speculum.ReasonMissingData), Detail: "owner attestation is required"})
		out := buildUnverifiableResult(action, swarmID, taskName, vp, issues)
		return finishSpeculumTurn(ctx, client, swarmID, taskName, reportHash, action, out, errors.New(out.Error), mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
	}
	attA, pktHashA, ownerIssues := verifySingleRoleAttestation("owner", ownerEnv, vp.pair.Owner, vp, now)
	if len(ownerIssues) > 0 {
		out := buildUnverifiableResult(action, swarmID, taskName, vp, ownerIssues)
		return finishSpeculumTurn(ctx, client, swarmID, taskName, reportHash, action, out, errors.New(out.Error), mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
	}
	sumA := summarizeAttestation(attA, pktHashA)

	// Handle genuinely absent witness reply -> unavailable (only after owner attestation + owner artifact verify!).
	if !witnessSupplied {
		out, verifyErr := verifyAbsentWitness(action, swarmID, taskName, workRoot, vp, attA, sumA, payload, requireFiles)
		return finishSpeculumTurn(ctx, client, swarmID, taskName, reportHash, action, out, verifyErr, mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
	}

	// Verify witness attestation.
	if witnessEnv == nil {
		issues = append(issues, SpeculumIssue{Side: "witness", Code: string(speculum.ReasonMissingData), Detail: "witness attestation is missing"})
		out := buildUnverifiableResult(action, swarmID, taskName, vp, issues)
		out.AttestationA = &sumA
		out.OwnerSHA256 = attA.ArtifactSHA256
		out.OwnerSize = attA.ArtifactSize
		return finishSpeculumTurn(ctx, client, swarmID, taskName, reportHash, action, out, errors.New(out.Error), mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
	}
	attB, pktHashB, witnessIssues := verifySingleRoleAttestation("witness", witnessEnv, vp.pair.Witness, vp, now)
	if len(witnessIssues) > 0 {
		out := buildUnverifiableResult(action, swarmID, taskName, vp, witnessIssues)
		out.AttestationA = &sumA
		out.OwnerSHA256 = attA.ArtifactSHA256
		out.OwnerSize = attA.ArtifactSize
		return finishSpeculumTurn(ctx, client, swarmID, taskName, reportHash, action, out, errors.New(out.Error), mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
	}
	sumB := summarizeAttestation(attB, pktHashB)

	// Run Speculum's canonical dual-attestation comparison against pinned keys, source, and recipe.
	comp := speculum.Compare(speculum.CompareOptions{
		AttestationA:           ownerEnv,
		KeyA:                   vp.pair.Owner,
		AttestationB:           witnessEnv,
		KeyB:                   vp.pair.Witness,
		RequireFiles:           false,
		ExpectedSourceRevision: vp.sourceRevision,
		ExpectedRecipeDigest:   vp.recipeDigest,
	})
	if comp.Verdict == speculum.VerdictUnverifiable {
		for _, iss := range comp.Issues {
			issues = append(issues, SpeculumIssue{Side: iss.Side, Code: string(iss.Code), Detail: iss.Detail})
		}
		if len(issues) == 0 {
			issues = append(issues, SpeculumIssue{Code: string(speculum.ReasonInvalidAttestation), Detail: "speculum comparison returned unverifiable"})
		}
		out := buildUnverifiableResult(action, swarmID, taskName, vp, issues)
		out.AttestationA = &sumA
		out.AttestationB = &sumB
		out.OwnerSHA256 = attA.ArtifactSHA256
		out.OwnerSize = attA.ArtifactSize
		out.WitnessSHA256 = attB.ArtifactSHA256
		out.WitnessSize = attB.ArtifactSize
		return finishSpeculumTurn(ctx, client, swarmID, taskName, reportHash, action, out, errors.New(out.Error), mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
	}

	// Verify local artifact files via os.OpenRoot + O_NOFOLLOW + os.SameFile + single-pass streaming compare.
	fileChecks, fileComp, filesCompared, fileIssues := verifyConfinedArtifacts(workRoot, payload, requireFiles, attA, attB, comp.ArtifactDigestMatch)
	if len(fileIssues) > 0 {
		out := buildUnverifiableResult(action, swarmID, taskName, vp, fileIssues)
		out.SourceRevisionMatch = comp.SourceRevisionMatch
		out.RecipeDigestMatch = comp.RecipeDigestMatch
		out.ArtifactDigestMatch = comp.ArtifactDigestMatch
		out.FilesCompared = filesCompared
		out.AttestationA = &sumA
		out.AttestationB = &sumB
		out.OwnerSHA256 = attA.ArtifactSHA256
		out.OwnerSize = attA.ArtifactSize
		out.WitnessSHA256 = attB.ArtifactSHA256
		out.WitnessSize = attB.ArtifactSize
		out.FileChecks = fileChecks
		out.FileComparison = fileComp
		return finishSpeculumTurn(ctx, client, swarmID, taskName, reportHash, action, out, errors.New(out.Error), mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
	}

	out := SpeculumVerifyResult{
		Action:              action,
		MethodDomain:        MethodDomain,
		SwarmID:             swarmID,
		TaskName:            taskName,
		PairSHA256:          vp.pairSHA256,
		OwnerID:             vp.pair.Owner.ID(),
		WitnessID:           vp.pair.Witness.ID(),
		DistinctSigners:     comp.DistinctSigners,
		SourceRevisionMatch: comp.SourceRevisionMatch,
		RecipeDigestMatch:   comp.RecipeDigestMatch,
		ArtifactDigestMatch: comp.ArtifactDigestMatch,
		FilesCompared:       filesCompared,
		SourceRevision:      attA.SourceRevision,
		RecipeDigest:        attA.RecipeDigest,
		OwnerSHA256:         attA.ArtifactSHA256,
		OwnerSize:           attA.ArtifactSize,
		WitnessSHA256:       attB.ArtifactSHA256,
		WitnessSize:         attB.ArtifactSize,
		AttestationA:        &sumA,
		AttestationB:        &sumB,
		FileChecks:          fileChecks,
		FileComparison:      fileComp,
	}
	if vp.job != nil {
		out.RequestID = vp.job.ID()
	}

	cv, cerr := speculumcore.TryEvaluateComparisonVerdict(speculumcore.CompareVerdictIn{
		IsUnverifiable: false,
		IsReproduced:   comp.Verdict == speculum.VerdictReproduced,
		HasFirstDiff:   fileComp != nil && fileComp.FirstDiffOffset != nil,
		SubmitReview:   submitReview,
		HasClient:      client != nil,
		TaskNameEmpty:  taskName == "",
	})
	if cerr != nil {
		return finishSpeculumTurn(ctx, client, swarmID, taskName, reportHash, action, out, fariInternalError("speculumcore", "EvaluateComparisonVerdict", cerr), mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
	}
	out.Verdict = cv.Verdict
	out.Status = cv.Status
	out.Passed = cv.Passed
	out.Dissent = cv.Dissent
	if !cv.Dissent {
		return finishSpeculumTurn(ctx, client, swarmID, taskName, reportHash, action, out, nil, mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
	}

	// VerdictSignedMismatch: both independent Ed25519 attestations & local files verified, yet bytes differ.
	var firstDiff *int64
	if fileComp != nil && fileComp.FirstDiffOffset != nil {
		v := *fileComp.FirstDiffOffset
		firstDiff = &v
	}
	out.FirstDiffOffset = firstDiff
	out.SignedMismatch = &speculum.SignedMismatchDetail{
		SourceRevision:  attA.SourceRevision,
		RecipeDigest:    attA.RecipeDigest,
		ArtifactSHA256A: attA.ArtifactSHA256,
		ArtifactSizeA:   attA.ArtifactSize,
		ArtifactSHA256B: attB.ArtifactSHA256,
		ArtifactSizeB:   attB.ArtifactSize,
		SignerIDA:       attA.SignerID,
		SignerIDB:       attB.SignerID,
		FirstDiffOffset: firstDiff,
	}
	mismatchErr := fmt.Errorf("speculum signed_mismatch: owner=%s witness=%s", attA.ArtifactSHA256[:12], attB.ArtifactSHA256[:12])
	if firstDiff != nil {
		mismatchErr = fmt.Errorf("speculum signed_mismatch: owner=%s witness=%s first_diff_offset=%d", attA.ArtifactSHA256[:12], attB.ArtifactSHA256[:12], *firstDiff)
	}
	out.Error = mismatchErr.Error()
	return finishSpeculumTurn(ctx, client, swarmID, taskName, reportHash, action, out, mismatchErr, mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
}

func verifyAbsentWitness(action, swarmID, taskName, workRoot string, vp verifiedPolicy, attA speculum.Attestation, sumA speculum.AttestationSummary, payload SpeculumWitnessPayload, requireFiles bool) (SpeculumVerifyResult, error) {
	var fileChecks []speculum.FileCheck
	ownerPath := strings.TrimSpace(payload.OwnerArtifactPath)
	if requireFiles && ownerPath == "" {
		issues := []SpeculumIssue{{Side: "owner", Code: string(speculum.ReasonArtifactFileMissing), Detail: "owner_artifact_path is required to verify owner result when witness is absent"}}
		out := buildUnverifiableResult(action, swarmID, taskName, vp, issues)
		out.AttestationA = &sumA
		out.OwnerSHA256 = attA.ArtifactSHA256
		out.OwnerSize = attA.ArtifactSize
		return out, errors.New(out.Error)
	}
	if ownerPath != "" {
		fc, issue := verifyOneConfinedArtifact("owner", workRoot, ownerPath, attA)
		fileChecks = append(fileChecks, fc)
		if issue != nil {
			out := buildUnverifiableResult(action, swarmID, taskName, vp, []SpeculumIssue{*issue})
			out.AttestationA = &sumA
			out.OwnerSHA256 = attA.ArtifactSHA256
			out.OwnerSize = attA.ArtifactSize
			out.FileChecks = fileChecks
			return out, errors.New(out.Error)
		}
	}
	unavailErr := errors.New("speculum unavailable: owner result verified, independent witness attestation absent")
	out := SpeculumVerifyResult{
		Action:              action,
		MethodDomain:        MethodDomain,
		SwarmID:             swarmID,
		TaskName:            taskName,
		Verdict:             VerdictUnavailable,
		Status:              string(speculum.StatusAttention),
		Passed:              false,
		Dissent:             true,
		PairSHA256:          vp.pairSHA256,
		OwnerID:             vp.pair.Owner.ID(),
		WitnessID:           vp.pair.Witness.ID(),
		DistinctSigners:     true,
		SourceRevisionMatch: true,
		RecipeDigestMatch:   true,
		ArtifactDigestMatch: false,
		FilesCompared:       false,
		SourceRevision:      attA.SourceRevision,
		RecipeDigest:        attA.RecipeDigest,
		OwnerSHA256:         attA.ArtifactSHA256,
		OwnerSize:           attA.ArtifactSize,
		AttestationA:        &sumA,
		FileChecks:          fileChecks,
		ReasonCodes:         []string{ReasonWitnessUnavailable},
		Issues:              []SpeculumIssue{{Side: "witness", Code: ReasonWitnessUnavailable, Detail: unavailErr.Error()}},
		Error:               unavailErr.Error(),
	}
	if vp.job != nil {
		out.RequestID = vp.job.ID()
	}
	return out, unavailErr
}

func buildRoleAttPinsIn(att speculum.Attestation, vp verifiedPolicy, challengeOK bool, now time.Time) speculumcore.RoleAttPinsIn {
	when, whenErr := time.Parse(time.RFC3339Nano, att.CreatedAtUTC)
	in := speculumcore.RoleAttPinsIn{
		VerifyOk: true, AttSource: att.SourceRevision, PinnedSource: vp.sourceRevision,
		AttRecipe: att.RecipeDigest, PinnedRecipe: vp.recipeDigest,
		HasJob: vp.job != nil, ChallengeOk: challengeOK,
		CreatedValid: whenErr == nil, CreatedAfterNow: whenErr == nil && when.After(now),
	}
	if vp.challengeIssued != nil {
		in.HasIssued = true
		in.CreatedBeforeIssued = whenErr == nil && when.Before(*vp.challengeIssued)
		in.NowBeforeExpiry = now.Before(vp.challengeIssued.Add(witness.Lifetime))
	}
	return in
}

func verifySingleRoleAttestation(role string, env *speculum.AttestationEnvelope, pinnedKey nex.Public, vp verifiedPolicy, now time.Time) (speculum.Attestation, string, []SpeculumIssue) {
	att, pktHash, err := speculum.VerifyAttestation(env, pinnedKey)
	if err != nil {
		return speculum.Attestation{}, "", []SpeculumIssue{{Side: role, Code: classifySpeculumVerifyErr(err), Detail: fmt.Sprintf("verify %s attestation: %v", role, err)}}
	}
	var challengeErr error
	if vp.job != nil {
		_, challengeErr = vp.job.Verify(role, env, now)
	}
	pinRes, perr := speculumcore.TryEvaluateRoleAttestationPins(buildRoleAttPinsIn(att, vp, challengeErr == nil, now))
	if perr != nil {
		return speculum.Attestation{}, "", []SpeculumIssue{{Side: role, Code: string(speculum.ReasonInvalidAttestation), Detail: fariInternalError("speculumcore", "EvaluateRoleAttestationPins", perr).Error()}}
	}
	var issues []SpeculumIssue
	if pinRes.SourceMismatch {
		issues = append(issues, SpeculumIssue{Side: role, Code: string(speculum.ReasonExpectedSourceMismatch), Detail: fmt.Sprintf("%s attestation source_revision %q does not match pinned %q", role, att.SourceRevision, vp.sourceRevision)})
	}
	if pinRes.RecipeMismatch {
		issues = append(issues, SpeculumIssue{Side: role, Code: string(speculum.ReasonExpectedRecipeMismatch), Detail: fmt.Sprintf("%s attestation recipe_digest %s does not match pinned %s", role, att.RecipeDigest, vp.recipeDigest)})
	}
	if pinRes.ChallengeFailed {
		issues = append(issues, SpeculumIssue{Side: role, Code: pinRes.ChallengeCode, Detail: fmt.Sprintf("verify %s challenge reply: %v", role, challengeErr)})
	}
	return att, pktHash, issues
}

func verifyConfinedArtifacts(workRoot string, payload SpeculumWitnessPayload, requireFiles bool, attA, attB speculum.Attestation, attestedMatch bool) ([]speculum.FileCheck, *speculum.FileComparison, bool, []SpeculumIssue) {
	sharedPath := strings.TrimSpace(payload.SharedArtifactPath)
	ownerPath := strings.TrimSpace(payload.OwnerArtifactPath)
	witnessPath := strings.TrimSpace(payload.WitnessArtifactPath)

	if requireFiles && sharedPath == "" && (ownerPath == "" || witnessPath == "") {
		return nil, nil, false, []SpeculumIssue{{
			Code:   string(speculum.ReasonArtifactFileMissing),
			Detail: "local artifact files are required (owner_artifact_path and witness_artifact_path)",
		}}
	}

	if sharedPath != "" {
		f, _, rel, err := openConfinedRegularFile(workRoot, sharedPath)
		if err != nil {
			return nil, nil, false, []SpeculumIssue{{
				Side:   "shared",
				Code:   classifyLocalFileError(err),
				Detail: fmt.Sprintf("shared artifact (%s): %v", sharedPath, err),
			}}
		}
		fd, herr := speculum.HashReader(f)
		_ = f.Close()
		if herr != nil {
			return nil, nil, false, []SpeculumIssue{{
				Side:   "shared",
				Code:   classifyLocalFileError(herr),
				Detail: fmt.Sprintf("hash shared artifact (%s): %v", sharedPath, herr),
			}}
		}
		matchA := fd.SHA256 == attA.ArtifactSHA256 && fd.Size == attA.ArtifactSize
		matchB := fd.SHA256 == attB.ArtifactSHA256 && fd.Size == attB.ArtifactSize
		checks := []speculum.FileCheck{
			{Side: "owner", Path: rel, ActualSHA256: fd.SHA256, ActualSize: fd.Size, MatchesAttested: matchA, Detail: matchDetail("owner", matchA)},
			{Side: "witness", Path: rel, ActualSHA256: fd.SHA256, ActualSize: fd.Size, MatchesAttested: matchB, Detail: matchDetail("witness", matchB)},
		}
		if attestedMatch && (!matchA || !matchB) {
			return checks, nil, true, []SpeculumIssue{{
				Side:   "shared",
				Code:   string(speculum.ReasonArtifactFileMismatch),
				Detail: fmt.Sprintf("shared artifact %s (sha256=%s, size=%d) does not match agreed attestations (sha256=%s, size=%d)", rel, fd.SHA256, fd.Size, attA.ArtifactSHA256, attA.ArtifactSize),
			}}
		}
		if !attestedMatch && !matchA && !matchB {
			return checks, nil, true, []SpeculumIssue{{
				Side:   "shared",
				Code:   string(speculum.ReasonArtifactFileMismatch),
				Detail: fmt.Sprintf("shared artifact %s matches neither owner nor witness attestation", rel),
			}}
		}
		return checks, nil, true, nil
	}

	if ownerPath == "" && witnessPath == "" {
		return nil, nil, false, nil
	}

	// Single-side file provided only when requireFiles == false.
	if ownerPath == "" || witnessPath == "" {
		var checks []speculum.FileCheck
		var issues []SpeculumIssue
		if ownerPath != "" {
			fc, iss := verifyOneConfinedArtifact("owner", workRoot, ownerPath, attA)
			checks = append(checks, fc)
			if iss != nil {
				issues = append(issues, *iss)
			}
		}
		if witnessPath != "" {
			fc, iss := verifyOneConfinedArtifact("witness", workRoot, witnessPath, attB)
			checks = append(checks, fc)
			if iss != nil {
				issues = append(issues, *iss)
			}
		}
		return checks, nil, false, issues
	}

	// Both owner and witness local files present: open both via os.OpenRoot + O_NOFOLLOW + SameFile.
	var issues []SpeculumIssue
	fa, infoA, relA, errA := openConfinedRegularFile(workRoot, ownerPath)
	if errA != nil {
		issues = append(issues, SpeculumIssue{Side: "owner", Code: classifyLocalFileError(errA), Detail: fmt.Sprintf("owner artifact (%s): %v", ownerPath, errA)})
	} else {
		defer fa.Close()
	}
	fb, infoB, relB, errB := openConfinedRegularFile(workRoot, witnessPath)
	if errB != nil {
		issues = append(issues, SpeculumIssue{Side: "witness", Code: classifyLocalFileError(errB), Detail: fmt.Sprintf("witness artifact (%s): %v", witnessPath, errB)})
	} else {
		defer fb.Close()
	}
	if len(issues) > 0 {
		return nil, nil, false, issues
	}

	if os.SameFile(infoA, infoB) {
		return nil, nil, false, []SpeculumIssue{{
			Code:   ReasonSameArtifactFile,
			Detail: "owner and witness outputs must be separate files (same file or hard link rejected)",
		}}
	}

	fc, err := compareOpenFilesStreaming(fa, fb, relA, relB)
	if err != nil {
		return nil, nil, false, []SpeculumIssue{{
			Code:   classifyLocalFileError(err),
			Detail: fmt.Sprintf("compare local artifacts: %v", err),
		}}
	}

	matchA := fc.SHA256A == attA.ArtifactSHA256 && fc.SizeA == attA.ArtifactSize
	matchB := fc.SHA256B == attB.ArtifactSHA256 && fc.SizeB == attB.ArtifactSize
	checks := []speculum.FileCheck{
		{Side: "owner", Path: relA, ActualSHA256: fc.SHA256A, ActualSize: fc.SizeA, MatchesAttested: matchA, Detail: matchDetail("owner", matchA)},
		{Side: "witness", Path: relB, ActualSHA256: fc.SHA256B, ActualSize: fc.SizeB, MatchesAttested: matchB, Detail: matchDetail("witness", matchB)},
	}
	if !matchA {
		issues = append(issues, SpeculumIssue{
			Side:   "owner",
			Code:   string(speculum.ReasonArtifactFileMismatch),
			Detail: fmt.Sprintf("owner local artifact %s (sha256=%s, size=%d) does not match signed owner attestation (sha256=%s, size=%d)", relA, fc.SHA256A, fc.SizeA, attA.ArtifactSHA256, attA.ArtifactSize),
		})
	}
	if !matchB {
		issues = append(issues, SpeculumIssue{
			Side:   "witness",
			Code:   string(speculum.ReasonArtifactFileMismatch),
			Detail: fmt.Sprintf("witness local artifact %s (sha256=%s, size=%d) does not match signed witness attestation (sha256=%s, size=%d)", relB, fc.SHA256B, fc.SizeB, attB.ArtifactSHA256, attB.ArtifactSize),
		})
	}
	if attestedMatch && !fc.ByteEqual {
		issues = append(issues, SpeculumIssue{
			Code:   string(speculum.ReasonArtifactFileMismatch),
			Detail: "local artifact files are not byte-equal despite matching attested digests",
		})
	}
	return checks, &fc, true, issues
}

func verifyOneConfinedArtifact(side, workRoot, path string, att speculum.Attestation) (speculum.FileCheck, *SpeculumIssue) {
	f, _, rel, err := openConfinedRegularFile(workRoot, path)
	if err != nil {
		fc := speculum.FileCheck{Side: side, Path: path, MatchesAttested: false, Detail: err.Error()}
		iss := SpeculumIssue{Side: side, Code: classifyLocalFileError(err), Detail: fmt.Sprintf("%s artifact (%s): %v", side, path, err)}
		return fc, &iss
	}
	fd, herr := speculum.HashReader(f)
	_ = f.Close()
	if herr != nil {
		fc := speculum.FileCheck{Side: side, Path: rel, MatchesAttested: false, Detail: herr.Error()}
		iss := SpeculumIssue{Side: side, Code: classifyLocalFileError(herr), Detail: fmt.Sprintf("hash %s artifact (%s): %v", side, rel, herr)}
		return fc, &iss
	}
	match := fd.SHA256 == att.ArtifactSHA256 && fd.Size == att.ArtifactSize
	if !match {
		detail := fmt.Sprintf("local file sha256=%s size=%d does not match attested sha256=%s size=%d", fd.SHA256, fd.Size, att.ArtifactSHA256, att.ArtifactSize)
		fc := speculum.FileCheck{Side: side, Path: rel, ActualSHA256: fd.SHA256, ActualSize: fd.Size, MatchesAttested: false, Detail: detail}
		iss := SpeculumIssue{Side: side, Code: string(speculum.ReasonArtifactFileMismatch), Detail: fmt.Sprintf("%s artifact (%s): %s", side, rel, detail)}
		return fc, &iss
	}
	return speculum.FileCheck{
		Side: side, Path: rel, ActualSHA256: fd.SHA256, ActualSize: fd.Size, MatchesAttested: true, Detail: "matches signed attestation",
	}, nil
}

func loadAndVerifyPair(workRoot string, payload SpeculumWitnessPayload) (tessera.Pair, string, []SpeculumIssue) {
	sources := 0
	if payload.Pair != nil {
		sources++
	}
	if payload.PairWire != "" {
		sources++
	}
	if strings.TrimSpace(payload.PairBase64) != "" {
		sources++
	}
	if strings.TrimSpace(payload.PairPath) != "" {
		sources++
	}
	if sources == 0 {
		return tessera.Pair{}, "", []SpeculumIssue{{Code: string(speculum.ReasonMissingData), Detail: "pinned tessera pair is required (pair, pair_wire, pair_base64, or pair_path)"}}
	}
	if sources > 1 {
		return tessera.Pair{}, "", []SpeculumIssue{{Code: string(speculum.ReasonInvalidInput), Detail: "specify only one of pair, pair_wire, pair_base64, or pair_path"}}
	}
	pin := strings.TrimSpace(payload.PairSHA256)
	if err := speculum.ValidateSHA256(pin); err != nil {
		return tessera.Pair{}, "", []SpeculumIssue{{Code: ReasonPairFingerprintMismatch, Detail: fmt.Sprintf("pair_sha256: %v", err)}}
	}

	var wire []byte
	var rawPair *tessera.Pair
	switch {
	case payload.Pair != nil:
		rawPair = payload.Pair
		if speculum.SameSigner(rawPair.Owner, rawPair.Witness) {
			return tessera.Pair{}, "", []SpeculumIssue{{
				Code:   string(speculum.ReasonSameSigner),
				Detail: "pinned pair owner and witness share the same Ed25519 signing key (independent reproduction requires distinct signers)",
			}}
		}
		var err error
		wire, _, err = rawPair.Marshal()
		if err != nil {
			return tessera.Pair{}, "", []SpeculumIssue{{Code: classifyPairError(err, rawPair), Detail: fmt.Sprintf("invalid tessera pair: %v", err)}}
		}
	case payload.PairWire != "":
		wire = []byte(payload.PairWire)
	case strings.TrimSpace(payload.PairBase64) != "":
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payload.PairBase64))
		if err != nil {
			return tessera.Pair{}, "", []SpeculumIssue{{Code: string(speculum.ReasonInvalidInput), Detail: fmt.Sprintf("invalid pair_base64: %v", err)}}
		}
		wire = decoded
	case strings.TrimSpace(payload.PairPath) != "":
		loaded, err := readConfinedFileBounded(workRoot, payload.PairPath, tessera.MaxPairBytes)
		if err != nil {
			return tessera.Pair{}, "", []SpeculumIssue{{Code: classifyLocalFileError(err), Detail: fmt.Sprintf("load pair_path: %v", err)}}
		}
		wire = loaded
	}

	verified, err := tessera.Verify(wire, pin)
	if err != nil {
		if rawPair == nil {
			var probe tessera.Pair
			if json.Unmarshal(wire, &probe) == nil {
				rawPair = &probe
			}
		}
		return tessera.Pair{}, "", []SpeculumIssue{{Code: classifyPairError(err, rawPair), Detail: fmt.Sprintf("verify tessera pair: %v", err)}}
	}
	if speculum.SameSigner(verified.Owner, verified.Witness) {
		return tessera.Pair{}, "", []SpeculumIssue{{Code: string(speculum.ReasonSameSigner), Detail: "pinned pair owner and witness share the same Ed25519 signing key"}}
	}
	if oid := strings.TrimSpace(payload.OwnerID); oid != "" && oid != verified.Owner.ID() {
		return tessera.Pair{}, "", []SpeculumIssue{{Side: "owner", Code: ReasonIdentityPinMismatch, Detail: fmt.Sprintf("pinned owner_id %s does not match pair owner %s", oid, verified.Owner.ID())}}
	}
	if wid := strings.TrimSpace(payload.WitnessID); wid != "" && wid != verified.Witness.ID() {
		return tessera.Pair{}, "", []SpeculumIssue{{Side: "witness", Code: ReasonIdentityPinMismatch, Detail: fmt.Sprintf("pinned witness_id %s does not match pair witness %s", wid, verified.Witness.ID())}}
	}
	return verified, pin, nil
}

func resolveSourceAndRecipe(workRoot string, payload SpeculumWitnessPayload) (string, string, []SpeculumIssue) {
	var issues []SpeculumIssue
	srcRev := payload.SourceRevision
	if srcRev != "" {
		if err := validateSourceRevision(srcRev); err != nil {
			issues = append(issues, SpeculumIssue{Code: string(speculum.ReasonInvalidInput), Detail: err.Error()})
		}
	}

	recipeSources := 0
	if payload.FormaRecipe != "" {
		recipeSources++
	}
	if strings.TrimSpace(payload.FormaRecipeBase64) != "" {
		recipeSources++
	}
	if strings.TrimSpace(payload.FormaRecipePath) != "" {
		recipeSources++
	}
	if recipeSources > 1 {
		issues = append(issues, SpeculumIssue{Code: string(speculum.ReasonInvalidInput), Detail: "specify only one of forma_recipe, forma_recipe_base64, or forma_recipe_path"})
		return "", "", issues
	}

	var recipeDigest string
	if recipeSources == 1 {
		var raw []byte
		var err error
		switch {
		case payload.FormaRecipe != "":
			raw = []byte(payload.FormaRecipe)
		case strings.TrimSpace(payload.FormaRecipeBase64) != "":
			raw, err = base64.StdEncoding.DecodeString(strings.TrimSpace(payload.FormaRecipeBase64))
			if err != nil {
				issues = append(issues, SpeculumIssue{Code: ReasonFormaRecipeInvalid, Detail: fmt.Sprintf("invalid forma_recipe_base64: %v", err)})
				return "", "", issues
			}
		case strings.TrimSpace(payload.FormaRecipePath) != "":
			raw, err = readConfinedFileBounded(workRoot, payload.FormaRecipePath, MaxFormaRecipeBytes)
			if err != nil {
				issues = append(issues, SpeculumIssue{Code: classifyLocalFileError(err), Detail: fmt.Sprintf("load forma_recipe_path: %v", err)})
				return "", "", issues
			}
		}
		recipe, digest, err := VerifyFormaRecipe(raw, payload.RecipeDigest, srcRev)
		if err != nil {
			code := ReasonFormaRecipeInvalid
			if strings.Contains(err.Error(), "digest mismatch") {
				code = string(speculum.ReasonExpectedRecipeMismatch)
			} else if strings.Contains(err.Error(), "source_sha256") && strings.Contains(err.Error(), "does not match") {
				code = string(speculum.ReasonExpectedSourceMismatch)
			}
			issues = append(issues, SpeculumIssue{Code: code, Detail: err.Error()})
			return "", "", issues
		}
		recipeDigest = digest
		if srcRev == "" {
			srcRev = recipe.SourceSHA256
		}
	} else {
		if payload.RecipeDigest == "" {
			issues = append(issues, SpeculumIssue{Code: string(speculum.ReasonMissingData), Detail: "recipe_digest or forma_recipe is required"})
		} else if err := speculum.ValidateSHA256(payload.RecipeDigest); err != nil {
			issues = append(issues, SpeculumIssue{Code: string(speculum.ReasonInvalidInput), Detail: fmt.Sprintf("recipe_digest: %v", err)})
		} else {
			recipeDigest = payload.RecipeDigest
		}
	}

	if srcRev == "" {
		issues = append(issues, SpeculumIssue{Code: string(speculum.ReasonMissingData), Detail: "source_revision is required"})
	}
	return srcRev, recipeDigest, issues
}

func loadAttestations(ctx context.Context, client exthelper.SidecarClient, workRoot, swarmID, taskName string, payload SpeculumWitnessPayload) (*speculum.AttestationEnvelope, *speculum.AttestationEnvelope, bool, int, []SpeculumIssue) {
	evSources := 0
	if len(bytes.TrimSpace(payload.Evidence)) > 0 {
		evSources++
	}
	if strings.TrimSpace(payload.EvidenceBase64) != "" {
		evSources++
	}
	if strings.TrimSpace(payload.EvidenceSlot) != "" {
		evSources++
	}

	ownerSources := countAttestationSources(payload.OwnerAttestation, payload.OwnerAttestationBase64, payload.OwnerAttestationPath, payload.OwnerAttestationSlot)
	witnessSources := countAttestationSources(payload.WitnessAttestation, payload.WitnessAttestationBase64, payload.WitnessAttestationPath, payload.WitnessAttestationSlot)

	if evSources > 1 {
		return nil, nil, false, 0, []SpeculumIssue{{Code: string(speculum.ReasonInvalidInput), Detail: "specify only one of evidence, evidence_base64, or evidence_slot"}}
	}
	if evSources > 0 && (ownerSources > 0 || witnessSources > 0) {
		return nil, nil, false, 0, []SpeculumIssue{{Code: string(speculum.ReasonInvalidInput), Detail: "cannot combine evidence bundle with per-side attestation fields"}}
	}
	if ownerSources > 1 {
		return nil, nil, false, 0, []SpeculumIssue{{Side: "owner", Code: string(speculum.ReasonInvalidInput), Detail: "specify only one owner_attestation source"}}
	}
	if witnessSources > 1 {
		return nil, nil, false, 0, []SpeculumIssue{{Side: "witness", Code: string(speculum.ReasonInvalidInput), Detail: "specify only one witness_attestation source"}}
	}

	// Default to reading the authenticated MCP evidence slot when no attestation source was supplied inline.
	if evSources == 0 && ownerSources == 0 && witnessSources == 0 {
		if client != nil && taskName != "" {
			raw, calls, err := readVerifiedMCPArtifact(ctx, client, swarmID, taskName, DefaultEvidenceSlot)
			if err != nil {
				return nil, nil, false, calls, []SpeculumIssue{{Code: string(speculum.ReasonMissingData), Detail: err.Error()}}
			}
			var ev ReproductionEvidence
			if err := decodeStrictJSON(raw, &ev, false); err != nil {
				return nil, nil, false, calls, []SpeculumIssue{{Code: string(speculum.ReasonInvalidJSON), Detail: fmt.Sprintf("decode reproduction evidence: %v", err)}}
			}
			return ev.Owner, ev.Witness, ev.Witness != nil, calls, nil
		}
		return nil, nil, false, 0, []SpeculumIssue{{Code: string(speculum.ReasonMissingData), Detail: "owner attestation or reproduction evidence is required"}}
	}

	if evSources == 1 {
		var raw []byte
		var calls int
		var err error
		switch {
		case len(bytes.TrimSpace(payload.Evidence)) > 0:
			raw = bytes.Clone(payload.Evidence)
		case strings.TrimSpace(payload.EvidenceBase64) != "":
			raw, err = base64.StdEncoding.DecodeString(strings.TrimSpace(payload.EvidenceBase64))
			if err != nil {
				return nil, nil, false, 0, []SpeculumIssue{{Code: string(speculum.ReasonInvalidInput), Detail: fmt.Sprintf("invalid evidence_base64: %v", err)}}
			}
		case strings.TrimSpace(payload.EvidenceSlot) != "":
			raw, calls, err = readVerifiedMCPArtifact(ctx, client, swarmID, taskName, strings.TrimSpace(payload.EvidenceSlot))
			if err != nil {
				return nil, nil, false, calls, []SpeculumIssue{{Code: string(speculum.ReasonMissingData), Detail: err.Error()}}
			}
		}
		var ev ReproductionEvidence
		if err := decodeStrictJSON(raw, &ev, false); err != nil {
			return nil, nil, false, calls, []SpeculumIssue{{Code: string(speculum.ReasonInvalidJSON), Detail: fmt.Sprintf("decode reproduction evidence: %v", err)}}
		}
		return ev.Owner, ev.Witness, ev.Witness != nil, calls, nil
	}

	var mcpCalls int
	var issues []SpeculumIssue
	var ownerEnv, witnessEnv *speculum.AttestationEnvelope

	if ownerSources == 1 {
		env, calls, iss := loadOneAttestation(ctx, client, workRoot, swarmID, taskName, "owner", payload.OwnerAttestation, payload.OwnerAttestationBase64, payload.OwnerAttestationPath, payload.OwnerAttestationSlot)
		mcpCalls += calls
		if iss != nil {
			issues = append(issues, *iss)
		} else {
			ownerEnv = env
		}
	}
	if witnessSources == 1 {
		env, calls, iss := loadOneAttestation(ctx, client, workRoot, swarmID, taskName, "witness", payload.WitnessAttestation, payload.WitnessAttestationBase64, payload.WitnessAttestationPath, payload.WitnessAttestationSlot)
		mcpCalls += calls
		if iss != nil {
			issues = append(issues, *iss)
		} else {
			witnessEnv = env
		}
	}
	return ownerEnv, witnessEnv, witnessSources == 1, mcpCalls, issues
}

func countAttestationSources(env *speculum.AttestationEnvelope, b64, path, slot string) int {
	n := 0
	if env != nil {
		n++
	}
	if strings.TrimSpace(b64) != "" {
		n++
	}
	if strings.TrimSpace(path) != "" {
		n++
	}
	if strings.TrimSpace(slot) != "" {
		n++
	}
	return n
}

func loadOneAttestation(ctx context.Context, client exthelper.SidecarClient, workRoot, swarmID, taskName, side string, env *speculum.AttestationEnvelope, b64, path, slot string) (*speculum.AttestationEnvelope, int, *SpeculumIssue) {
	if env != nil {
		return env, 0, nil
	}
	var raw []byte
	var calls int
	var err error
	switch {
	case strings.TrimSpace(b64) != "":
		raw, err = base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
		if err != nil {
			return nil, 0, &SpeculumIssue{Side: side, Code: string(speculum.ReasonInvalidInput), Detail: fmt.Sprintf("invalid %s attestation base64: %v", side, err)}
		}
	case strings.TrimSpace(path) != "":
		raw, err = readConfinedFileBounded(workRoot, path, speculum.MaxJSONFileBytes)
		if err != nil {
			return nil, 0, &SpeculumIssue{Side: side, Code: classifyLocalFileError(err), Detail: fmt.Sprintf("load %s attestation (%s): %v", side, path, err)}
		}
	case strings.TrimSpace(slot) != "":
		raw, calls, err = readVerifiedMCPArtifact(ctx, client, swarmID, taskName, strings.TrimSpace(slot))
		if err != nil {
			return nil, calls, &SpeculumIssue{Side: side, Code: string(speculum.ReasonMissingData), Detail: fmt.Sprintf("read %s attestation slot: %v", side, err)}
		}
	default:
		return nil, 0, &SpeculumIssue{Side: side, Code: string(speculum.ReasonMissingData), Detail: fmt.Sprintf("missing %s attestation", side)}
	}
	var parsed speculum.AttestationEnvelope
	if err := decodeStrictJSON(raw, &parsed, false); err != nil {
		return nil, calls, &SpeculumIssue{Side: side, Code: string(speculum.ReasonInvalidJSON), Detail: fmt.Sprintf("decode %s attestation: %v", side, err)}
	}
	return &parsed, calls, nil
}

func finishSpeculumTurn(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash, action string, out SpeculumVerifyResult, verifyErr error, mcpCalls int, submitReview, park bool, note string) (exthelper.TurnResponse, error) {
	if verifyErr != nil && out.Error == "" {
		out.Error = verifyErr.Error()
	}
	out.Assessment = formatSpeculumAssessment(action, taskName, out, note)

	if submitReview {
		if err := ctx.Err(); err != nil {
			return exthelper.TurnResponse{Action: "review_failed", Summary: "context cancelled before nex_witness_review", Data: out, MCPCalls: mcpCalls}, err
		}
		if err := postWitnessReview(ctx, client, swarmID, taskName, out.Dissent, out.Assessment, park, reportHash); err != nil {
			return exthelper.TurnResponse{Action: "review_failed", Summary: "speculum verification ran but nex_witness_review failed", Data: out, MCPCalls: mcpCalls + 1}, err
		}
		mcpCalls++
		out.ReviewSubmitted = true
		verdictAction := "approve"
		if out.Dissent {
			verdictAction = "dissent"
		}
		return exthelper.TurnResponse{
			Action: verdictAction, Data: out, MCPCalls: mcpCalls,
			Summary: fmt.Sprintf("speculum-repro-witness %s on %s (verdict=%s, review_submitted=true)", verdictAction, firstNonEmpty(taskName, "<local>"), out.Verdict),
		}, nil
	}

	if out.Dissent || verifyErr != nil {
		err := verifyErr
		if err == nil {
			err = fmt.Errorf("speculum-witness %s", out.Verdict)
		}
		return exthelper.TurnResponse{
			Action: "dissent", Data: out, MCPCalls: mcpCalls,
			Summary: fmt.Sprintf("speculum-repro-witness dissent on %s (verdict=%s): %s", firstNonEmpty(taskName, "<local>"), out.Verdict, truncateString(err.Error(), 180)),
		}, err
	}

	return exthelper.TurnResponse{
		Action: "approve", Data: out, MCPCalls: mcpCalls,
		Summary: fmt.Sprintf("speculum-repro-witness approve on %s (verdict=reproduced owner=%.12s)", firstNonEmpty(taskName, "<local>"), out.OwnerSHA256),
	}, nil
}

func buildUnverifiableResult(action, swarmID, taskName string, vp verifiedPolicy, issues []SpeculumIssue) SpeculumVerifyResult {
	codes := collectReasonCodes(issues)
	errDetail := "unverifiable reproduction inputs"
	if len(issues) > 0 {
		errDetail = fmt.Sprintf("unverifiable (%s): %s", strings.Join(codes, ","), issues[0].Detail)
	}
	out := SpeculumVerifyResult{
		Action:         action,
		MethodDomain:   MethodDomain,
		SwarmID:        swarmID,
		TaskName:       taskName,
		Verdict:        string(speculum.VerdictUnverifiable),
		Status:         string(speculum.StatusError),
		Passed:         false,
		Dissent:        true,
		PairSHA256:     vp.pairSHA256,
		SourceRevision: vp.sourceRevision,
		RecipeDigest:   vp.recipeDigest,
		ReasonCodes:    codes,
		Issues:         issues,
		Error:          errDetail,
	}
	if vp.pairSHA256 != "" {
		out.OwnerID = vp.pair.Owner.ID()
		out.WitnessID = vp.pair.Witness.ID()
		out.DistinctSigners = !speculum.SameSigner(vp.pair.Owner, vp.pair.Witness)
	}
	if vp.job != nil {
		out.RequestID = vp.job.ID()
	}
	return out
}

func collectReasonCodes(issues []SpeculumIssue) []string {
	if len(issues) == 0 {
		return nil
	}
	raw := make([]string, 0, len(issues))
	canFari := len(issues) <= 128
	for _, iss := range issues {
		if len(iss.Code) > 64 {
			canFari = false
		}
		raw = append(raw, iss.Code)
	}
	if canFari {
		res, err := speculumcore.TryDedupReasonCodes(raw, false)
		if err == nil && res.Ok {
			return res.Val
		}
	}
	codes := make([]string, 0, len(issues))
	seen := make(map[string]bool, len(issues))
	for _, iss := range issues {
		if iss.Code != "" && !seen[iss.Code] {
			seen[iss.Code] = true
			codes = append(codes, iss.Code)
		}
	}
	return codes
}

func summarizeAttestation(att speculum.Attestation, pktHash string) speculum.AttestationSummary {
	return speculum.AttestationSummary{
		Verified:          true,
		SignerID:          att.SignerID,
		SignerEd25519Hash: att.SignerEd25519Hash,
		BuilderLabel:      att.BuilderLabel,
		ArtifactName:      att.ArtifactName,
		ArtifactSHA256:    att.ArtifactSHA256,
		ArtifactSize:      att.ArtifactSize,
		SourceRevision:    att.SourceRevision,
		RecipeDigest:      att.RecipeDigest,
		CreatedAtUTC:      att.CreatedAtUTC,
		PacketHash:        pktHash,
	}
}

func formatSpeculumAssessment(action, taskName string, out SpeculumVerifyResult, note string) string {
	var b strings.Builder
	verdict := "APPROVE"
	if out.Dissent {
		verdict = "DISSENT"
	}
	fmt.Fprintf(&b, "%s (%s/%s) for %s: verdict=%s", verdict, AgentName, action, firstNonEmpty(taskName, "target"), out.Verdict)
	switch out.Verdict {
	case string(speculum.VerdictReproduced):
		fmt.Fprintf(&b, " pair_sha256=%s source=%s recipe=%s artifact_sha256=%s size=%d files_compared=%t.",
			out.PairSHA256, out.SourceRevision, out.RecipeDigest, out.OwnerSHA256, out.OwnerSize, out.FilesCompared)
	case string(speculum.VerdictSignedMismatch):
		fmt.Fprintf(&b, " owner_sha256=%s witness_sha256=%s source=%s recipe=%s",
			out.OwnerSHA256, out.WitnessSHA256, out.SourceRevision, out.RecipeDigest)
		if out.FirstDiffOffset != nil {
			fmt.Fprintf(&b, " first_diff_offset=%d", *out.FirstDiffOffset)
		}
		b.WriteString(".")
	case VerdictUnavailable:
		fmt.Fprintf(&b, " owner_sha256=%s verified but witness attestation absent.", out.OwnerSHA256)
	case VerdictPolicyValid:
		fmt.Fprintf(&b, " pair_sha256=%s owner_id=%s witness_id=%s source=%s recipe=%s.",
			out.PairSHA256, out.OwnerID, out.WitnessID, out.SourceRevision, out.RecipeDigest)
	default:
		if len(out.ReasonCodes) > 0 {
			fmt.Fprintf(&b, " reasons=[%s]", strings.Join(out.ReasonCodes, ","))
		}
		if out.Error != "" {
			fmt.Fprintf(&b, " detail=%s", out.Error)
		}
	}
	if n := strings.TrimSpace(note); n != "" {
		b.WriteString(" " + n)
	}
	return truncateString(b.String(), MaxAssessmentBytes)
}

func classifyPairError(err error, raw *tessera.Pair) string {
	sameSignerObj := raw != nil && len(raw.Owner.Signing) > 0 && len(raw.Witness.Signing) > 0 && speculum.SameSigner(raw.Owner, raw.Witness)
	msg := err.Error()
	code, ferr := speculumcore.TryClassifyPairErrorCode(
		sameSignerObj,
		strings.Contains(msg, "share a signing key"),
		strings.Contains(msg, "fingerprint does not match pin"),
		strings.Contains(msg, "share an encryption key"),
		strings.Contains(msg, "invalid key"),
		strings.Contains(msg, "noncanonical"),
		strings.Contains(msg, "unexpected pairing schema"),
	)
	if ferr != nil {
		return string(speculum.ReasonInvalidInput)
	}
	return code
}

func classifyChallengeError(err error) string {
	code, ferr := speculumcore.TryClassifyChallengeErrorCode(strings.Contains(err.Error(), "outside its time window"))
	if ferr != nil {
		return ReasonChallengeInvalid
	}
	return code
}

func classifySpeculumVerifyErr(err error) string {
	code, ferr := speculumcore.TryClassifySpeculumVerifyCode(
		errors.Is(err, speculum.ErrSignatureInvalid),
		errors.Is(err, speculum.ErrTamperedAttestation),
		errors.Is(err, speculum.ErrInvalidKey),
		errors.Is(err, speculum.ErrMissingData),
	)
	if ferr != nil {
		return string(speculum.ReasonInvalidAttestation)
	}
	return code
}

func classifyLocalFileError(err error) string {
	code, ferr := speculumcore.TryClassifyLocalFileCode(
		errors.Is(err, errSymlinkRejected),
		errors.Is(err, errPathEscape),
		errors.Is(err, speculum.ErrMissingData) || errors.Is(err, os.ErrNotExist),
	)
	if ferr != nil {
		return string(speculum.ReasonInvalidInput)
	}
	return code
}

func validateSourceRevision(val string) error {
	hasCtl := strings.IndexFunc(val, func(r rune) bool { return r == 0 || unicode.IsControl(r) }) >= 0
	s, empty, tooLong, utf8OK := prepBoundedStr(val, 512)
	res, err := speculumcore.TryValidateSourceRevision(s, empty, tooLong, utf8OK, strings.TrimSpace(val) != val, hasCtl, int64(speculum.MaxSourceRevisionBytes))
	if err != nil {
		return fariInternalError("speculumcore", "ValidateSourceRevision", err)
	}
	if !res.Ok {
		if len(val) > speculum.MaxSourceRevisionBytes {
			return fmt.Errorf("source_revision exceeds %d bytes", speculum.MaxSourceRevisionBytes)
		}
		return errors.New(res.Message)
	}
	return nil
}

func matchDetail(side string, matched bool) string {
	if matched {
		return fmt.Sprintf("matches %s attestation", side)
	}
	return fmt.Sprintf("does not match %s attestation", side)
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

func countLines(s string) int {
	if len(s) <= 65536 {
		res, err := filespolicy.TryCountLinesBounded(s, true)
		if err == nil && res.Ok {
			return int(res.Val)
		}
	}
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
