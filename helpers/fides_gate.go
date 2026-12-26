package helpers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nectere-extensions/helpers/internal/gatesw5"
	"github.com/WillBeebe/nectere/sdk/exthelper"
	"github.com/WillBeebe/nectere/v2/fides"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	// FidesGateSchema identifies structured fides-standing-gate turn outputs.
	FidesGateSchema = "nectere.fides-gate-result/v1"
	// FidesMethodDomain identifies the deterministic Fides verification domain.
	FidesMethodDomain = "nectere/fides/v1"
	// FidesReceiptsSlot is the default MCP artifact slot carrying untrusted Fides receipts.
	FidesReceiptsSlot = "output"
	// FidesPinRootEnv optionally constrains operator-trusted local pin files to a root directory.
	FidesPinRootEnv = "NECTERE_FIDES_PIN_ROOT"
	// FidesPinPathEnv optionally names a default operator-trusted local pin file.
	FidesPinPathEnv = "NECTERE_FIDES_PIN_PATH"

	fidesGateAgentName    = "fides-standing-gate"
	maxFidesPinBytes      = 2 << 20
	maxFidesReceiptsBytes = exthelper.MaxProtocolLineBytes
	maxFidesJSONDepth     = 64
)

// FidesStandingPolicy configures operator-defined admission/release thresholds
// evaluated purely offline against the verified fides.Standing summary.
type FidesStandingPolicy struct {
	MinAccepted        *int64 `json:"min_accepted,omitempty"`
	MaxRejected        *int64 `json:"max_rejected,omitempty"`
	MaxIncomplete      *int64 `json:"max_incomplete,omitempty"`
	MaxWithDissent     *int64 `json:"max_with_dissent,omitempty"`
	MaxDisputed        *int64 `json:"max_disputed,omitempty"`
	MinWitnessFamilies *int64 `json:"min_witness_families,omitempty"`
	MinWitnessIDs      *int64 `json:"min_witness_ids,omitempty"`
	MinAuthorityIDs    *int64 `json:"min_authority_ids,omitempty"`
	RequireCoverage    string `json:"require_coverage,omitempty"`
	RequirePublication bool   `json:"require_publication,omitempty"`
}

func toF5FidesPolicy(p FidesStandingPolicy) gatesw5.FidesPolicyRec {
	reqCovTrim := strings.TrimSpace(p.RequireCoverage)
	covVal, covEmpty, covTooLong, covUTF8 := gatesStrMeta(reqCovTrim, 64)
	rec := gatesw5.FidesPolicyRec{
		RequireCoverage:          covVal,
		RequireCoverageEmpty:     covEmpty,
		RequireCoverageTooLong:   covTooLong,
		RequireCoverageValidUtf8: covUTF8,
		RequirePublication:       p.RequirePublication,
	}
	if p.MinAccepted != nil {
		rec.HasMinAccepted, rec.MinAccepted = true, *p.MinAccepted
	}
	if p.MaxRejected != nil {
		rec.HasMaxRejected, rec.MaxRejected = true, *p.MaxRejected
	}
	if p.MaxIncomplete != nil {
		rec.HasMaxIncomplete, rec.MaxIncomplete = true, *p.MaxIncomplete
	}
	if p.MaxWithDissent != nil {
		rec.HasMaxWithDissent, rec.MaxWithDissent = true, *p.MaxWithDissent
	}
	if p.MaxDisputed != nil {
		rec.HasMaxDisputed, rec.MaxDisputed = true, *p.MaxDisputed
	}
	if p.MinWitnessFamilies != nil {
		rec.HasMinWitnessFamilies, rec.MinWitnessFamilies = true, *p.MinWitnessFamilies
	}
	if p.MinWitnessIDs != nil {
		rec.HasMinWitnessIds, rec.MinWitnessIds = true, *p.MinWitnessIDs
	}
	if p.MinAuthorityIDs != nil {
		rec.HasMinAuthorityIds, rec.MinAuthorityIds = true, *p.MinAuthorityIDs
	}
	return rec
}

func toF5HexStr(s string) gatesw5.FidesHexStr {
	val, empty, tooLong, validUTF8 := gatesStrMeta(s, 128)
	return gatesw5.FidesHexStr{Val: val, Empty: empty, TooLong: tooLong, ValidUtf8: validUTF8}
}

// Validate checks that policy thresholds are non-negative and require_coverage is known.
func (p FidesStandingPolicy) Validate() error {
	out, err := gatesw5.TryValidateFidesPolicy(toF5FidesPolicy(p))
	if err != nil {
		return err
	}
	if !out.Ok {
		if out.ErrCode == "require_coverage" {
			return fmt.Errorf("fides-standing-gate: invalid require_coverage %q (want selected|goal_scoped|attested)", p.RequireCoverage)
		}
		return fmt.Errorf("fides-standing-gate: policy %s cannot be negative", out.ErrCode)
	}
	return nil
}

// FidesReceiptsWire is the strict JSON wire representation of untrusted fides.Receipts.
type FidesReceiptsWire struct {
	Handoffs    []nex.TaskHandoffV3            `json:"handoffs"`
	Appeals     []nex.AppealProof              `json:"appeals,omitempty"`
	Plan        *nex.GoalPlan                  `json:"plan,omitempty"`
	Bindings    []fides.IdentityBinding        `json:"bindings,omitempty"`
	Attestation *fides.CompletenessAttestation `json:"attestation,omitempty"`
}

func (w FidesReceiptsWire) toFides() fides.Receipts {
	return fides.Receipts{
		Handoffs:    w.Handoffs,
		Appeals:     w.Appeals,
		Plan:        w.Plan,
		Bindings:    w.Bindings,
		Attestation: w.Attestation,
	}
}

// FidesGatePayload configures one deterministic Fides standing gate or managed
// executable witness turn.
type FidesGatePayload struct {
	Action                 string               `json:"action,omitempty"`
	SwarmID                string               `json:"swarm_id,omitempty"`
	TaskName               string               `json:"task_name,omitempty"`
	ExpectedReportHash     string               `json:"expected_report_hash,omitempty"`
	PinPath                string               `json:"pin_path,omitempty"`
	TrustedPinPath         string               `json:"trusted_pin_path,omitempty"`
	ExpectedPinSHA256      string               `json:"expected_pin_sha256,omitempty"`
	Pins                   json.RawMessage      `json:"pins,omitempty"`
	PinsBase64             string               `json:"pins_base64,omitempty"`
	TestOnlyInlinePins     bool                 `json:"test_only_inline_pins,omitempty"`
	Receipts               json.RawMessage      `json:"receipts,omitempty"`
	ReceiptsBase64         string               `json:"receipts_base64,omitempty"`
	ReceiptsSlot           string               `json:"receipts_slot,omitempty"`
	ExpectedReceiptsSHA256 string               `json:"expected_receipts_sha256,omitempty"`
	Publication            json.RawMessage      `json:"publication,omitempty"`
	PublicationBase64      string               `json:"publication_base64,omitempty"`
	ExpectedStanding       json.RawMessage      `json:"expected_standing,omitempty"`
	Policy                 *FidesStandingPolicy `json:"policy,omitempty"`
	SubmitReview           *bool                `json:"submit_review,omitempty"`
	Park                   *bool                `json:"park,omitempty"`
	ChallengeNote          string               `json:"challenge_note,omitempty"`
	Checks                 []GateCheckSpec      `json:"checks,omitempty"`
}

// FidesGateResult is the structured, bounded, privacy-preserving output of
// one fides-standing-gate turn.
type FidesGateResult struct {
	Schema              string               `json:"schema"`
	Action              string               `json:"action"`
	MethodDomain        string               `json:"method_domain"`
	SwarmID             string               `json:"swarm_id,omitempty"`
	TaskName            string               `json:"task_name,omitempty"`
	Passed              bool                 `json:"passed"`
	Admitted            bool                 `json:"admitted"`
	Dissent             bool                 `json:"dissent"`
	PinSource           string               `json:"pin_source,omitempty"`
	PinSHA256           string               `json:"pin_sha256,omitempty"`
	ReceiptsSHA256      string               `json:"receipts_sha256,omitempty"`
	SubjectID           string               `json:"subject_id,omitempty"`
	Coverage            fides.Coverage       `json:"coverage,omitempty"`
	ReceiptSetRoot      string               `json:"receipt_set_root,omitempty"`
	PublicationVerified bool                 `json:"publication_verified,omitempty"`
	Standing            *fides.Standing      `json:"standing,omitempty"`
	HandoffPinCount     int                  `json:"handoff_pin_count,omitempty"`
	AppealPinCount      int                  `json:"appeal_pin_count,omitempty"`
	BindingHashCount    int                  `json:"binding_hash_count,omitempty"`
	HasGoalPin          bool                 `json:"has_goal_pin,omitempty"`
	HasAttestationPin   bool                 `json:"has_attestation_pin,omitempty"`
	Policy              *FidesStandingPolicy `json:"policy,omitempty"`
	Violations          []string             `json:"violations,omitempty"`
	ReviewSubmitted     bool                 `json:"review_submitted"`
	Assessment          string               `json:"assessment,omitempty"`
	Error               string               `json:"error,omitempty"`
}

// FidesGateEngine implements the signed extension "fides-standing-gate".
type FidesGateEngine struct {
	// TrustedPinRoot constrains operator-trusted local pin files when set.
	// Falls back to NECTERE_FIDES_PIN_ROOT, auth.WorkspaceRoot, or req.WorkspaceRoot.
	TrustedPinRoot string
	// TrustedPinPath optionally binds a default operator pin file path when
	// neither pin_path nor trusted_pin_path is specified in the payload.
	TrustedPinPath string
	// AllowInlineTestPins is strictly for in-process Go unit tests. Production
	// engines leave this false so inline publisher-supplied pins always fail closed.
	AllowInlineTestPins bool

	getenv func(string) string
}

// NewFidesGateEngine constructs a deterministic Fides standing gate and witness engine.
func NewFidesGateEngine() *FidesGateEngine {
	return &FidesGateEngine{getenv: os.Getenv}
}

func (e *FidesGateEngine) Name() string { return fidesGateAgentName }

func (e *FidesGateEngine) Capabilities() []string {
	return []string{"evaluate_standing", "verify_standing", "validate_pins", "artifact_check", "nex_witness_review"}
}

func (e *FidesGateEngine) lookupEnv(key string) string {
	if e != nil && e.getenv != nil {
		return e.getenv(key)
	}
	return os.Getenv(key)
}

// EvaluateFidesPolicy checks a verified fides.Standing against operator thresholds
// and returns all deterministic policy violations.
func EvaluateFidesPolicy(standing fides.Standing, policy FidesStandingPolicy) ([]string, error) {
	scVal, scEmpty, scTooLong, scUTF8 := gatesStrMeta(string(standing.Coverage), 64)
	res, err := gatesw5.TryEvaluateFidesPolicy(gatesw5.FidesStandingRec{
		Coverage:           scVal,
		CoverageEmpty:      scEmpty,
		CoverageTooLong:    scTooLong,
		CoverageValidUtf8:  scUTF8,
		Accepted:           standing.Accepted,
		Rejected:           standing.Rejected,
		Incomplete:         standing.Incomplete,
		WithDissent:        standing.WithDissent,
		Disputed:           standing.Disputed,
		WitnessFamiliesLen: uint64(len(standing.WitnessFamilies)),
		WitnessIdsLen:      uint64(len(standing.WitnessIDs)),
		AuthorityIdsLen:    uint64(len(standing.AuthorityIDs)),
	}, toF5FidesPolicy(policy))
	if err != nil {
		return nil, err
	}
	if !res.Ok {
		if res.ErrField == "require_coverage" {
			return nil, fmt.Errorf("fides-standing-gate: invalid require_coverage %q (want selected|goal_scoped|attested)", policy.RequireCoverage)
		}
		if res.ErrKind == "invalid_policy" {
			return nil, fmt.Errorf("fides-standing-gate: policy %s cannot be negative", res.ErrField)
		}
		return nil, errors.New("fides-standing-gate: policy evaluation overflow")
	}
	if len(res.Violations) == 0 {
		return nil, nil
	}
	reqCovTrim := strings.TrimSpace(policy.RequireCoverage)
	violations := make([]string, 0, len(res.Violations))
	for _, v := range res.Violations {
		switch v.Kind {
		case "require_coverage":
			violations = append(violations, fmt.Sprintf("coverage %q below required %q", standing.Coverage, reqCovTrim))
		case "min_accepted":
			violations = append(violations, fmt.Sprintf("accepted=%d < min_accepted=%d", v.ActualU64, v.LimitI64))
		case "max_rejected":
			violations = append(violations, fmt.Sprintf("rejected=%d > max_rejected=%d", v.ActualU64, v.LimitI64))
		case "max_incomplete":
			violations = append(violations, fmt.Sprintf("incomplete=%d > max_incomplete=%d", v.ActualU64, v.LimitI64))
		case "max_with_dissent":
			violations = append(violations, fmt.Sprintf("with_dissent=%d > max_with_dissent=%d", v.ActualU64, v.LimitI64))
		case "max_disputed":
			violations = append(violations, fmt.Sprintf("disputed=%d > max_disputed=%d", v.ActualU64, v.LimitI64))
		case "min_witness_families":
			violations = append(violations, fmt.Sprintf("witness_families=%d < min_witness_families=%d", v.ActualU64, v.LimitI64))
		case "min_witness_ids":
			violations = append(violations, fmt.Sprintf("witness_ids=%d < min_witness_ids=%d", v.ActualU64, v.LimitI64))
		case "min_authority_ids":
			violations = append(violations, fmt.Sprintf("authority_ids=%d < min_authority_ids=%d", v.ActualU64, v.LimitI64))
		}
	}
	return violations, nil
}

// EvaluateFidesStanding validates pins and policy, computes standing offline via
// fides.ComputeStanding, and checks all policy thresholds. Nothing from an
// invalid receipt batch is returned.
func EvaluateFidesStanding(pins fides.Pins, receipts fides.Receipts, policy FidesStandingPolicy) (fides.Standing, []string, error) {
	if err := policy.Validate(); err != nil {
		return fides.Standing{}, nil, err
	}
	if err := fidesValidatePins(pins); err != nil {
		return fides.Standing{}, nil, err
	}
	standing, err := fides.ComputeStanding(pins, receipts)
	if err != nil {
		return fides.Standing{}, nil, err
	}
	violations, err := EvaluateFidesPolicy(standing, policy)
	if err != nil {
		return fides.Standing{}, nil, err
	}
	return standing, violations, nil
}

func (e *FidesGateEngine) HandleTurn(ctx context.Context, client exthelper.SidecarClient, auth exthelper.ExecAuthEnvelope, req exthelper.TurnRequest) (exthelper.TurnResponse, error) {
	rawPayload := bytes.TrimSpace(req.Payload)
	if len(rawPayload) == 0 {
		if p := strings.TrimSpace(req.Prompt); strings.HasPrefix(p, "{") {
			rawPayload = []byte(p)
		}
	}
	if len(rawPayload) == 0 {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "fides-standing-gate payload is required"}, errors.New("fides-standing-gate: payload is required (fail closed)")
	}
	if len(rawPayload) > maxFidesReceiptsBytes {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "fides-standing-gate payload exceeds size limit"}, fmt.Errorf("fides-standing-gate: payload size %d exceeds limit %d", len(rawPayload), maxFidesReceiptsBytes)
	}

	var payload FidesGatePayload
	if err := fidesDecodeStrictEnvelope(rawPayload, &payload); err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "invalid fides-standing-gate payload"}, fmt.Errorf("fides-standing-gate: parse payload: %w", err)
	}

	swarmID := firstNonEmpty(payload.SwarmID, req.SwarmID, auth.SwarmID)
	taskName := firstNonEmpty(payload.TaskName, req.TaskName)
	reportHash := strings.TrimSpace(payload.ExpectedReportHash)
	action := strings.ToLower(strings.TrimSpace(payload.Action))

	if action != "" && len(payload.Checks) > 0 {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "cannot combine action and checks"}, errors.New("fides-standing-gate: cannot combine action and checks in one turn")
	}
	if action == "" && len(payload.Checks) == 0 {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "action or checks is required"}, errors.New("fides-standing-gate: action or checks is required (fail closed)")
	}
	if action == "" {
		return e.handleArtifactChecks(ctx, client, swarmID, taskName, reportHash, payload, req.Park)
	}

	switch action {
	case "validate_pins":
		return e.handleValidatePins(auth, req, swarmID, taskName, payload)
	case "evaluate", "evaluate_standing":
		return e.handleEvaluate(ctx, client, auth, req, swarmID, taskName, reportHash, action, payload, false)
	case "verify_standing":
		return e.handleEvaluate(ctx, client, auth, req, swarmID, taskName, reportHash, action, payload, true)
	default:
		return exthelper.TurnResponse{Action: "error", Summary: "unsupported fides-standing-gate action"}, fmt.Errorf("fides-standing-gate: unsupported action %q", payload.Action)
	}
}

func (e *FidesGateEngine) handleValidatePins(auth exthelper.ExecAuthEnvelope, req exthelper.TurnRequest, swarmID, taskName string, payload FidesGatePayload) (exthelper.TurnResponse, error) {
	if payload.SubmitReview != nil && *payload.SubmitReview {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "validate_pins cannot submit witness review"}, errors.New("fides-standing-gate: validate_pins cannot submit nex_witness_review (use evaluate or verify_standing)")
	}
	if payload.ExpectedPinSHA256 != "" && !isLowerHex64(payload.ExpectedPinSHA256) {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid expected_pin_sha256 format"}, errors.New("fides-standing-gate: expected_pin_sha256 must be lowercase 64-hex SHA-256")
	}
	var policyCopy *FidesStandingPolicy
	if payload.Policy != nil {
		if err := payload.Policy.Validate(); err != nil {
			return exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid fides standing policy"}, err
		}
		cp := *payload.Policy
		policyCopy = &cp
	}

	pins, pinSHA, pinSource, err := e.loadTrustedPins(auth, req, payload, false)
	if err != nil {
		out := FidesGateResult{
			Schema: FidesGateSchema, Action: "validate_pins", MethodDomain: FidesMethodDomain,
			SwarmID: swarmID, TaskName: taskName, Passed: false, Admitted: false, Dissent: true,
			PinSource: pinSource, PinSHA256: pinSHA, Policy: policyCopy, Error: err.Error(),
		}
		return exthelper.TurnResponse{Action: "fail_closed", Data: out, Summary: "fides validate_pins rejected: " + err.Error()}, err
	}

	out := FidesGateResult{
		Schema:            FidesGateSchema,
		Action:            "validate_pins",
		MethodDomain:      FidesMethodDomain,
		SwarmID:           swarmID,
		TaskName:          taskName,
		Passed:            true,
		Admitted:          true,
		Dissent:           false,
		PinSource:         pinSource,
		PinSHA256:         pinSHA,
		SubjectID:         pins.SubjectID,
		HandoffPinCount:   len(pins.Handoffs),
		AppealPinCount:    len(pins.Appeals),
		BindingHashCount:  len(pins.BindingHashes),
		HasGoalPin:        pins.Goal != nil,
		HasAttestationPin: pins.Attestation != nil,
		Policy:            policyCopy,
	}
	return exthelper.TurnResponse{
		Action: "validate_pins",
		Data:   out,
		Summary: fmt.Sprintf("fides validate_pins ok (subject=%.12s handoffs=%d goal=%t attested=%t pin=%.12s)",
			out.SubjectID, out.HandoffPinCount, out.HasGoalPin, out.HasAttestationPin, out.PinSHA256),
	}, nil
}

func (e *FidesGateEngine) handleEvaluate(ctx context.Context, client exthelper.SidecarClient, auth exthelper.ExecAuthEnvelope, req exthelper.TurnRequest, swarmID, taskName, reportHash, action string, payload FidesGatePayload, verifyExpectedStanding bool) (exthelper.TurnResponse, error) {
	submitReview := derefOr(payload.SubmitReview, client != nil && taskName != "")
	if submitReview && (client == nil || taskName == "" || reportHash == "") {
		return exthelper.TurnResponse{
			Action:  "error",
			Summary: "sidecar client, task_name, and expected_report_hash required for nex_witness_review",
		}, errors.New("fides-standing-gate: sidecar client, task_name, and expected_report_hash are required to submit nex_witness_review")
	}
	if payload.ExpectedPinSHA256 != "" && !isLowerHex64(payload.ExpectedPinSHA256) {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid expected_pin_sha256 format"}, errors.New("fides-standing-gate: expected_pin_sha256 must be lowercase 64-hex SHA-256")
	}
	if payload.ExpectedReceiptsSHA256 != "" && !isLowerHex64(payload.ExpectedReceiptsSHA256) {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid expected_receipts_sha256 format"}, errors.New("fides-standing-gate: expected_receipts_sha256 must be lowercase 64-hex SHA-256")
	}

	var policy FidesStandingPolicy
	var policyCopy *FidesStandingPolicy
	if payload.Policy != nil {
		if err := payload.Policy.Validate(); err != nil {
			return exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid fides standing policy"}, err
		}
		policy = *payload.Policy
		cp := policy
		policyCopy = &cp
	}

	// Operator-trusted pins must always load and validate cleanly BEFORE
	// evaluating untrusted receipts or submitting any witness review.
	pins, pinSHA, pinSource, pinErr := e.loadTrustedPins(auth, req, payload, submitReview)
	if pinErr != nil {
		out := FidesGateResult{
			Schema: FidesGateSchema, Action: action, MethodDomain: FidesMethodDomain,
			SwarmID: swarmID, TaskName: taskName, Passed: false, Admitted: false, Dissent: true,
			PinSource: pinSource, PinSHA256: pinSHA, Policy: policyCopy, Error: pinErr.Error(),
		}
		return exthelper.TurnResponse{Action: "fail_closed", Data: out, Summary: "fides-standing-gate pin load rejected: " + pinErr.Error()}, pinErr
	}

	var expectedStanding fides.Standing
	if verifyExpectedStanding {
		rawExpected := bytes.TrimSpace(payload.ExpectedStanding)
		if len(rawExpected) == 0 {
			return exthelper.TurnResponse{Action: "fail_closed", Summary: "verify_standing requires expected_standing"}, errors.New("fides-standing-gate: verify_standing requires expected_standing")
		}
		if err := fidesStrictDecode(rawExpected, &expectedStanding, true); err != nil {
			return exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid expected_standing"}, fmt.Errorf("fides-standing-gate: parse expected_standing: %w", err)
		}
	}

	out := FidesGateResult{
		Schema:            FidesGateSchema,
		Action:            action,
		MethodDomain:      FidesMethodDomain,
		SwarmID:           swarmID,
		TaskName:          taskName,
		PinSource:         pinSource,
		PinSHA256:         pinSHA,
		SubjectID:         pins.SubjectID,
		HandoffPinCount:   len(pins.Handoffs),
		AppealPinCount:    len(pins.Appeals),
		BindingHashCount:  len(pins.BindingHashes),
		HasGoalPin:        pins.Goal != nil,
		HasAttestationPin: pins.Attestation != nil,
		Policy:            policyCopy,
	}

	receiptsBytes, mcpCalls, loadErr := loadFidesReceiptsBytes(ctx, client, swarmID, taskName, payload)
	var verifyErr error
	if loadErr != nil {
		verifyErr = loadErr
	} else {
		receiptsSHA := sha256Hex(receiptsBytes)
		out.ReceiptsSHA256 = receiptsSHA
		if payload.ExpectedReceiptsSHA256 != "" && receiptsSHA != payload.ExpectedReceiptsSHA256 {
			verifyErr = fmt.Errorf("fides-standing-gate: receipts sha256 mismatch: got %s want %s", receiptsSHA, payload.ExpectedReceiptsSHA256)
		}
	}

	var receipts fides.Receipts
	if verifyErr == nil {
		var wire FidesReceiptsWire
		if err := fidesStrictDecode(receiptsBytes, &wire, false); err != nil {
			verifyErr = fmt.Errorf("fides-standing-gate: invalid receipts JSON: %w", err)
		} else {
			receipts = wire.toFides()
		}
	}

	var pub fides.Publication
	var hasPub bool
	if verifyErr == nil {
		var pubErr error
		pub, hasPub, pubErr = loadFidesPublication(payload)
		if pubErr != nil {
			verifyErr = pubErr
		} else if policy.RequirePublication && !hasPub {
			verifyErr = errors.New("fides-standing-gate: policy requires a signed publication")
		}
	}

	if verifyErr == nil {
		standing, err := fides.ComputeStanding(pins, receipts)
		if err != nil {
			verifyErr = err
		} else {
			if verifyExpectedStanding {
				if err := fides.VerifyStanding(expectedStanding, pins, receipts); err != nil {
					verifyErr = err
				}
			}
			if verifyErr == nil && hasPub {
				if err := fides.VerifyPublication(pub, pins, receipts); err != nil {
					verifyErr = err
				} else {
					out.PublicationVerified = true
				}
			}
			if verifyErr == nil {
				stCopy := standing
				out.Standing = &stCopy
				out.Coverage = standing.Coverage
				out.ReceiptSetRoot = standing.ReceiptSetRoot

				violations, polErr := EvaluateFidesPolicy(standing, policy)
				if polErr != nil {
					verifyErr = polErr
				} else if len(violations) > 0 {
					out.Violations = violations
					verifyErr = fmt.Errorf("fides-standing-gate: standing policy rejected: %s", strings.Join(violations, "; "))
				}
			}
		}
	}

	return finishFidesTurn(ctx, client, swarmID, taskName, reportHash, action, out, verifyErr, mcpCalls, submitReview, derefOr(payload.Park, req.Park), payload.ChallengeNote)
}

func finishFidesTurn(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash, action string, out FidesGateResult, verifyErr error, mcpCalls int, submitReview, park bool, note string) (exthelper.TurnResponse, error) {
	if verifyErr != nil {
		out.Passed = false
		out.Admitted = false
		out.Dissent = true
		out.Error = verifyErr.Error()
	} else {
		out.Passed = true
		out.Admitted = true
		out.Dissent = false
	}
	out.Assessment = formatFidesAssessment(action, taskName, out, note)

	if submitReview {
		if err := ctx.Err(); err != nil {
			return exthelper.TurnResponse{Action: "review_failed", Summary: "context cancelled before nex_witness_review", Data: out, MCPCalls: mcpCalls}, err
		}
		if err := postWitnessReview(ctx, client, swarmID, taskName, out.Dissent, out.Assessment, park, reportHash); err != nil {
			return exthelper.TurnResponse{Action: "review_failed", Summary: "fides evaluation ran but nex_witness_review failed", Data: out, MCPCalls: mcpCalls + 1}, err
		}
		mcpCalls++
		out.ReviewSubmitted = true
		verdict := "approve"
		if out.Dissent {
			verdict = "dissent"
		}
		return exthelper.TurnResponse{
			Action: verdict, Data: out, MCPCalls: mcpCalls,
			Summary: fmt.Sprintf("fides-standing-gate %s on %s (action=%s, coverage=%s, review_submitted=true)",
				verdict, firstNonEmpty(taskName, "<local>"), action, firstNonEmpty(string(out.Coverage), "none")),
		}, nil
	}

	if verifyErr != nil {
		return exthelper.TurnResponse{
			Action: "reject", Data: out, MCPCalls: mcpCalls,
			Summary: fmt.Sprintf("fides %s rejected: %s", action, verifyErr.Error()),
		}, verifyErr
	}
	return exthelper.TurnResponse{
		Action: "admit", Data: out, MCPCalls: mcpCalls,
		Summary: fmt.Sprintf("fides %s admitted (subject=%.12s coverage=%s accepted=%d disputed=%d families=%d root=%.12s)",
			action, out.SubjectID, out.Coverage, out.Standing.Accepted, out.Standing.Disputed, len(out.Standing.WitnessFamilies), out.ReceiptSetRoot),
	}, nil
}

// handleArtifactChecks satisfies Nectere's managed executable witness contract
// (extcheck/cli.go and deliverExecutableReview). Like concordia-aggregation-verifier,
// this engine permits only artifact_check (inline or authenticated MCP reads)
// and rejects command execution and ambient filesystem reads fail-closed.
func (e *FidesGateEngine) handleArtifactChecks(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash string, payload FidesGatePayload, reqPark bool) (exthelper.TurnResponse, error) {
	if len(bytes.TrimSpace(payload.Pins)) > 0 || strings.TrimSpace(payload.PinsBase64) != "" ||
		strings.TrimSpace(payload.PinPath) != "" || strings.TrimSpace(payload.TrustedPinPath) != "" ||
		len(bytes.TrimSpace(payload.Receipts)) > 0 || strings.TrimSpace(payload.ReceiptsBase64) != "" ||
		payload.Policy != nil {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "cannot combine checks with standing gate fields"}, errors.New("fides-standing-gate: cannot combine managed checks with standing gate fields")
	}
	submitReview := derefOr(payload.SubmitReview, client != nil && taskName != "")
	if submitReview && (client == nil || taskName == "" || reportHash == "") {
		return exthelper.TurnResponse{Action: "error", Summary: "sidecar client, task_name, and expected_report_hash required for nex_witness_review"}, errors.New("fides-standing-gate: sidecar client, task_name, and expected_report_hash are required to submit nex_witness_review")
	}
	results := make([]GateCheckResult, 0, len(payload.Checks))
	passedAllRequired, passedCount, failedCount, mcpCalls := true, 0, 0, 0
	for idx, chk := range payload.Checks {
		res, calls := runFidesArtifactCheck(ctx, client, swarmID, taskName, firstNonEmpty(chk.Name, fmt.Sprintf("check_%d", idx+1)), chk)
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
	assessment := formatFidesGateAssessment(taskName, passedCount, len(results), results, payload.ChallengeNote)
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
		Summary: fmt.Sprintf("fides-standing-gate %s on %s (%d/%d checks passed, review_submitted=%v)",
			action, firstNonEmpty(taskName, "<local>"), passedCount, len(results), out.ReviewSubmitted),
	}, nil
}

func runFidesArtifactCheck(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, name string, chk GateCheckSpec) (res GateCheckResult, mcpCalls int) {
	start := time.Now()
	defer func() { res.DurationMs = time.Since(start).Milliseconds() }()
	kind := strings.ToLower(strings.TrimSpace(chk.Kind))
	res = GateCheckResult{Name: name, Kind: kind, Required: derefOr(chk.Required, true)}
	kVal, kEmpty, kTooLong, kUTF8 := gatesStrMeta(kind, 64)
	cOut, cErr := gatesw5.TryValidateFidesArtifactCheckSpec(kVal, kEmpty, kTooLong, kUTF8, strings.TrimSpace(chk.Path) == "")
	if cErr != nil {
		res.Detail = cErr.Error()
		return
	}
	if !cOut.Ok {
		if cOut.ErrCode == "unsupported_kind" {
			res.Detail = fmt.Sprintf("unsupported check kind %q (fides-standing-gate allows artifact_check only)", chk.Kind)
		} else {
			res.Detail = cOut.Message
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

func (e *FidesGateEngine) loadTrustedPins(auth exthelper.ExecAuthEnvelope, req exthelper.TurnRequest, payload FidesGatePayload, submitReview bool) (fides.Pins, string, string, error) {
	hasInlineRaw := len(bytes.TrimSpace(payload.Pins)) > 0
	hasInlineB64 := strings.TrimSpace(payload.PinsBase64) != ""
	hasInline := hasInlineRaw || hasInlineB64
	pinPath := strings.TrimSpace(payload.PinPath)
	trustedPinPath := strings.TrimSpace(payload.TrustedPinPath)
	trustedRoot := firstNonEmpty(e.TrustedPinRoot, e.lookupEnv(FidesPinRootEnv), auth.WorkspaceRoot, req.WorkspaceRoot)
	defaultPinPath := ""
	if !hasInline && pinPath == "" && trustedPinPath == "" {
		defaultPinPath = firstNonEmpty(e.TrustedPinPath, e.lookupEnv(FidesPinPathEnv))
	}
	srcOut, srcErr := gatesw5.TryCheckFidesPinSourcePolicy(
		hasInlineRaw, hasInlineB64, e.AllowInlineTestPins, payload.TestOnlyInlinePins,
		submitReview, pinPath == "", trustedPinPath == "", defaultPinPath == "",
	)
	if err := gatesOutcomeErr(srcOut, srcErr, "pin source policy check failed"); err != nil {
		return fides.Pins{}, "", "", err
	}

	if hasInline {
		var raw []byte
		if hasInlineRaw {
			raw = bytes.Clone(payload.Pins)
		} else {
			decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payload.PinsBase64))
			if err != nil {
				return fides.Pins{}, "", "", fmt.Errorf("fides-standing-gate: invalid pins_base64: %w", err)
			}
			raw = decoded
		}
		if len(raw) == 0 || len(raw) > maxFidesPinBytes {
			return fides.Pins{}, "", "", fmt.Errorf("fides-standing-gate: inline pin size %d out of bounds (1..%d)", len(raw), maxFidesPinBytes)
		}
		return decodeAndValidateFidesPins(raw, payload.ExpectedPinSHA256, "test_only_inline_pins")
	}

	if pinPath == "" && trustedPinPath == "" {
		if filepath.IsAbs(defaultPinPath) {
			trustedPinPath = defaultPinPath
		} else {
			pinPath = defaultPinPath
		}
	}

	var raw []byte
	var err error
	if pinPath != "" {
		if trustedRoot == "" {
			return fides.Pins{}, "", "", errors.New("fides-standing-gate: pin_path requires a trusted pin root or workspace_root")
		}
		raw, err = fidesReadTrustedFile(trustedRoot, pinPath, maxFidesPinBytes)
	} else {
		raw, err = fidesReadTrustedPinPath(trustedRoot, trustedPinPath, maxFidesPinBytes)
	}
	if err != nil {
		return fides.Pins{}, "", "", err
	}
	return decodeAndValidateFidesPins(raw, payload.ExpectedPinSHA256, "local_pin_file")
}

func decodeAndValidateFidesPins(raw []byte, expectedSHA, source string) (fides.Pins, string, string, error) {
	pinSHA := sha256Hex(raw)
	if expectedSHA != "" && pinSHA != expectedSHA {
		return fides.Pins{}, pinSHA, source, fmt.Errorf("fides-standing-gate: pin file sha256 mismatch: got %s want %s", pinSHA, expectedSHA)
	}
	var pins fides.Pins
	if err := fidesStrictDecode(raw, &pins, true); err != nil {
		return fides.Pins{}, pinSHA, source, fmt.Errorf("fides-standing-gate: invalid pin JSON: %w", err)
	}
	if err := fidesValidatePins(pins); err != nil {
		return fides.Pins{}, pinSHA, source, err
	}
	return pins, pinSHA, source, nil
}

func fidesValidatePins(pins fides.Pins) error {
	if len(pins.Handoffs) > 1024 || len(pins.BindingHashes) > 1024 || len(pins.Appeals) > 1024 {
		return errors.New("fides-standing-gate: pin list exceeds capacity")
	}
	handoffs := make([]gatesw5.FidesHandoffPinRec, len(pins.Handoffs))
	for i, hp := range pins.Handoffs {
		handoffs[i] = gatesw5.FidesHandoffPinRec{
			TaskId:     toF5HexStr(hp.TaskID),
			ResultHash: toF5HexStr(hp.ResultHash),
		}
	}
	bindings := make([]gatesw5.FidesHexStr, len(pins.BindingHashes))
	for i, bh := range pins.BindingHashes {
		bindings[i] = toF5HexStr(bh)
	}
	appeals := make([]gatesw5.FidesAppealPinRec, len(pins.Appeals))
	for i, ap := range pins.Appeals {
		appeals[i] = gatesw5.FidesAppealPinRec{
			Head:           toF5HexStr(ap.Head),
			CaseTaskId:     toF5HexStr(ap.Case.TaskID),
			CaseResultHash: toF5HexStr(ap.Case.ResultHash),
		}
	}
	rec := gatesw5.FidesPinsRec{
		SubjectId:     toF5HexStr(pins.SubjectID),
		Handoffs:      handoffs,
		BindingHashes: bindings,
		Appeals:       appeals,
	}
	if pins.Goal != nil {
		rec.HasGoal = true
		rec.GoalId = toF5HexStr(pins.Goal.GoalID)
		rec.PlanHead = toF5HexStr(pins.Goal.PlanHead)
	}
	if pins.Attestation != nil {
		rec.HasAttestation = true
		rec.AttestorId = toF5HexStr(pins.Attestation.AttestorID)
		rec.ScopeHash = toF5HexStr(pins.Attestation.ScopeHash)
		rec.Digest = toF5HexStr(pins.Attestation.Digest)
		rec.Revision = pins.Attestation.Revision
	}
	out, err := gatesw5.TryValidateFidesPins(rec)
	if err != nil {
		return err
	}
	if !out.Ok {
		switch out.ErrCode {
		case "invalid_handoff_pin":
			return fmt.Errorf("fides-standing-gate: invalid handoff pin at index %d", out.Index)
		case "invalid_binding_hash":
			return fmt.Errorf("fides-standing-gate: invalid binding hash pin at index %d", out.Index)
		case "invalid_appeal_pin":
			return fmt.Errorf("fides-standing-gate: invalid appeal pin at index %d", out.Index)
		default:
			return errors.New(out.Message)
		}
	}
	return nil
}

func fidesReadTrustedPinPath(trustedRoot, pinPath string, maxBytes int64) ([]byte, error) {
	if strings.ContainsRune(pinPath, 0) {
		return nil, errors.New("fides-standing-gate: invalid NUL byte in trusted_pin_path")
	}
	if strings.ContainsRune(pinPath, '\\') {
		return nil, errors.New("fides-standing-gate: backslash not allowed in trusted_pin_path")
	}
	if trustedRoot != "" {
		if !filepath.IsAbs(pinPath) {
			return fidesReadTrustedFile(trustedRoot, pinPath, maxBytes)
		}
		cleanPin := filepath.Clean(pinPath)
		if cleanPin != pinPath {
			return nil, fmt.Errorf("fides-standing-gate: trusted_pin_path %q must be clean", pinPath)
		}
		absRoot, err := filepath.Abs(trustedRoot)
		if err != nil {
			return nil, fmt.Errorf("fides-standing-gate: invalid trusted pin root: %w", err)
		}
		if rootInfo, lerr := os.Lstat(absRoot); lerr != nil {
			return nil, fmt.Errorf("fides-standing-gate: stat trusted root: %w", lerr)
		} else if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
			return nil, errors.New("fides-standing-gate: trusted pin root must be a regular directory")
		}
		rel, err := filepath.Rel(absRoot, cleanPin)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			// Check symlink-resolved root (e.g., macOS /var -> /private/var) without
			// relaxing confinement outside trustedRoot.
			resolvedRoot, rerr := filepath.EvalSymlinks(absRoot)
			if rerr != nil {
				return nil, fmt.Errorf("fides-standing-gate: trusted_pin_path %q escapes trusted root", pinPath)
			}
			rel, err = filepath.Rel(resolvedRoot, cleanPin)
			if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return nil, fmt.Errorf("fides-standing-gate: trusted_pin_path %q escapes trusted root", pinPath)
			}
			return fidesReadTrustedFile(resolvedRoot, filepath.ToSlash(rel), maxBytes)
		}
		return fidesReadTrustedFile(absRoot, filepath.ToSlash(rel), maxBytes)
	}

	if !filepath.IsAbs(pinPath) || filepath.Clean(pinPath) != pinPath {
		return nil, fmt.Errorf("fides-standing-gate: standalone trusted_pin_path %q must be a clean absolute path", pinPath)
	}
	dir, base := filepath.Dir(pinPath), filepath.Base(pinPath)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return nil, fmt.Errorf("fides-standing-gate: invalid trusted_pin_path %q", pinPath)
	}
	return fidesReadTrustedFile(dir, base, maxBytes)
}

// fidesReadTrustedFile reads a regular non-symlink file strictly under rootDir
// using os.OpenRoot, component-wise Lstat symlink rejection, O_NOFOLLOW|O_NONBLOCK,
// post-open SameFile identity verification, and a hard byte cap.
func fidesReadTrustedFile(rootDir, relPath string, maxBytes int64) ([]byte, error) {
	rootDir = strings.TrimSpace(rootDir)
	if rootDir == "" {
		return nil, errors.New("fides-standing-gate: trusted pin root directory is required")
	}
	if strings.ContainsRune(rootDir, 0) || strings.ContainsRune(relPath, 0) {
		return nil, errors.New("fides-standing-gate: invalid NUL byte in path")
	}
	if strings.ContainsRune(relPath, '\\') {
		return nil, errors.New("fides-standing-gate: backslash not allowed in pin path")
	}
	if relPath == "" || relPath == "." || filepath.IsAbs(relPath) || !fs.ValidPath(relPath) {
		return nil, fmt.Errorf("fides-standing-gate: invalid relative pin path %q", relPath)
	}
	rootInfo, err := os.Lstat(rootDir)
	if err != nil {
		return nil, fmt.Errorf("fides-standing-gate: stat trusted root: %w", err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return nil, errors.New("fides-standing-gate: trusted pin root must be a regular directory")
	}

	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, fmt.Errorf("fides-standing-gate: open trusted root: %w", err)
	}
	defer root.Close()

	parts := strings.Split(relPath, "/")
	cur := ""
	var linfo fs.FileInfo
	for i, part := range parts {
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		info, err := root.Lstat(cur)
		if err != nil {
			return nil, fmt.Errorf("fides-standing-gate: stat pin path %q: %w", relPath, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("fides-standing-gate: symlink not permitted in pin path %q", relPath)
		}
		if i < len(parts)-1 {
			if !info.IsDir() {
				return nil, fmt.Errorf("fides-standing-gate: non-directory component in pin path %q", relPath)
			}
		} else {
			if !info.Mode().IsRegular() {
				return nil, fmt.Errorf("fides-standing-gate: pin path %q must be a regular file", relPath)
			}
			if info.Size() <= 0 || info.Size() > maxBytes {
				return nil, fmt.Errorf("fides-standing-gate: pin file %q size %d out of bounds (1..%d)", relPath, info.Size(), maxBytes)
			}
			linfo = info
		}
	}

	f, err := root.OpenFile(relPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("fides-standing-gate: open pin file %q: %w", relPath, err)
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("fides-standing-gate: fstat pin file %q: %w", relPath, err)
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, fmt.Errorf("fides-standing-gate: pin file %q changed during open or is irregular", relPath)
	}
	if finfo.Size() <= 0 || finfo.Size() > maxBytes {
		return nil, fmt.Errorf("fides-standing-gate: pin file %q size %d out of bounds (1..%d)", relPath, finfo.Size(), maxBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("fides-standing-gate: read pin file %q: %w", relPath, err)
	}
	if len(data) == 0 || int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("fides-standing-gate: pin file %q read size %d out of bounds (1..%d)", relPath, len(data), maxBytes)
	}
	return data, nil
}

func loadFidesReceiptsBytes(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName string, payload FidesGatePayload) ([]byte, int, error) {
	hasRaw := len(bytes.TrimSpace(payload.Receipts)) > 0
	hasB64 := strings.TrimSpace(payload.ReceiptsBase64) != ""
	if hasRaw && hasB64 {
		return nil, 0, errors.New("fides-standing-gate: specify only one of receipts or receipts_base64")
	}
	if hasRaw {
		if len(payload.Receipts) > maxFidesReceiptsBytes {
			return nil, 0, fmt.Errorf("fides-standing-gate: receipts size %d exceeds limit %d", len(payload.Receipts), maxFidesReceiptsBytes)
		}
		return bytes.Clone(payload.Receipts), 0, nil
	}
	if hasB64 {
		b64 := strings.TrimSpace(payload.ReceiptsBase64)
		if base64.StdEncoding.DecodedLen(len(b64)) > maxFidesReceiptsBytes+3 {
			return nil, 0, errors.New("fides-standing-gate: receipts_base64 exceeds size limit")
		}
		decoded, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, 0, fmt.Errorf("fides-standing-gate: invalid receipts_base64: %w", err)
		}
		if len(decoded) == 0 {
			return nil, 0, errors.New("fides-standing-gate: missing receipts")
		}
		if len(decoded) > maxFidesReceiptsBytes {
			return nil, 0, fmt.Errorf("fides-standing-gate: decoded receipts size %d exceeds limit %d", len(decoded), maxFidesReceiptsBytes)
		}
		return decoded, 0, nil
	}
	if client != nil && taskName != "" {
		slot := firstNonEmpty(payload.ReceiptsSlot, FidesReceiptsSlot)
		return readVerifiedMCPArtifact(ctx, client, swarmID, taskName, slot)
	}
	return nil, 0, errors.New("fides-standing-gate: missing receipts")
}

func loadFidesPublication(payload FidesGatePayload) (fides.Publication, bool, error) {
	hasRaw := len(bytes.TrimSpace(payload.Publication)) > 0
	hasB64 := strings.TrimSpace(payload.PublicationBase64) != ""
	if hasRaw && hasB64 {
		return fides.Publication{}, false, errors.New("fides-standing-gate: specify only one of publication or publication_base64")
	}
	if !hasRaw && !hasB64 {
		return fides.Publication{}, false, nil
	}
	var raw []byte
	if hasRaw {
		raw = payload.Publication
	} else {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payload.PublicationBase64))
		if err != nil {
			return fides.Publication{}, false, fmt.Errorf("fides-standing-gate: invalid publication_base64: %w", err)
		}
		raw = decoded
	}
	if len(raw) == 0 || len(raw) > maxFidesPinBytes {
		return fides.Publication{}, false, errors.New("fides-standing-gate: publication size out of bounds")
	}
	var pub fides.Publication
	if err := fidesStrictDecode(raw, &pub, true); err != nil {
		return fides.Publication{}, false, fmt.Errorf("fides-standing-gate: invalid publication JSON: %w", err)
	}
	return pub, true, nil
}

func fidesCoverageRank(c fides.Coverage) int {
	val, empty, tooLong, validUTF8 := gatesStrMeta(string(c), 64)
	r, err := gatesw5.TryFidesCoverageRank(val, empty, tooLong, validUTF8)
	if err != nil {
		return 0
	}
	return int(r)
}

func formatFidesAssessment(action, taskName string, out FidesGateResult, note string) string {
	var b strings.Builder
	verdict := "APPROVE"
	if out.Dissent {
		verdict = "DISSENT"
	}
	fmt.Fprintf(&b, "%s (%s/%s) for %s:", verdict, fidesGateAgentName, action, firstNonEmpty(taskName, "target"))
	if out.Dissent {
		fmt.Fprintf(&b, " standing gate failed: %s", out.Error)
	} else if out.Standing != nil {
		fmt.Fprintf(&b, " verified subject=%s coverage=%s accepted=%d rejected=%d incomplete=%d disputed=%d witness_families=%d root=%s pin_sha256=%s.",
			out.SubjectID, out.Coverage, out.Standing.Accepted, out.Standing.Rejected, out.Standing.Incomplete,
			out.Standing.Disputed, len(out.Standing.WitnessFamilies), out.ReceiptSetRoot, out.PinSHA256)
	}
	if n := strings.TrimSpace(note); n != "" {
		b.WriteString(" " + n)
	}
	return truncateString(b.String(), 4000)
}

func formatFidesGateAssessment(taskName string, passed, total int, results []GateCheckResult, note string) string {
	var b strings.Builder
	verdict := "APPROVE"
	if slices.ContainsFunc(results, func(r GateCheckResult) bool { return r.Required && !r.Passed }) {
		verdict = "DISSENT"
	}
	fmt.Fprintf(&b, "%s (%s): %d/%d checks passed for %s.", verdict, fidesGateAgentName, passed, total, firstNonEmpty(taskName, "target"))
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

// fidesDecodeStrictEnvelope validates the outer turn payload strictly: valid UTF-8,
// lowercase unique keys on envelope/policy/checks/pins/expected_standing, unique
// case-insensitive keys inside nested receipts/publication, bounded nesting, no
// unknown fields, and no trailing JSON.
func fidesDecodeStrictEnvelope(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := fidesValidateJSONValue(dec, tok, 0, true, true); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

// fidesStrictDecode rejects invalid UTF-8, duplicate or case-variant keys,
// unknown fields, excess nesting, and trailing JSON before typed decoding.
// requireLowerKeys enforces exact lowercase keys on all JSON objects (used for
// fides.Pins, fides.Standing, fides.Publication) while allowing Go's PascalCase
// field names inside nex.TaskHandoffV3 / nex.GoalPlan receipts.
func fidesStrictDecode(data []byte, dst any, requireLowerKeys bool) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := fidesValidateJSONValue(dec, tok, 0, requireLowerKeys, false); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func fidesValidateJSONValue(dec *json.Decoder, tok json.Token, depth int, requireLowerKeys, outerEnvelope bool) error {
	out, err := gatesw5.TryCheckJsonDecodeState(true, int64(depth), maxFidesJSONDepth, false, true, false)
	if err := gatesOutcomeErr(out, err, "JSON nesting exceeds 64 levels"); err != nil {
		return err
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
			lower := strings.ToLower(key)
			kOut, kErr := gatesw5.TryCheckJsonKeyPolicy(ok, key == lower, seen[lower], requireLowerKeys)
			if !ok {
				return gatesOutcomeErr(kOut, kErr, "object key must be a string")
			}
			if kErr != nil {
				return kErr
			}
			if !kOut.Ok {
				if kOut.ErrCode == "non_lowercase_key" {
					return fmt.Errorf("non-lowercase JSON key %q", key)
				}
				return fmt.Errorf("duplicate or case-variant JSON key %q", key)
			}
			seen[lower] = true
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			childLower := requireLowerKeys
			if outerEnvelope && depth == 0 && key == "receipts" {
				// nex.TaskHandoffV3 / nex.GoalPlan include PascalCase fields (e.g. GoalPlan);
				// still enforce UTF-8, depth<=64, and case-insensitive key uniqueness.
				childLower = false
			}
			if err := fidesValidateJSONValue(dec, vt, depth+1, childLower, false); err != nil {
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
			if err := fidesValidateJSONValue(dec, vt, depth+1, requireLowerKeys, false); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return nil
}
