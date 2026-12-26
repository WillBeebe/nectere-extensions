package helpers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nectere-extensions/helpers/internal/witnessw5"
	grant "github.com/WillBeebe/nectere-extensions/internal/portusgrant"
	"github.com/WillBeebe/nectere/sdk/exthelper"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/portus"
)

const (
	// PortusTransferReceiptSchema identifies a Portus v2 transfer receipt envelope.
	PortusTransferReceiptSchema = "portus.transfer-receipt/v2"
	// PortusMethodDomain namespaces witness results produced by portus-transfer-witness.
	PortusMethodDomain = "portus/transfer-witness/v2"

	portusAgentName         = "portus-transfer-witness"
	portusEmptySHA256       = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	portusReadBufferBytes   = 256 << 10
	portusMaxDirScanEntries = 4096
)

var (
	// ErrPortusMissingApproval is returned when no independent Approval{SHA256,Size} pin is supplied.
	ErrPortusMissingApproval = errors.New("portus-witness: independent approval pin {sha256, size} is required (refusing sender-only digest)")
	// ErrPortusMissingIssuer is returned when no independently pinned issuer nex.Public key is supplied.
	ErrPortusMissingIssuer = errors.New("portus-witness: independently pinned issuer public key is required")
	// ErrPortusMissingClock is returned when no explicit verification clock is supplied.
	ErrPortusMissingClock = errors.New("portus-witness: explicit verification clock is required")
	// ErrPortusInvalidReceipt is returned when a Portus v2 transfer receipt is malformed or inconsistent.
	ErrPortusInvalidReceipt = errors.New("portus-witness: invalid transfer receipt")
	// ErrPortusScopeMismatch is returned when expected scope bindings are missing or violated.
	ErrPortusScopeMismatch = errors.New("portus-witness: expected scope mismatch")
	// ErrPortusDestination is returned when read-only destination verification fails.
	ErrPortusDestination = errors.New("portus-witness: destination verification failed")
	// ErrPortusOrphanedPartial is returned when the destination is absent and orphaned .portus-*.part files exist.
	ErrPortusOrphanedPartial = errors.New("portus-witness: orphaned unfinalized partial file without published target")
	// ErrPortusUnfinalizedLink is returned when a post-link .portus-*.part file is still hard-linked (nlink=2).
	ErrPortusUnfinalizedLink = errors.New("portus-witness: unfinalized post-link partial still hard-linked (nlink=2)")
)

// PortusTransferReceipt carries the reported outcome and signed grant for a Portus v2 artifact transfer.
type PortusTransferReceipt struct {
	Schema         string             `json:"schema,omitempty"`
	Grant          *grant.SignedGrant `json:"grant,omitempty"`
	Result         *portus.Result     `json:"result,omitempty"`
	ProtocolUsed   string             `json:"protocol_used,omitempty"`
	FallbackFromV2 bool               `json:"fallback_from_v2,omitempty"`
	SenderSHA256   string             `json:"sender_sha256,omitempty"`
	SenderSize     *int64             `json:"sender_size,omitempty"`
}

// PortusExpectedScope pins the expected authorization scope for a Portus v2 SignedGrant.
type PortusExpectedScope struct {
	AudiencePeer       string   `json:"audience_peer,omitempty"`
	Peer               string   `json:"peer,omitempty"`
	SwarmID            string   `json:"swarm_id,omitempty"`
	TaskName           string   `json:"task_name,omitempty"`
	Slot               string   `json:"slot,omitempty"`
	LeaseGeneration    uint64   `json:"lease_generation,omitempty"`
	MinLeaseGeneration uint64   `json:"min_lease_generation,omitempty"`
	FenceToken         string   `json:"fence_token,omitempty"`
	RevokedFences      []string `json:"revoked_fences,omitempty"`
}

// PortusWitnessPayload configures one deterministic Portus v2 transfer audit
// or managed executable witness turn.
type PortusWitnessPayload struct {
	Action                string                 `json:"action,omitempty"`
	SwarmID               string                 `json:"swarm_id,omitempty"`
	TaskName              string                 `json:"task_name,omitempty"`
	ExpectedReportHash    string                 `json:"expected_report_hash,omitempty"`
	NowUTC                string                 `json:"now_utc,omitempty"`
	IssuerPublic          *nex.Public            `json:"issuer_public,omitempty"`
	TrustedIssuers        []nex.Public           `json:"trusted_issuers,omitempty"`
	ExpectedIssuerID      string                 `json:"expected_issuer_id,omitempty"`
	Approval              *portus.Approval       `json:"approval,omitempty"`
	Expected              *PortusExpectedScope   `json:"expected,omitempty"`
	Grant                 *grant.SignedGrant     `json:"grant,omitempty"`
	Receipt               *PortusTransferReceipt `json:"receipt,omitempty"`
	ReceiptBase64         string                 `json:"receipt_base64,omitempty"`
	ReceiptSlot           string                 `json:"receipt_slot,omitempty"`
	ExpectedReceiptSHA256 string                 `json:"expected_receipt_sha256,omitempty"`
	DestinationPath       string                 `json:"destination_path,omitempty"`
	DestinationRoot       string                 `json:"destination_root,omitempty"`
	SubmitReview          *bool                  `json:"submit_review,omitempty"`
	Park                  *bool                  `json:"park,omitempty"`
	ChallengeNote         string                 `json:"challenge_note,omitempty"`
	Checks                []GateCheckSpec        `json:"checks,omitempty"`
}

// PortusDestinationReport records read-only filesystem audit metadata for a published Portus destination.
type PortusDestinationReport struct {
	Checked             bool   `json:"checked"`
	Verified            bool   `json:"verified"`
	Path                string `json:"path,omitempty"`
	Size                int64  `json:"size,omitempty"`
	SHA256              string `json:"sha256,omitempty"`
	UID                 int    `json:"uid,omitempty"`
	Nlink               uint64 `json:"nlink,omitempty"`
	OrphanedPartials    int    `json:"orphaned_partials,omitempty"`
	StalePartialPresent bool   `json:"stale_partial_present,omitempty"`
	Error               string `json:"error,omitempty"`
}

// PortusVerifyResult is the structured output of one Portus transfer witness turn.
type PortusVerifyResult struct {
	Action           string                   `json:"action"`
	MethodDomain     string                   `json:"method_domain"`
	SwarmID          string                   `json:"swarm_id,omitempty"`
	TaskName         string                   `json:"task_name,omitempty"`
	Passed           bool                     `json:"passed"`
	Dissent          bool                     `json:"dissent"`
	VerifiedAtUTC    string                   `json:"verified_at_utc,omitempty"`
	IssuerID         string                   `json:"issuer_id,omitempty"`
	AudiencePeer     string                   `json:"audience_peer,omitempty"`
	Slot             string                   `json:"slot,omitempty"`
	LeaseGeneration  uint64                   `json:"lease_generation,omitempty"`
	FenceToken       string                   `json:"fence_token,omitempty"`
	ApprovedSHA256   string                   `json:"approved_sha256,omitempty"`
	ApprovedSize     int64                    `json:"approved_size,omitempty"`
	AlreadyPublished bool                     `json:"already_published,omitempty"`
	ProtocolUsed     string                   `json:"protocol_used,omitempty"`
	ReceiptSHA256    string                   `json:"receipt_sha256,omitempty"`
	Destination      *PortusDestinationReport `json:"destination,omitempty"`
	ReviewSubmitted  bool                     `json:"review_submitted"`
	Assessment       string                   `json:"assessment,omitempty"`
	Error            string                   `json:"error,omitempty"`
}

// PortusWitnessEngine implements the signed zero-token extension "portus-transfer-witness".
type PortusWitnessEngine struct {
	// Now optionally supplies the wall-clock fallback when payload.NowUTC is omitted.
	Now func() time.Time
	// GetEUID optionally overrides os.Geteuid for read-only destination ownership checks in tests.
	GetEUID func() int
}

// NewPortusWitnessEngine constructs a deterministic Portus v2 transfer witness engine.
func NewPortusWitnessEngine() *PortusWitnessEngine {
	return &PortusWitnessEngine{
		Now:     func() time.Time { return time.Now().UTC() },
		GetEUID: os.Geteuid,
	}
}

func (e *PortusWitnessEngine) Name() string { return portusAgentName }

func (e *PortusWitnessEngine) Capabilities() []string {
	return []string{"verify_transfer", "verify_grant", "verify_destination", "artifact_check", "nex_witness_review"}
}

func (e *PortusWitnessEngine) effectiveUID() int {
	if e != nil && e.GetEUID != nil {
		return e.GetEUID()
	}
	return os.Geteuid()
}

func (e *PortusWitnessEngine) resolveClock(nowUTC string) (time.Time, error) {
	if ts := strings.TrimSpace(nowUTC); ts != "" {
		parsed, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			return time.Time{}, fmt.Errorf("%w: invalid now_utc %q: %v", ErrPortusMissingClock, nowUTC, err)
		}
		return parsed.UTC(), nil
	}
	if e != nil && e.Now != nil {
		if t := e.Now().UTC(); !t.IsZero() {
			return t, nil
		}
	}
	return time.Time{}, ErrPortusMissingClock
}

// VerifyPortusGrant verifies a signed Portus v2 grant against independently pinned
// issuer public key(s), expected peer/swarm/task/slot/lease_generation/fence_token
// bindings, explicit verification clock, and independent Approval{SHA256,Size}.
func VerifyPortusGrant(sg grant.SignedGrant, issuers []nex.Public, expectedIssuerID string, expected PortusExpectedScope, approval *portus.Approval, now time.Time) (string, error) {
	if now.IsZero() {
		return "", ErrPortusMissingClock
	}
	approved, err := portusValidateApproval(approval)
	if err != nil {
		return "", err
	}
	pinnedIssuers, err := portusBuildPinnedIssuers(nil, issuers, expectedIssuerID)
	if err != nil {
		return "", err
	}
	normScope, err := portusNormalizeExpectedScope(expected, "", "")
	if err != nil {
		return "", err
	}
	return portusVerifyGrantWithPins(sg, pinnedIssuers, normScope, approved, now)
}

// VerifyPortusTransfer verifies a Portus v2 transfer receipt, its SignedGrant,
// independent Approval{SHA256,Size}, expected scope, explicit clock, and optional
// read-only destination file on disk.
func VerifyPortusTransfer(ctx context.Context, receipt PortusTransferReceipt, issuers []nex.Public, expectedIssuerID string, expected PortusExpectedScope, approval *portus.Approval, now time.Time, destPath, destRoot string) (PortusVerifyResult, error) {
	out := PortusVerifyResult{
		Action:       "verify_transfer",
		MethodDomain: PortusMethodDomain,
	}
	if now.IsZero() {
		return out, ErrPortusMissingClock
	}
	out.VerifiedAtUTC = now.UTC().Format(time.RFC3339Nano)
	approved, err := portusValidateApproval(approval)
	if err != nil {
		return out, err
	}
	out.ApprovedSHA256 = approved.SHA256
	out.ApprovedSize = approved.Size

	pinnedIssuers, err := portusBuildPinnedIssuers(nil, issuers, expectedIssuerID)
	if err != nil {
		return out, err
	}
	normScope, err := portusNormalizeExpectedScope(expected, "", "")
	if err != nil {
		return out, err
	}
	out.SwarmID = normScope.SwarmID
	out.TaskName = normScope.TaskName
	out.AudiencePeer = normScope.AudiencePeer
	out.Slot = normScope.Slot

	if err := portusAuditTransfer(ctx, receipt, nil, pinnedIssuers, normScope, approved, now, destPath, destRoot, os.Geteuid(), &out); err != nil {
		out.Passed = false
		out.Dissent = true
		out.Error = err.Error()
		return out, err
	}
	out.Passed = true
	out.Dissent = false
	return out, nil
}

// VerifyPortusDestination performs a strictly read-only os.OpenRoot + O_NOFOLLOW|O_NONBLOCK
// destination audit verifying regular file type, caller UID ownership, Nlink==1, SameFile
// stability across full streaming SHA-256 and exact Size verification, and rejecting orphaned
// .portus-*.part files when the published target is absent.
func VerifyPortusDestination(ctx context.Context, destPath, destRoot string, approval *portus.Approval) (PortusDestinationReport, error) {
	approved, err := portusValidateApproval(approval)
	if err != nil {
		return PortusDestinationReport{Checked: true, Error: err.Error()}, err
	}
	return portusVerifyDestinationReadOnly(ctx, destPath, destRoot, approved, os.Geteuid())
}

func (e *PortusWitnessEngine) HandleTurn(ctx context.Context, client exthelper.SidecarClient, auth exthelper.ExecAuthEnvelope, req exthelper.TurnRequest) (exthelper.TurnResponse, error) {
	rawPayload := bytes.TrimSpace(req.Payload)
	if len(rawPayload) == 0 {
		if p := strings.TrimSpace(req.Prompt); strings.HasPrefix(p, "{") {
			rawPayload = []byte(p)
		}
	}
	if len(rawPayload) == 0 {
		_, rerr := witnessw5.TryRouteTurnEnvelope(1, false, "", true, true, false, 0)
		if rerr != nil {
			return exthelper.TurnResponse{Action: "fail_closed", Summary: "portus-witness payload is required"}, rerr
		}
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "portus-witness payload is required"}, errors.New("portus-witness: payload is required (fail closed)")
	}
	var payload PortusWitnessPayload
	if err := portusDecodeStrict(rawPayload, &payload); err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "invalid portus-witness payload"}, fmt.Errorf("portus-witness: parse payload: %w", err)
	}

	swarmID := firstNonEmpty(payload.SwarmID, req.SwarmID, auth.SwarmID)
	taskName := firstNonEmpty(payload.TaskName, req.TaskName)
	reportHash := strings.TrimSpace(payload.ExpectedReportHash)
	action := strings.ToLower(strings.TrimSpace(payload.Action))
	destRoot := firstNonEmpty(payload.DestinationRoot, req.WorkspaceRoot, auth.WorkspaceRoot)

	actB, actEmpty, actValid, actTooLong, _ := w5TextBounds(action, 64)
	routeRes, err := witnessw5.TryRouteTurnEnvelope(1, true, actB, actEmpty, actValid, actTooLong, int64(len(payload.Checks)))
	if err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "witnessw5 router error"}, err
	}
	if !routeRes.Ok {
		switch routeRes.ReasonCode {
		case 2:
			return exthelper.TurnResponse{Action: "fail_closed", Summary: "cannot combine action and checks"}, errors.New("portus-witness: cannot combine action and checks in one turn")
		case 3:
			return exthelper.TurnResponse{Action: "fail_closed", Summary: "action or checks is required"}, errors.New("portus-witness: action or checks is required (fail closed)")
		default:
			return exthelper.TurnResponse{Action: "error", Summary: "unsupported portus-witness action"}, fmt.Errorf("portus-witness: unsupported action %q", payload.Action)
		}
	}
	switch routeRes.ActionCode {
	case 1:
		return e.handleArtifactChecks(ctx, client, swarmID, taskName, reportHash, payload, req.Park)
	case 20:
		return e.handleVerifyTransfer(ctx, client, swarmID, taskName, reportHash, destRoot, payload, req.Park)
	case 21:
		return e.handleVerifyGrant(ctx, client, swarmID, taskName, reportHash, payload, req.Park)
	case 22:
		return e.handleVerifyDestination(ctx, client, swarmID, taskName, reportHash, destRoot, payload, req.Park)
	default:
		return exthelper.TurnResponse{Action: "error", Summary: "unsupported portus-witness action"}, fmt.Errorf("portus-witness: unsupported action %q", payload.Action)
	}
}

func checkW5PortusPreconditions(mode int64, client exthelper.SidecarClient, taskName, reportHash string, payload PortusWitnessPayload) (bool, *exthelper.TurnResponse, error) {
	rcptB, rcptEmpty, rcptValid, rcptTooLong, rcptLen := w5TextBounds(payload.ExpectedReceiptSHA256, 128)
	res, err := witnessw5.TryCheckPortusPreconditions(witnessw5.PortusPrecondReq{
		Mode:            mode,
		HasClient:       client != nil,
		TaskEmpty:       taskName == "",
		ReportHashEmpty: reportHash == "",
		SubmitReviewSet: payload.SubmitReview != nil,
		SubmitReviewVal: derefOr(payload.SubmitReview, false),
		ExpRcptSha:      rcptB,
		ExpRcptEmpty:    rcptEmpty,
		ExpRcptValid:    rcptValid,
		ExpRcptTooLong:  rcptTooLong,
		ExpRcptLen:      rcptLen,
		DestPathEmpty:   strings.TrimSpace(payload.DestinationPath) == "",
	})
	if err != nil {
		r := exthelper.TurnResponse{Action: "fail_closed", Summary: err.Error()}
		return false, &r, err
	}
	if !res.Ok {
		switch res.ReasonCode {
		case 85:
			r := exthelper.TurnResponse{Action: "error", Summary: "sidecar client, task_name, and expected_report_hash required for nex_witness_review"}
			return false, &r, errors.New("portus-witness: sidecar client, task_name, and expected_report_hash are required to submit nex_witness_review")
		case 86:
			r := exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid expected_receipt_sha256 format"}
			return false, &r, errors.New("portus-witness: expected_receipt_sha256 must be lowercase 64-hex SHA-256")
		case 87:
			e := fmt.Errorf("%w: destination_path is required", ErrPortusDestination)
			r := exthelper.TurnResponse{Action: "fail_closed", Summary: e.Error()}
			return false, &r, e
		}
	}
	return res.BoolVal, nil, nil
}

func (e *PortusWitnessEngine) handleVerifyTransfer(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash, destRoot string, payload PortusWitnessPayload, reqPark bool) (exthelper.TurnResponse, error) {
	submitReview, badResp, err := checkW5PortusPreconditions(20, client, taskName, reportHash, payload)
	if err != nil {
		return *badResp, err
	}

	now, err := e.resolveClock(payload.NowUTC)
	if err != nil {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: err.Error()}, err
	}
	approved, err := portusValidateApproval(payload.Approval)
	if err != nil {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: err.Error()}, err
	}
	pinnedIssuers, err := portusBuildPinnedIssuers(payload.IssuerPublic, payload.TrustedIssuers, payload.ExpectedIssuerID)
	if err != nil {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: err.Error()}, err
	}
	if payload.Expected == nil {
		err := fmt.Errorf("%w: expected scope is required", ErrPortusScopeMismatch)
		return exthelper.TurnResponse{Action: "fail_closed", Summary: err.Error()}, err
	}
	normScope, err := portusNormalizeExpectedScope(*payload.Expected, swarmID, taskName)
	if err != nil {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: err.Error()}, err
	}

	out := PortusVerifyResult{
		Action:         "verify_transfer",
		MethodDomain:   PortusMethodDomain,
		SwarmID:        firstNonEmpty(swarmID, normScope.SwarmID),
		TaskName:       firstNonEmpty(taskName, normScope.TaskName),
		VerifiedAtUTC:  now.UTC().Format(time.RFC3339Nano),
		AudiencePeer:   normScope.AudiencePeer,
		Slot:           normScope.Slot,
		ApprovedSHA256: approved.SHA256,
		ApprovedSize:   approved.Size,
	}

	receipt, receiptSHA, mcpCalls, verifyErr := loadPortusReceipt(ctx, client, swarmID, taskName, payload)
	out.ReceiptSHA256 = receiptSHA
	if verifyErr == nil && payload.ExpectedReceiptSHA256 != "" && !grant.DigestEqual(receiptSHA, payload.ExpectedReceiptSHA256) {
		verifyErr = fmt.Errorf("%w: receipt sha256 mismatch: got %s want %s", portus.ErrIntegrity, receiptSHA, payload.ExpectedReceiptSHA256)
	}
	if verifyErr == nil {
		verifyErr = portusAuditTransfer(ctx, receipt, payload.Grant, pinnedIssuers, normScope, approved, now, strings.TrimSpace(payload.DestinationPath), destRoot, e.effectiveUID(), &out)
	}

	return finishPortusTurn(ctx, client, swarmID, taskName, reportHash, "verify_transfer", out, verifyErr, mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
}

func (e *PortusWitnessEngine) handleVerifyGrant(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash string, payload PortusWitnessPayload, reqPark bool) (exthelper.TurnResponse, error) {
	submitReview, badResp, err := checkW5PortusPreconditions(21, client, taskName, reportHash, payload)
	if err != nil {
		return *badResp, err
	}
	now, err := e.resolveClock(payload.NowUTC)
	if err != nil {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: err.Error()}, err
	}
	approved, err := portusValidateApproval(payload.Approval)
	if err != nil {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: err.Error()}, err
	}
	pinnedIssuers, err := portusBuildPinnedIssuers(payload.IssuerPublic, payload.TrustedIssuers, payload.ExpectedIssuerID)
	if err != nil {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: err.Error()}, err
	}
	if payload.Expected == nil {
		err := fmt.Errorf("%w: expected scope is required", ErrPortusScopeMismatch)
		return exthelper.TurnResponse{Action: "fail_closed", Summary: err.Error()}, err
	}
	normScope, err := portusNormalizeExpectedScope(*payload.Expected, swarmID, taskName)
	if err != nil {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: err.Error()}, err
	}

	out := PortusVerifyResult{
		Action:         "verify_grant",
		MethodDomain:   PortusMethodDomain,
		SwarmID:        firstNonEmpty(swarmID, normScope.SwarmID),
		TaskName:       firstNonEmpty(taskName, normScope.TaskName),
		VerifiedAtUTC:  now.UTC().Format(time.RFC3339Nano),
		AudiencePeer:   normScope.AudiencePeer,
		Slot:           normScope.Slot,
		ApprovedSHA256: approved.SHA256,
		ApprovedSize:   approved.Size,
	}

	var receiptGrant *grant.SignedGrant
	if payload.Receipt != nil {
		receiptGrant = payload.Receipt.Grant
	}
	sg, verifyErr := resolvePortusGrant(receiptGrant, payload.Grant)
	if verifyErr == nil {
		issuerID, gErr := portusVerifyGrantWithPins(sg, pinnedIssuers, normScope, approved, now)
		if gErr != nil {
			verifyErr = gErr
		} else {
			out.IssuerID = issuerID
			out.LeaseGeneration = sg.LeaseGeneration
			out.FenceToken = sg.FenceToken
		}
	}

	return finishPortusTurn(ctx, client, swarmID, taskName, reportHash, "verify_grant", out, verifyErr, 0, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
}

func (e *PortusWitnessEngine) handleVerifyDestination(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash, destRoot string, payload PortusWitnessPayload, reqPark bool) (exthelper.TurnResponse, error) {
	submitReview, badResp, err := checkW5PortusPreconditions(22, client, taskName, reportHash, payload)
	if err != nil {
		return *badResp, err
	}
	approved, err := portusValidateApproval(payload.Approval)
	if err != nil {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: err.Error()}, err
	}
	destPath := strings.TrimSpace(payload.DestinationPath)

	out := PortusVerifyResult{
		Action:         "verify_destination",
		MethodDomain:   PortusMethodDomain,
		SwarmID:        swarmID,
		TaskName:       taskName,
		ApprovedSHA256: approved.SHA256,
		ApprovedSize:   approved.Size,
	}
	rep, verifyErr := portusVerifyDestinationReadOnly(ctx, destPath, destRoot, approved, e.effectiveUID())
	out.Destination = &rep

	return finishPortusTurn(ctx, client, swarmID, taskName, reportHash, "verify_destination", out, verifyErr, 0, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
}

// handleArtifactChecks satisfies Nectere's managed executable witness contract
// (extcheck/cli.go, extcheck/helper.go, and deliverExecutableReview). Like
// concordia-aggregation-verifier, it permits artifact_check only and rejects
// command execution and ambient filesystem reads fail-closed.
func (e *PortusWitnessEngine) handleArtifactChecks(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash string, payload PortusWitnessPayload, reqPark bool) (exthelper.TurnResponse, error) {
	submitReview, badResp, err := checkW5PortusPreconditions(1, client, taskName, reportHash, payload)
	if err != nil {
		return *badResp, err
	}
	results := make([]GateCheckResult, 0, len(payload.Checks))
	passedAllRequired, passedCount, failedCount, mcpCalls := true, 0, 0, 0
	for idx, chk := range payload.Checks {
		res, calls := runPortusArtifactCheck(ctx, client, swarmID, taskName, firstNonEmpty(chk.Name, fmt.Sprintf("check_%d", idx+1)), chk)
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
	assessment := formatPortusGateAssessment(taskName, passedCount, len(results), results, payload.ChallengeNote)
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
		Summary: fmt.Sprintf("portus-witness %s on %s (%d/%d checks passed, review_submitted=%v)", action, firstNonEmpty(taskName, "<local>"), passedCount, len(results), out.ReviewSubmitted),
	}, nil
}

func runPortusArtifactCheck(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, name string, chk GateCheckSpec) (res GateCheckResult, mcpCalls int) {
	start := time.Now()
	defer func() { res.DurationMs = time.Since(start).Milliseconds() }()
	kind := strings.ToLower(strings.TrimSpace(chk.Kind))
	res = GateCheckResult{Name: name, Kind: kind, Required: derefOr(chk.Required, true)}
	kindB, _, kindValid, kindTooLong, _ := w5TextBounds(kind, 64)
	chkRes, chkErr := witnessw5.TryCheckArtifactCheckSpec(kindB, kindValid, kindTooLong, strings.TrimSpace(chk.Path) != "")
	if chkErr != nil {
		res.Detail = chkErr.Error()
		return
	}
	if !chkRes.Ok {
		if chkRes.ReasonCode == 5 {
			res.Detail = fmt.Sprintf("unsupported check kind %q (portus-transfer-witness allows artifact_check only)", chk.Kind)
		} else {
			res.Detail = "filesystem path reads are not permitted inside artifact_check"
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

func finishPortusTurn(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash, action string, out PortusVerifyResult, verifyErr error, mcpCalls int, submitReview, park bool, note string) (exthelper.TurnResponse, error) {
	if verifyErr != nil {
		out.Passed = false
		out.Dissent = true
		out.Error = verifyErr.Error()
	} else {
		out.Passed = true
		out.Dissent = false
	}
	out.Assessment = formatPortusAssessment(action, taskName, out, note)

	if submitReview {
		if err := ctx.Err(); err != nil {
			return exthelper.TurnResponse{Action: "review_failed", Summary: "context cancelled before nex_witness_review", Data: out, MCPCalls: mcpCalls}, err
		}
		if err := postWitnessReview(ctx, client, swarmID, taskName, out.Dissent, out.Assessment, park, reportHash); err != nil {
			return exthelper.TurnResponse{Action: "review_failed", Summary: "portus verification ran but nex_witness_review failed", Data: out, MCPCalls: mcpCalls + 1}, err
		}
		mcpCalls++
		out.ReviewSubmitted = true
		verdict := "approve"
		if out.Dissent {
			verdict = "dissent"
		}
		return exthelper.TurnResponse{
			Action: verdict, Data: out, MCPCalls: mcpCalls,
			Summary: fmt.Sprintf("portus-witness %s on %s (action=%s, review_submitted=true)", verdict, firstNonEmpty(taskName, "<local>"), action),
		}, nil
	}

	if verifyErr != nil {
		return exthelper.TurnResponse{
			Action: "reject", Data: out, MCPCalls: mcpCalls,
			Summary: fmt.Sprintf("portus %s rejected: %s", action, verifyErr.Error()),
		}, verifyErr
	}
	return exthelper.TurnResponse{
		Action: action, Data: out, MCPCalls: mcpCalls,
		Summary: fmt.Sprintf("portus %s verified (sha256=%.12s size=%d gen=%d)", action, out.ApprovedSHA256, out.ApprovedSize, out.LeaseGeneration),
	}, nil
}

func portusAuditTransfer(ctx context.Context, receipt PortusTransferReceipt, overrideGrant *grant.SignedGrant, pinnedIssuers map[string]nex.Public, expected PortusExpectedScope, approved portus.Approval, now time.Time, destPath, destRoot string, expectedUID int, out *PortusVerifyResult) error {
	if err := portusValidateReceipt(receipt, approved); err != nil {
		return err
	}
	sg, err := resolvePortusGrant(receipt.Grant, overrideGrant)
	if err != nil {
		return err
	}
	issuerID, err := portusVerifyGrantWithPins(sg, pinnedIssuers, expected, approved, now)
	if err != nil {
		return err
	}
	out.IssuerID = issuerID
	out.LeaseGeneration = sg.LeaseGeneration
	out.FenceToken = sg.FenceToken
	out.AlreadyPublished = receipt.Result.AlreadyPublished
	out.ProtocolUsed = receipt.ProtocolUsed

	if destPath != "" {
		rep, destErr := portusVerifyDestinationReadOnly(ctx, destPath, destRoot, approved, expectedUID)
		out.Destination = &rep
		if destErr != nil {
			return destErr
		}
	}
	return nil
}

func portusValidateApproval(a *portus.Approval) (portus.Approval, error) {
	var sha string
	var sz int64
	if a != nil {
		sha = a.SHA256
		sz = a.Size
	}
	shaB, shaEmpty, shaValid, shaTooLong, shaLen := w5TextBounds(sha, 128)
	res, err := witnessw5.TryValidatePortusApproval(witnessw5.PortusApprovalReq{
		HasApproval:     a != nil,
		Sha256:          shaB,
		Sha256Empty:     shaEmpty,
		Sha256ValidUtf8: shaValid,
		Sha256TooLong:   shaTooLong,
		Sha256Len:       shaLen,
		Size:            sz,
	})
	if err != nil {
		return portus.Approval{}, fmt.Errorf("%w: %v", ErrPortusMissingApproval, err)
	}
	if !res.Ok {
		switch res.ReasonCode {
		case 50:
			return portus.Approval{}, ErrPortusMissingApproval
		case 51:
			return portus.Approval{}, fmt.Errorf("%w: invalid sha256 %q (want 64 lowercase hex)", ErrPortusMissingApproval, a.SHA256)
		case 52:
			return portus.Approval{}, fmt.Errorf("%w: negative size %d", ErrPortusMissingApproval, a.Size)
		default:
			return portus.Approval{}, fmt.Errorf("%w: size is 0 but sha256 %q does not match empty-file digest", ErrPortusMissingApproval, a.SHA256)
		}
	}
	return *a, nil
}

func portusBuildPinnedIssuers(single *nex.Public, list []nex.Public, expectedIssuerID string) (map[string]nex.Public, error) {
	wantID := strings.TrimSpace(expectedIssuerID)
	wantB, wantEmpty, wantValid, wantTooLong, wantLen := w5TextBounds(wantID, 128)
	preRes, preErr := witnessw5.TryValidatePortusIssuersPre(witnessw5.PortusIssuersReq{
		HasSingle:         single != nil,
		ListLen:           int64(len(list)),
		ExpectedId:        wantB,
		ExpectedIdEmpty:   wantEmpty,
		ExpectedIdValid:   wantValid,
		ExpectedIdTooLong: wantTooLong,
		ExpectedIdLen:     wantLen,
	})
	if preErr != nil {
		return nil, fmt.Errorf("%w: %v", ErrPortusMissingIssuer, preErr)
	}
	if !preRes.Ok {
		switch preRes.ReasonCode {
		case 54:
			return nil, fmt.Errorf("%w: specify only one of issuer_public or trusted_issuers", ErrPortusMissingIssuer)
		case 55:
			return nil, ErrPortusMissingIssuer
		default:
			return nil, fmt.Errorf("%w: expected_issuer_id must be lowercase 64-hex", ErrPortusMissingIssuer)
		}
	}
	var all []nex.Public
	if single != nil {
		all = []nex.Public{*single}
	} else {
		all = list
	}
	pinned := make(map[string]nex.Public, len(all))
	for i, pub := range all {
		if err := pub.Validate(); err != nil {
			return nil, fmt.Errorf("%w: issuer[%d] invalid public key: %v", ErrPortusMissingIssuer, i, err)
		}
		id := pub.ID()
		if wantID != "" && id != wantID {
			continue
		}
		pinned[id] = pub
	}
	if len(pinned) == 0 {
		return nil, fmt.Errorf("%w: no pinned issuer matches expected_issuer_id %q", ErrPortusMissingIssuer, wantID)
	}
	return pinned, nil
}

func portusNormalizeExpectedScope(in PortusExpectedScope, fallbackSwarm, fallbackTask string) (PortusExpectedScope, error) {
	peer := strings.TrimSpace(in.AudiencePeer)
	peerAlias := strings.TrimSpace(in.Peer)
	swarmID := firstNonEmpty(strings.TrimSpace(in.SwarmID), strings.TrimSpace(fallbackSwarm))
	taskName := firstNonEmpty(strings.TrimSpace(in.TaskName), strings.TrimSpace(fallbackTask))

	res, err := witnessw5.TryValidatePortusScopeNorm(witnessw5.PortusScopeNormReq{
		PeerEmpty:          peer == "",
		PeerAliasEmpty:     peerAlias == "",
		PeerConflict:       peer != "" && peerAlias != "" && peer != peerAlias,
		SwarmEmpty:         swarmID == "",
		TaskEmpty:          taskName == "",
		SlotEmpty:          in.Slot == "",
		SlotTrimmedEq:      strings.TrimSpace(in.Slot) == in.Slot,
		LeaseGeneration:    in.LeaseGeneration,
		MinLeaseGeneration: in.MinLeaseGeneration,
		FenceEmpty:         in.FenceToken == "",
		FenceTrimmedEq:     strings.TrimSpace(in.FenceToken) == in.FenceToken,
	})
	if err != nil {
		return PortusExpectedScope{}, fmt.Errorf("%w: %v", ErrPortusScopeMismatch, err)
	}
	if !res.Ok {
		switch res.ReasonCode {
		case 60:
			return PortusExpectedScope{}, fmt.Errorf("%w: conflicting audience_peer %q and peer %q", ErrPortusScopeMismatch, peer, peerAlias)
		case 61:
			return PortusExpectedScope{}, fmt.Errorf("%w: expected audience_peer is required", ErrPortusScopeMismatch)
		case 62:
			return PortusExpectedScope{}, fmt.Errorf("%w: expected swarm_id is required", ErrPortusScopeMismatch)
		case 63:
			return PortusExpectedScope{}, fmt.Errorf("%w: expected task_name is required", ErrPortusScopeMismatch)
		case 64:
			return PortusExpectedScope{}, fmt.Errorf("%w: expected slot has leading/trailing whitespace", ErrPortusScopeMismatch)
		case 65:
			return PortusExpectedScope{}, fmt.Errorf("%w: expected lease_generation or min_lease_generation (>= 1) is required", ErrPortusScopeMismatch)
		case 66:
			return PortusExpectedScope{}, fmt.Errorf("%w: expected lease_generation %d < min_lease_generation %d", grant.ErrLeaseEvicted, in.LeaseGeneration, in.MinLeaseGeneration)
		default:
			return PortusExpectedScope{}, fmt.Errorf("%w: expected fence_token is required", ErrPortusScopeMismatch)
		}
	}
	if peer == "" {
		peer = peerAlias
	}
	slot := in.Slot
	if slot == "" {
		slot = grant.DefaultSlot
	}
	return PortusExpectedScope{
		AudiencePeer:       peer,
		SwarmID:            swarmID,
		TaskName:           taskName,
		Slot:               slot,
		LeaseGeneration:    in.LeaseGeneration,
		MinLeaseGeneration: in.MinLeaseGeneration,
		FenceToken:         in.FenceToken,
		RevokedFences:      slices.Clone(in.RevokedFences),
	}, nil
}

func portusVerifyGrantWithPins(sg grant.SignedGrant, pinnedIssuers map[string]nex.Public, expected PortusExpectedScope, approved portus.Approval, now time.Time) (string, error) {
	issuerPub, ok := pinnedIssuers[sg.IssuerID]
	if !ok {
		return "", fmt.Errorf("%w: untrusted issuer %q", grant.ErrInvalidSignature, sg.IssuerID)
	}
	minGen := expected.MinLeaseGeneration
	if expected.LeaseGeneration > minGen {
		minGen = expected.LeaseGeneration
	}
	scope := grant.Scope{
		Peer:               expected.AudiencePeer,
		SwarmID:            expected.SwarmID,
		TaskName:           expected.TaskName,
		Slot:               expected.Slot,
		MinLeaseGeneration: minGen,
		FenceToken:         expected.FenceToken,
		SHA256:             approved.SHA256,
		MaxSize:            approved.Size,
	}
	if err := grant.VerifyForScope(sg, issuerPub, scope, now.UTC()); err != nil {
		return "", err
	}
	if expected.LeaseGeneration > 0 && sg.LeaseGeneration != expected.LeaseGeneration {
		return "", fmt.Errorf("%w: grant lease_generation %d != expected %d", ErrPortusScopeMismatch, sg.LeaseGeneration, expected.LeaseGeneration)
	}
	for _, revoked := range expected.RevokedFences {
		if revoked != "" && len(revoked) == len(sg.FenceToken) && subtle.ConstantTimeCompare([]byte(sg.FenceToken), []byte(revoked)) == 1 {
			return "", fmt.Errorf("%w: fence token revoked", grant.ErrLeaseEvicted)
		}
	}
	if !grant.DigestEqual(sg.SHA256, approved.SHA256) {
		return "", fmt.Errorf("%w: grant sha256 %s != approved %s", portus.ErrIntegrity, sg.SHA256, approved.SHA256)
	}
	if sg.Size != approved.Size {
		return "", fmt.Errorf("%w: grant size %d != approved %d", portus.ErrIntegrity, sg.Size, approved.Size)
	}
	return issuerPub.ID(), nil
}

func portusValidateReceipt(r PortusTransferReceipt, approved portus.Approval) error {
	schB, schEmpty, schValid, schTooLong, _ := w5TextBounds(r.Schema, 128)
	prB, prEmpty, prValid, prTooLong, _ := w5TextBounds(r.ProtocolUsed, 64)
	var resVal portus.Result
	if r.Result != nil {
		resVal = *r.Result
	}
	rshaB, rshaEmpty, rshaValid, rshaTooLong, rshaLen := w5TextBounds(resVal.SHA256, 128)
	senderSizeVal := int64(0)
	if r.SenderSize != nil {
		senderSizeVal = *r.SenderSize
	}
	res, err := witnessw5.TryValidatePortusReceipt(witnessw5.PortusReceiptReq{
		Schema:              schB,
		SchemaEmpty:         schEmpty,
		SchemaValid:         schValid,
		SchemaTooLong:       schTooLong,
		ProtocolUsed:        prB,
		ProtocolEmpty:       prEmpty,
		ProtocolValid:       prValid,
		ProtocolTooLong:     prTooLong,
		FallbackFromV2:      r.FallbackFromV2,
		HasResult:           r.Result != nil,
		ResumedBytes:        resVal.ResumedBytes,
		WrittenBytes:        resVal.WrittenBytes,
		AlreadyPublished:    resVal.AlreadyPublished,
		ResultSha256:        rshaB,
		ResultShaEmpty:      rshaEmpty,
		ResultShaValid:      rshaValid,
		ResultShaTooLong:    rshaTooLong,
		ResultShaLen:        rshaLen,
		ResultShaEqApproved: grant.DigestEqual(resVal.SHA256, approved.SHA256),
		ApprovedSize:        approved.Size,
		HasSenderSha:        r.SenderSHA256 != "",
		SenderShaHexOk:      grant.IsStrictLowerHex64(r.SenderSHA256),
		SenderShaEqApproved: grant.DigestEqual(r.SenderSHA256, approved.SHA256),
		HasSenderSize:       r.SenderSize != nil,
		SenderSize:          senderSizeVal,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPortusInvalidReceipt, err)
	}
	if !res.Ok {
		switch res.ReasonCode {
		case 70:
			return fmt.Errorf("%w: unsupported schema %q (want %q)", ErrPortusInvalidReceipt, r.Schema, PortusTransferReceiptSchema)
		case 71:
			return fmt.Errorf("%w: unsupported protocol_used %q", ErrPortusInvalidReceipt, r.ProtocolUsed)
		case 72:
			return fmt.Errorf("%w: fallback_from_v2 requires protocol_used %q", ErrPortusInvalidReceipt, "portus/v1-range")
		case 73:
			return fmt.Errorf("%w: missing transfer result", ErrPortusInvalidReceipt)
		case 74:
			return fmt.Errorf("%w: negative byte counts (resumed=%d written=%d)", ErrPortusInvalidReceipt, resVal.ResumedBytes, resVal.WrittenBytes)
		case 75:
			return fmt.Errorf("%w: unpublished transfer result (empty sha256)", ErrPortusInvalidReceipt)
		case 76:
			return fmt.Errorf("%w: invalid result sha256 %q", ErrPortusInvalidReceipt, resVal.SHA256)
		case 77:
			return fmt.Errorf("%w: result sha256 %s != approved %s", portus.ErrIntegrity, resVal.SHA256, approved.SHA256)
		case 78:
			return fmt.Errorf("%w: transferred bytes (%d+%d) exceed approved size %d", portus.ErrIntegrity, resVal.ResumedBytes, resVal.WrittenBytes, approved.Size)
		case 79:
			return fmt.Errorf("%w: already_published byte counts (%d+%d) inconsistent with approved size %d", ErrPortusInvalidReceipt, resVal.ResumedBytes, resVal.WrittenBytes, approved.Size)
		case 80:
			return fmt.Errorf("%w: incomplete transfer byte counts (%d+%d != %d)", ErrPortusInvalidReceipt, resVal.ResumedBytes, resVal.WrittenBytes, approved.Size)
		case 81:
			return fmt.Errorf("%w: sender_sha256 does not match independent approval", portus.ErrIntegrity)
		default:
			return fmt.Errorf("%w: sender_size %d != approved size %d", portus.ErrIntegrity, senderSizeVal, approved.Size)
		}
	}
	return nil
}

func resolvePortusGrant(fromReceipt, fromPayload *grant.SignedGrant) (grant.SignedGrant, error) {
	switch {
	case fromReceipt != nil && fromPayload != nil:
		if !portusSignedGrantsEqual(*fromReceipt, *fromPayload) {
			return grant.SignedGrant{}, fmt.Errorf("%w: receipt grant differs from payload grant", ErrPortusInvalidReceipt)
		}
		return fromReceipt.Clone(), nil
	case fromReceipt != nil:
		return fromReceipt.Clone(), nil
	case fromPayload != nil:
		return fromPayload.Clone(), nil
	default:
		return grant.SignedGrant{}, fmt.Errorf("%w: signed grant is required", grant.ErrInvalidGrant)
	}
}

func portusSignedGrantsEqual(a, b grant.SignedGrant) bool {
	return a.Peer == b.Peer &&
		a.SwarmID == b.SwarmID &&
		a.TaskName == b.TaskName &&
		a.Slot == b.Slot &&
		a.LeaseGeneration == b.LeaseGeneration &&
		len(a.FenceToken) == len(b.FenceToken) &&
		subtle.ConstantTimeCompare([]byte(a.FenceToken), []byte(b.FenceToken)) == 1 &&
		grant.DigestEqual(a.SHA256, b.SHA256) &&
		a.Size == b.Size &&
		a.ExpiresAt.UTC().UnixNano() == b.ExpiresAt.UTC().UnixNano() &&
		a.IssuerID == b.IssuerID &&
		len(a.Signature) == len(b.Signature) &&
		subtle.ConstantTimeCompare(a.Signature, b.Signature) == 1
}

func loadPortusReceipt(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName string, payload PortusWitnessPayload) (PortusTransferReceipt, string, int, error) {
	hasInline := payload.Receipt != nil
	hasB64 := strings.TrimSpace(payload.ReceiptBase64) != ""
	if hasInline && hasB64 {
		return PortusTransferReceipt{}, "", 0, fmt.Errorf("%w: specify only one of receipt or receipt_base64", ErrPortusInvalidReceipt)
	}
	if hasInline {
		raw, err := json.Marshal(payload.Receipt)
		if err != nil {
			return PortusTransferReceipt{}, "", 0, fmt.Errorf("%w: marshal inline receipt: %v", ErrPortusInvalidReceipt, err)
		}
		return *payload.Receipt, sha256Hex(raw), 0, nil
	}
	if hasB64 {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payload.ReceiptBase64))
		if err != nil {
			return PortusTransferReceipt{}, "", 0, fmt.Errorf("%w: invalid receipt_base64: %v", ErrPortusInvalidReceipt, err)
		}
		if len(decoded) == 0 {
			return PortusTransferReceipt{}, "", 0, fmt.Errorf("%w: empty receipt_base64", ErrPortusInvalidReceipt)
		}
		var receipt PortusTransferReceipt
		if err := portusDecodeStrict(decoded, &receipt); err != nil {
			return PortusTransferReceipt{}, "", 0, fmt.Errorf("%w: decode receipt_base64: %v", ErrPortusInvalidReceipt, err)
		}
		return receipt, sha256Hex(decoded), 0, nil
	}
	if client != nil && taskName != "" {
		slot := firstNonEmpty(payload.ReceiptSlot, grant.DefaultSlot)
		raw, calls, err := readVerifiedMCPArtifact(ctx, client, swarmID, taskName, slot)
		if err != nil {
			return PortusTransferReceipt{}, "", calls, err
		}
		var receipt PortusTransferReceipt
		if err := portusDecodeStrict(raw, &receipt); err != nil {
			return PortusTransferReceipt{}, "", calls, fmt.Errorf("%w: decode artifact receipt: %v", ErrPortusInvalidReceipt, err)
		}
		return receipt, sha256Hex(raw), calls, nil
	}
	return PortusTransferReceipt{}, "", 0, fmt.Errorf("%w: missing transfer receipt", ErrPortusInvalidReceipt)
}

// portusVerifyDestinationReadOnly performs a strictly read-only audit of the
// published destination inside a symlink-free os.Root without mutating disk.
func portusVerifyDestinationReadOnly(ctx context.Context, destPath, destRoot string, approved portus.Approval, expectedUID int) (PortusDestinationReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rep := PortusDestinationReport{Checked: true, Path: destPath}
	fail := func(err error) (PortusDestinationReport, error) {
		rep.Verified = false
		rep.Error = err.Error()
		return rep, err
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}

	target, err := portusResolveDestPath(destPath, destRoot)
	if err != nil {
		return fail(err)
	}
	rep.Path = target

	dir := filepath.Dir(target)
	name := filepath.Base(target)

	root, err := portusOpenDirReadOnly(dir)
	if err != nil {
		return fail(err)
	}
	defer root.Close()

	part := grant.PartialFilename(name, approved)

	entry, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		orphans := portusCountOrphanedPartials(root, part)
		rep.OrphanedPartials = orphans
		dRes, dErr := witnessw5.TryEvaluatePortusDestPolicy(witnessw5.PortusDestAuditReq{HasTarget: false, OrphanedPartials: int64(orphans)})
		if dErr != nil {
			return fail(dErr)
		}
		if dRes.ReasonCode == 90 {
			return fail(fmt.Errorf("%w: found %d orphaned .portus-*.part file(s) for absent target %q", ErrPortusOrphanedPartial, orphans, name))
		}
		return fail(fmt.Errorf("%w: destination %q does not exist", ErrPortusDestination, name))
	}
	if err != nil {
		return fail(fmt.Errorf("%w: lstat destination %q: %v", ErrPortusDestination, name, err))
	}
	isSymlink := entry.Mode()&os.ModeSymlink != 0
	isReg := entry.Mode().IsRegular()
	if preRes, preErr := witnessw5.TryEvaluatePortusDestPolicy(witnessw5.PortusDestAuditReq{
		HasTarget: true, IsSymlink: isSymlink, IsRegular: isReg, SameFile: true,
		UidKnown: true, UidMatch: true, Nlink: 1, FileSize: approved.Size, ApprovedSize: approved.Size, DigestMatch: true,
	}); preErr != nil {
		return fail(preErr)
	} else if !preRes.Ok {
		if preRes.ReasonCode == 92 {
			return fail(fmt.Errorf("%w: destination %q is a symlink", ErrPortusDestination, name))
		}
		return fail(fmt.Errorf("%w: destination %q is not a regular file (mode=%s)", ErrPortusDestination, name, entry.Mode().Type()))
	}

	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fail(fmt.Errorf("%w: open destination %q without following symlinks: %v", ErrPortusDestination, name, err))
	}
	defer f.Close()

	fInfo, err := f.Stat()
	if err != nil {
		return fail(fmt.Errorf("%w: stat open destination %q: %v", ErrPortusDestination, name, err))
	}
	lInfo, err := root.Lstat(name)
	sameFile := err == nil && os.SameFile(entry, fInfo) && os.SameFile(fInfo, lInfo) && fInfo.Mode().IsRegular() && lInfo.Mode().IsRegular()
	uid, nlink, ok := portusStatMeta(fInfo)
	if ok {
		rep.UID = uid
		rep.Nlink = nlink
		rep.Size = fInfo.Size()
	}
	partLinked := false
	if ok && nlink == 2 {
		if pEntry, pErr := root.Lstat(part); pErr == nil && pEntry.Mode().IsRegular() && os.SameFile(fInfo, pEntry) {
			partLinked = true
		}
	}
	orphanFlag := int64(0)
	if partLinked {
		orphanFlag = 1
	}
	metaRes, metaErr := witnessw5.TryEvaluatePortusDestPolicy(witnessw5.PortusDestAuditReq{
		HasTarget: true, IsSymlink: false, IsRegular: true, SameFile: sameFile,
		UidKnown: ok, UidMatch: ok && uid == expectedUID, Nlink: nlink, OrphanedPartials: orphanFlag,
		FileSize: fInfo.Size(), ApprovedSize: approved.Size, DigestMatch: true,
	})
	if metaErr != nil {
		return fail(metaErr)
	}
	if !metaRes.Ok {
		switch metaRes.ReasonCode {
		case 94:
			return fail(fmt.Errorf("%w: destination %q failed regular/SameFile identity check", ErrPortusDestination, name))
		case 95:
			return fail(fmt.Errorf("%w: unable to read POSIX ownership/link metadata for %q", ErrPortusDestination, name))
		case 96:
			return fail(fmt.Errorf("%w: destination %q owner uid %d != expected %d", ErrPortusDestination, name, uid, expectedUID))
		case 97:
			return fail(fmt.Errorf("%w: %q is still hard-linked to %q (run Portus recovery before verification)", ErrPortusUnfinalizedLink, name, part))
		case 98:
			return fail(fmt.Errorf("%w: destination %q unexpected hard link count nlink=%d (want 1)", ErrPortusDestination, name, nlink))
		default:
			return fail(fmt.Errorf("%w: destination %q size %d != approved %d", portus.ErrIntegrity, name, fInfo.Size(), approved.Size))
		}
	}

	hasher := sha256.New()
	buf := make([]byte, portusReadBufferBytes)
	for pos := int64(0); pos < approved.Size; {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		block := buf[:min(int64(len(buf)), approved.Size-pos)]
		n, readErr := f.ReadAt(block, pos)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return fail(fmt.Errorf("%w: read destination %q: %v", ErrPortusDestination, name, readErr))
		}
		if n != len(block) {
			return fail(fmt.Errorf("%w: destination %q truncated during verification", portus.ErrIntegrity, name))
		}
		hasher.Write(block)
		pos += int64(n)
	}
	var extra [1]byte
	if n, rErr := f.ReadAt(extra[:], approved.Size); n > 0 || (rErr != nil && !errors.Is(rErr, io.EOF)) {
		return fail(fmt.Errorf("%w: destination %q grew during verification", portus.ErrIntegrity, name))
	}

	postInfo, err := f.Stat()
	if err != nil {
		return fail(fmt.Errorf("%w: post-read stat %q: %v", ErrPortusDestination, name, err))
	}
	postEntry, err := root.Lstat(name)
	if err != nil || !os.SameFile(fInfo, postInfo) || !os.SameFile(postInfo, postEntry) ||
		!postInfo.Mode().IsRegular() || postInfo.Size() != approved.Size {
		return fail(fmt.Errorf("%w: destination %q changed during verification", ErrPortusDestination, name))
	}
	postUID, postNlink, ok := portusStatMeta(postInfo)
	if !ok || postUID != expectedUID || postNlink != 1 {
		return fail(fmt.Errorf("%w: destination %q metadata changed during verification (uid=%d nlink=%d)", ErrPortusDestination, name, postUID, postNlink))
	}

	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	rep.SHA256 = gotSHA
	_, pErr := root.Lstat(part)
	stalePart := int64(0)
	if pErr == nil {
		stalePart = 1
	}
	finRes, finErr := witnessw5.TryEvaluatePortusDestPolicy(witnessw5.PortusDestAuditReq{
		HasTarget: true, IsSymlink: false, IsRegular: true, SameFile: true,
		UidKnown: true, UidMatch: true, Nlink: postNlink, OrphanedPartials: stalePart,
		FileSize: postInfo.Size(), ApprovedSize: approved.Size,
		DigestMatch: grant.DigestEqual(gotSHA, approved.SHA256),
	})
	if finErr != nil {
		return fail(finErr)
	}
	if !finRes.Ok {
		return fail(fmt.Errorf("%w: destination %q sha256 mismatch: got %s want %s", portus.ErrIntegrity, name, gotSHA, approved.SHA256))
	}
	rep.StalePartialPresent = finRes.BoolVal
	rep.Verified = true
	return rep, nil
}

func portusResolveDestPath(destPath, rootDir string) (string, error) {
	if err := grant.ValidateDestFilePath(destPath); err != nil {
		return "", fmt.Errorf("%w: %v", ErrPortusDestination, err)
	}
	rootDir = strings.TrimSpace(rootDir)
	if rootDir == "" {
		if !filepath.IsAbs(destPath) && !filepath.IsLocal(destPath) {
			return "", fmt.Errorf("%w: destination path %q must be absolute or local", ErrPortusDestination, destPath)
		}
		abs, err := filepath.Abs(destPath)
		if err != nil {
			return "", fmt.Errorf("%w: resolve destination path: %v", ErrPortusDestination, err)
		}
		return grant.CanonicalizeDarwinAlias(filepath.Clean(abs)), nil
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return "", fmt.Errorf("%w: invalid destination root: %v", ErrPortusDestination, err)
	}
	canonRoot := grant.CanonicalizeDarwinAlias(filepath.Clean(absRoot))
	realRoot, err := filepath.EvalSymlinks(canonRoot)
	if err != nil {
		return "", fmt.Errorf("%w: resolve destination root: %v", ErrPortusDestination, err)
	}
	if realRoot != canonRoot {
		return "", fmt.Errorf("%w: symlink in destination root %q", ErrPortusDestination, rootDir)
	}
	var target string
	if filepath.IsAbs(destPath) {
		target = grant.CanonicalizeDarwinAlias(filepath.Clean(destPath))
	} else {
		target = filepath.Clean(filepath.Join(canonRoot, destPath))
	}
	if escapesRoot(canonRoot, target) {
		return "", fmt.Errorf("%w: destination path %q escapes root %q", ErrPortusDestination, destPath, canonRoot)
	}
	return target, nil
}

func portusOpenDirReadOnly(dir string) (*os.Root, error) {
	canonDir := grant.CanonicalizeDarwinAlias(filepath.Clean(dir))
	lstatInfo, err := os.Lstat(canonDir)
	if err != nil {
		return nil, fmt.Errorf("%w: destination directory %q unavailable: %v", ErrPortusDestination, canonDir, err)
	}
	if lstatInfo.Mode()&os.ModeSymlink != 0 || !lstatInfo.IsDir() {
		return nil, fmt.Errorf("%w: destination directory %q must be a non-symlink directory", ErrPortusDestination, canonDir)
	}
	realDir, err := filepath.EvalSymlinks(canonDir)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve destination directory %q: %v", ErrPortusDestination, canonDir, err)
	}
	if realDir != canonDir {
		return nil, fmt.Errorf("%w: symlink in destination directory %q", ErrPortusDestination, canonDir)
	}
	root, err := os.OpenRoot(realDir)
	if err != nil {
		return nil, fmt.Errorf("%w: open destination root %q: %v", ErrPortusDestination, realDir, err)
	}
	dotInfo, err := root.Lstat(".")
	if err != nil || !dotInfo.IsDir() || !os.SameFile(lstatInfo, dotInfo) {
		_ = root.Close()
		return nil, fmt.Errorf("%w: destination directory %q changed during open", ErrPortusDestination, realDir)
	}
	return root, nil
}

func portusCountOrphanedPartials(root *os.Root, expectedPart string) int {
	count := 0
	seenExpected := false
	if _, err := root.Lstat(expectedPart); err == nil {
		count++
		seenExpected = true
	}
	dirFile, err := root.Open(".")
	if err != nil {
		return count
	}
	defer dirFile.Close()
	entries, _ := dirFile.ReadDir(portusMaxDirScanEntries)
	for _, de := range entries {
		name := de.Name()
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, ".portus-") && strings.HasSuffix(lower, ".part") {
			if seenExpected && name == expectedPart {
				continue
			}
			count++
		}
	}
	return count
}

func portusStatMeta(info os.FileInfo) (uid int, nlink uint64, ok bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, 0, false
	}
	return int(st.Uid), uint64(st.Nlink), true
}

func portusDecodeStrict(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := validateJSONValue(dec, tok, 0, true, false); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func formatPortusAssessment(action, taskName string, out PortusVerifyResult, note string) string {
	var b strings.Builder
	verdict := "APPROVE"
	if out.Dissent {
		verdict = "DISSENT"
	}
	fmt.Fprintf(&b, "%s (%s/%s) for %s:", verdict, portusAgentName, action, firstNonEmpty(taskName, "target"))
	if out.Dissent {
		fmt.Fprintf(&b, " verification failed: %s", out.Error)
	} else {
		fmt.Fprintf(&b, " verified sha256=%s size=%d", out.ApprovedSHA256, out.ApprovedSize)
		if out.IssuerID != "" {
			fmt.Fprintf(&b, " issuer=%s peer=%s gen=%d slot=%s", out.IssuerID, out.AudiencePeer, out.LeaseGeneration, out.Slot)
		}
		if out.AlreadyPublished {
			b.WriteString(" already_published=true")
		}
		if out.Destination != nil && out.Destination.Verified {
			fmt.Fprintf(&b, " dest_verified=true(nlink=%d)", out.Destination.Nlink)
		}
		b.WriteByte('.')
	}
	if n := strings.TrimSpace(note); n != "" {
		b.WriteString(" " + n)
	}
	return truncateString(b.String(), 4000)
}

func formatPortusGateAssessment(taskName string, passed, total int, results []GateCheckResult, note string) string {
	var b strings.Builder
	verdict := "APPROVE"
	if slices.ContainsFunc(results, func(r GateCheckResult) bool { return r.Required && !r.Passed }) {
		verdict = "DISSENT"
	}
	fmt.Fprintf(&b, "%s (%s): %d/%d checks passed for %s.", verdict, portusAgentName, passed, total, firstNonEmpty(taskName, "target"))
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
