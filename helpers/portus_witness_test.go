package helpers

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	grant "github.com/WillBeebe/nectere-extensions/internal/portusgrant"
	"github.com/WillBeebe/nectere/sdk/exthelper"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/portus"
)

type portusTestFixture struct {
	issuerID  nex.Identity
	issuerPub nex.Public
	otherPub  nex.Public
	now       time.Time
	data      []byte
	approval  portus.Approval
	scope     PortusExpectedScope
	signed    grant.SignedGrant
	receipt   PortusTransferReceipt
	destDir   string
	destPath  string
}

func makePortusTestFixture(t *testing.T, data []byte) portusTestFixture {
	t.Helper()
	issuerID, err := nex.NewIdentity()
	check(t, err == nil, "nex.NewIdentity(issuer): %v", err)
	issuerPub, err := issuerID.Public()
	check(t, err == nil, "issuer.Public: %v", err)

	otherID, err := nex.NewIdentity()
	check(t, err == nil, "nex.NewIdentity(other): %v", err)
	otherPub, err := otherID.Public()
	check(t, err == nil, "other.Public: %v", err)

	now := time.Date(2026, 12, 18, 20, 0, 0, 0, time.UTC)
	sum := sha256.Sum256(data)
	approval := portus.Approval{
		SHA256: hex.EncodeToString(sum[:]),
		Size:   int64(len(data)),
	}
	scope := PortusExpectedScope{
		AudiencePeer:    "peer-worker-alpha",
		SwarmID:         "swm-portus-test",
		TaskName:        "deliver_artifact",
		Slot:            "output",
		LeaseGeneration: 2,
		FenceToken:      "fence-gen2-abc",
	}
	g := grant.Grant{
		Peer:            scope.AudiencePeer,
		SwarmID:         scope.SwarmID,
		TaskName:        scope.TaskName,
		Slot:            scope.Slot,
		LeaseGeneration: scope.LeaseGeneration,
		FenceToken:      scope.FenceToken,
		SHA256:          approval.SHA256,
		Size:            approval.Size,
		ExpiresAt:       now.Add(15 * time.Minute),
	}
	sg, err := grant.Sign(issuerID, g)
	check(t, err == nil, "grant.Sign: %v", err)

	destDir := t.TempDir()
	destPath := filepath.Join(destDir, "artifact.bin")
	res, err := portus.Transfer(context.Background(), bytes.NewReader(data), destPath, approval, portus.Options{})
	check(t, err == nil, "portus.Transfer: %v", err)

	receipt := PortusTransferReceipt{
		Schema:       PortusTransferReceiptSchema,
		Grant:        &sg,
		Result:       &res,
		ProtocolUsed: "portus/v2-binary",
	}

	return portusTestFixture{
		issuerID:  issuerID,
		issuerPub: issuerPub,
		otherPub:  otherPub,
		now:       now,
		data:      data,
		approval:  approval,
		scope:     scope,
		signed:    sg,
		receipt:   receipt,
		destDir:   destDir,
		destPath:  destPath,
	}
}

type portusNeverReadAt func([]byte, int64) (int, error)

func (f portusNeverReadAt) ReadAt(p []byte, off int64) (int, error) { return f(p, off) }

func portusArtifactResp(raw []byte, digestOverride string, truncated bool) *exthelper.MCPCallResult {
	d := digestOverride
	if d == "" {
		d = sha256Hex(raw)
	}
	return &exthelper.MCPCallResult{
		Content: []exthelper.MCPContentBlock{{Type: "text", Text: string(raw)}},
		StructuredContent: map[string]any{
			"content":   string(raw),
			"digest":    d,
			"truncated": truncated,
		},
	}
}

func TestPortusWitness_ValidTransferGrantAndApproval(t *testing.T) {
	fx := makePortusTestFixture(t, bytes.Repeat([]byte("portus-verified-payload\n"), 2048))
	eng := NewPortusWitnessEngine()
	check(t, eng.Name() == "portus-transfer-witness", "engine name = %q", eng.Name())
	check(t, len(eng.Capabilities()) >= 4, "capabilities = %v", eng.Capabilities())

	// 1. Direct exported helpers succeed with explicit clock, pinned issuer, independent approval, and destination.
	issuerID, err := VerifyPortusGrant(fx.signed, []nex.Public{fx.issuerPub}, fx.issuerPub.ID(), fx.scope, &fx.approval, fx.now)
	check(t, err == nil && issuerID == fx.issuerPub.ID(), "VerifyPortusGrant: id=%q err=%v", issuerID, err)

	directRes, err := VerifyPortusTransfer(context.Background(), fx.receipt, []nex.Public{fx.issuerPub}, fx.issuerPub.ID(), fx.scope, &fx.approval, fx.now, fx.destPath, fx.destDir)
	check(t, err == nil && directRes.Passed && !directRes.Dissent && directRes.Destination != nil && directRes.Destination.Verified && directRes.Destination.Nlink == 1, "VerifyPortusTransfer: res=%+v err=%v", directRes, err)

	destRep, err := VerifyPortusDestination(context.Background(), fx.destPath, fx.destDir, &fx.approval)
	check(t, err == nil && destRep.Verified && destRep.SHA256 == fx.approval.SHA256 && destRep.Size == fx.approval.Size && destRep.Nlink == 1, "VerifyPortusDestination: rep=%+v err=%v", destRep, err)

	// 2. Engine HandleTurn supports inline receipt, base64 receipt, trusted_issuers pinset, and 1ns-before-expiry clock.
	submitFalse := false
	receiptRaw := mustJSON(t, fx.receipt)
	for _, tc := range []struct {
		name    string
		payload PortusWitnessPayload
	}{
		{
			name: "inline_receipt_with_destination",
			payload: PortusWitnessPayload{
				Action:          "verify_transfer",
				NowUTC:          fx.signed.ExpiresAt.Add(-time.Nanosecond).UTC().Format(time.RFC3339Nano),
				IssuerPublic:    &fx.issuerPub,
				Approval:        &fx.approval,
				Expected:        &fx.scope,
				Receipt:         &fx.receipt,
				DestinationPath: fx.destPath,
				DestinationRoot: fx.destDir,
				SubmitReview:    &submitFalse,
			},
		},
		{
			name: "base64_receipt_with_trusted_issuers_and_receipt_sha",
			payload: PortusWitnessPayload{
				Action:                "verify_transfer",
				NowUTC:                fx.now.Format(time.RFC3339Nano),
				TrustedIssuers:        []nex.Public{fx.otherPub, fx.issuerPub},
				ExpectedIssuerID:      fx.issuerPub.ID(),
				Approval:              &fx.approval,
				Expected:              &fx.scope,
				ReceiptBase64:         base64.StdEncoding.EncodeToString(receiptRaw),
				ExpectedReceiptSHA256: sha256Hex(receiptRaw),
				DestinationPath:       "artifact.bin",
				DestinationRoot:       fx.destDir,
				SubmitReview:          &submitFalse,
			},
		},
		{
			name: "verify_grant_only",
			payload: PortusWitnessPayload{
				Action:       "verify_grant",
				NowUTC:       fx.now.Format(time.RFC3339Nano),
				IssuerPublic: &fx.issuerPub,
				Approval:     &fx.approval,
				Expected:     &fx.scope,
				Grant:        &fx.signed,
				SubmitReview: &submitFalse,
			},
		},
		{
			name: "verify_destination_only",
			payload: PortusWitnessPayload{
				Action:          "verify_destination",
				Approval:        &fx.approval,
				DestinationPath: "artifact.bin",
				DestinationRoot: fx.destDir,
				SubmitReview:    &submitFalse,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
				Payload: mustJSON(t, tc.payload),
			})
			res := resp.Data.(PortusVerifyResult)
			check(t, resp.Action == tc.payload.Action && res.Passed && !res.Dissent, "%s: resp=%+v res=%+v", tc.name, resp, res)
		})
	}

	// 3. Fallback v1-range receipt with resumed bytes and 0-byte approved artifact both pass.
	t.Run("resumed_v1_fallback_and_zero_byte_artifact", func(t *testing.T) {
		resumedReceipt := fx.receipt
		resCopy := *fx.receipt.Result
		resCopy.ResumedBytes = 1024
		resCopy.WrittenBytes = fx.approval.Size - 1024
		resumedReceipt.Result = &resCopy
		resumedReceipt.ProtocolUsed = "portus/v1-range"
		resumedReceipt.FallbackFromV2 = true
		resp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, PortusWitnessPayload{
				Action:       "verify_transfer",
				NowUTC:       fx.now.Format(time.RFC3339Nano),
				IssuerPublic: &fx.issuerPub,
				Approval:     &fx.approval,
				Expected:     &fx.scope,
				Receipt:      &resumedReceipt,
				SubmitReview: &submitFalse,
			}),
		})
		res := resp.Data.(PortusVerifyResult)
		check(t, res.Passed && res.ProtocolUsed == "portus/v1-range", "fallback receipt: %+v", res)

		emptyFx := makePortusTestFixture(t, nil)
		emptyResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, PortusWitnessPayload{
				Action:          "verify_transfer",
				NowUTC:          emptyFx.now.Format(time.RFC3339Nano),
				IssuerPublic:    &emptyFx.issuerPub,
				Approval:        &emptyFx.approval,
				Expected:        &emptyFx.scope,
				Receipt:         &emptyFx.receipt,
				DestinationPath: emptyFx.destPath,
				DestinationRoot: emptyFx.destDir,
				SubmitReview:    &submitFalse,
			}),
		})
		emptyRes := emptyResp.Data.(PortusVerifyResult)
		check(t, emptyRes.Passed && emptyRes.ApprovedSize == 0 && emptyRes.Destination != nil && emptyRes.Destination.Verified, "empty artifact: %+v", emptyRes)

		// Cross-swarm/cross-task audit (explicit expected scope overrides ambient review swarm/task)
		// and fallback scope (omitted expected.swarm_id/task_name inherits from TurnRequest/ExecAuth).
		crossResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{SwarmID: "swm-auditor"}, exthelper.TurnRequest{
			TaskName: "audit_transfer_task",
			Payload: mustJSON(t, PortusWitnessPayload{
				Action:       "verify_transfer",
				NowUTC:       fx.now.Format(time.RFC3339Nano),
				IssuerPublic: &fx.issuerPub,
				Approval:     &fx.approval,
				Expected:     &fx.scope,
				Receipt:      &fx.receipt,
				SubmitReview: &submitFalse,
			}),
		})
		crossRes := crossResp.Data.(PortusVerifyResult)
		check(t, crossRes.Passed && crossRes.SwarmID == "swm-auditor" && crossRes.TaskName == "audit_transfer_task", "cross-task audit: %+v", crossRes)

		fallbackScope := fx.scope
		fallbackScope.SwarmID = ""
		fallbackScope.TaskName = ""
		fbResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{SwarmID: fx.scope.SwarmID}, exthelper.TurnRequest{
			TaskName: fx.scope.TaskName,
			Payload: mustJSON(t, PortusWitnessPayload{
				Action:       "verify_grant",
				NowUTC:       fx.now.Format(time.RFC3339Nano),
				IssuerPublic: &fx.issuerPub,
				Approval:     &fx.approval,
				Expected:     &fallbackScope,
				Grant:        &fx.signed,
				SubmitReview: &submitFalse,
			}),
		})
		check(t, fbResp.Data.(PortusVerifyResult).Passed, "fallback scope grant verify: %+v", fbResp)
	})
}

func TestPortusWitness_FailClosedGrantScopeAndApprovalFixtures(t *testing.T) {
	fx := makePortusTestFixture(t, []byte("authoritative-portus-artifact"))
	eng := NewPortusWitnessEngine()
	submitFalse := false

	basePayload := func() PortusWitnessPayload {
		ap := fx.approval
		sc := fx.scope
		pub := fx.issuerPub
		sg := fx.signed.Clone()
		res := *fx.receipt.Result
		rcpt := PortusTransferReceipt{
			Schema:       PortusTransferReceiptSchema,
			Grant:        &sg,
			Result:       &res,
			ProtocolUsed: "portus/v2-binary",
		}
		return PortusWitnessPayload{
			Action:       "verify_transfer",
			NowUTC:       fx.now.Format(time.RFC3339Nano),
			IssuerPublic: &pub,
			Approval:     &ap,
			Expected:     &sc,
			Receipt:      &rcpt,
			SubmitReview: &submitFalse,
		}
	}

	// Refuse sender-only digest lacking an independent Approval{SHA256,Size} pin.
	t.Run("refuse_sender_only_digest_without_independent_approval", func(t *testing.T) {
		p := basePayload()
		p.Approval = nil
		sz := fx.approval.Size
		p.Receipt.SenderSHA256 = fx.approval.SHA256
		p.Receipt.SenderSize = &sz
		resp, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{Payload: mustJSON(t, p)})
		check(t, errors.Is(err, ErrPortusMissingApproval) && resp.Action == "fail_closed", "missing approval: resp=%+v err=%v", resp, err)

		// Omitted size (defaults to 0) on a non-empty file digest also fails closed.
		p2 := basePayload()
		p2.Approval = &portus.Approval{SHA256: fx.approval.SHA256, Size: 0}
		resp2, err2 := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{Payload: mustJSON(t, p2)})
		check(t, errors.Is(err2, ErrPortusMissingApproval) && resp2.Action == "fail_closed", "zero-size non-empty digest: resp=%+v err=%v", resp2, err2)
	})

	// Zero explicit clock in pure verifiers fails closed.
	t.Run("zero_clock_fails_closed", func(t *testing.T) {
		_, err := VerifyPortusGrant(fx.signed, []nex.Public{fx.issuerPub}, "", fx.scope, &fx.approval, time.Time{})
		check(t, errors.Is(err, ErrPortusMissingClock), "VerifyPortusGrant zero clock err=%v", err)
		_, err = VerifyPortusTransfer(context.Background(), fx.receipt, []nex.Public{fx.issuerPub}, "", fx.scope, &fx.approval, time.Time{}, "", "")
		check(t, errors.Is(err, ErrPortusMissingClock), "VerifyPortusTransfer zero clock err=%v", err)
	})

	// Negative matrix covering issuer pin, expiry, eviction, scope, grant tampering, and receipt invariants.
	negCases := []struct {
		name    string
		mutate  func(*PortusWitnessPayload)
		wantErr error
	}{
		{"missing_issuer_pin", func(p *PortusWitnessPayload) { p.IssuerPublic = nil }, ErrPortusMissingIssuer},
		{"wrong_issuer_pin", func(p *PortusWitnessPayload) { pub := fx.otherPub; p.IssuerPublic = &pub }, grant.ErrInvalidSignature},
		{"both_issuer_fields", func(p *PortusWitnessPayload) { p.TrustedIssuers = []nex.Public{fx.issuerPub} }, ErrPortusMissingIssuer},
		{"invalid_issuer_key", func(p *PortusWitnessPayload) { p.IssuerPublic = &nex.Public{} }, ErrPortusMissingIssuer},
		{"invalid_now_utc", func(p *PortusWitnessPayload) { p.NowUTC = "not-a-time" }, ErrPortusMissingClock},
		{"expired_at_boundary", func(p *PortusWitnessPayload) { p.NowUTC = fx.signed.ExpiresAt.UTC().Format(time.RFC3339Nano) }, grant.ErrExpired},
		{"expired_after_boundary", func(p *PortusWitnessPayload) {
			p.NowUTC = fx.signed.ExpiresAt.Add(time.Second).UTC().Format(time.RFC3339Nano)
		}, grant.ErrExpired},
		{"evicted_lease_generation", func(p *PortusWitnessPayload) { p.Expected.LeaseGeneration = 3 }, grant.ErrLeaseEvicted},
		{"evicted_min_lease_generation", func(p *PortusWitnessPayload) { p.Expected.LeaseGeneration = 0; p.Expected.MinLeaseGeneration = 3 }, grant.ErrLeaseEvicted},
		{"higher_than_expected_lease_generation", func(p *PortusWitnessPayload) { p.Expected.LeaseGeneration = 1 }, ErrPortusScopeMismatch},
		{"missing_lease_generation", func(p *PortusWitnessPayload) { p.Expected.LeaseGeneration = 0; p.Expected.MinLeaseGeneration = 0 }, ErrPortusScopeMismatch},
		{"revoked_fence_token", func(p *PortusWitnessPayload) { p.Expected.RevokedFences = []string{fx.scope.FenceToken} }, grant.ErrLeaseEvicted},
		{"wrong_audience_peer", func(p *PortusWitnessPayload) { p.Expected.AudiencePeer = "peer-other" }, grant.ErrUnauthorized},
		{"missing_audience_peer", func(p *PortusWitnessPayload) { p.Expected.AudiencePeer = "" }, ErrPortusScopeMismatch},
		{"wrong_swarm_id", func(p *PortusWitnessPayload) { p.Expected.SwarmID = "swm-other" }, grant.ErrUnauthorized},
		{"wrong_task_name", func(p *PortusWitnessPayload) { p.Expected.TaskName = "other_task" }, grant.ErrUnauthorized},
		{"wrong_slot", func(p *PortusWitnessPayload) { p.Expected.Slot = "weights" }, grant.ErrUnauthorized},
		{"wrong_fence_token", func(p *PortusWitnessPayload) { p.Expected.FenceToken = "fence-other" }, grant.ErrUnauthorized},
		{"missing_fence_token", func(p *PortusWitnessPayload) { p.Expected.FenceToken = "" }, ErrPortusScopeMismatch},
		{"tampered_grant_signature", func(p *PortusWitnessPayload) { p.Receipt.Grant.Signature[0] ^= 0x80 }, grant.ErrInvalidSignature},
		{"tampered_grant_peer", func(p *PortusWitnessPayload) { p.Receipt.Grant.Peer = "peer-evil" }, grant.ErrInvalidSignature},
		{"tampered_grant_sha256", func(p *PortusWitnessPayload) { p.Receipt.Grant.SHA256 = strings.Repeat("a", 64) }, grant.ErrInvalidSignature},
		{"unsigned_grant", func(p *PortusWitnessPayload) { p.Receipt.Grant.Signature = nil }, grant.ErrInvalidSignature},
		{"missing_grant", func(p *PortusWitnessPayload) { p.Receipt.Grant = nil }, grant.ErrInvalidGrant},
		{"conflicting_receipt_and_payload_grant", func(p *PortusWitnessPayload) {
			otherG := fx.signed.Clone()
			otherG.Signature[1] ^= 0x01
			p.Grant = &otherG
		}, ErrPortusInvalidReceipt},
		{"grant_digest_mismatch_with_independent_approval", func(p *PortusWitnessPayload) {
			otherBytes := []byte("different-approved-content-same-len")
			sum := sha256.Sum256(otherBytes)
			p.Approval = &portus.Approval{SHA256: hex.EncodeToString(sum[:]), Size: int64(len(otherBytes))}
			p.Receipt.Result.SHA256 = p.Approval.SHA256
			p.Receipt.Result.WrittenBytes = p.Approval.Size
		}, grant.ErrUnauthorized},
		{"grant_size_mismatch_with_independent_approval", func(p *PortusWitnessPayload) {
			// Signed grant for smaller size than independent approval (same digest impossible in practice, tests exact-size pin).
			p.Approval.Size = fx.approval.Size + 10
			p.Receipt.Result.WrittenBytes = p.Approval.Size
		}, portus.ErrIntegrity},
		{"unpublished_empty_result_sha256", func(p *PortusWitnessPayload) { p.Receipt.Result.SHA256 = "" }, ErrPortusInvalidReceipt},
		{"result_digest_drift", func(p *PortusWitnessPayload) { p.Receipt.Result.SHA256 = strings.Repeat("b", 64) }, portus.ErrIntegrity},
		{"incomplete_transfer_bytes", func(p *PortusWitnessPayload) { p.Receipt.Result.WrittenBytes = fx.approval.Size - 1 }, ErrPortusInvalidReceipt},
		{"negative_transfer_bytes", func(p *PortusWitnessPayload) { p.Receipt.Result.ResumedBytes = -1 }, ErrPortusInvalidReceipt},
		{"already_published_partial_bytes_inconsistent", func(p *PortusWitnessPayload) {
			p.Receipt.Result.AlreadyPublished = true
			p.Receipt.Result.ResumedBytes = 3
			p.Receipt.Result.WrittenBytes = 4
		}, ErrPortusInvalidReceipt},
		{"bad_receipt_schema", func(p *PortusWitnessPayload) { p.Receipt.Schema = "portus.transfer-receipt/v1" }, ErrPortusInvalidReceipt},
		{"bad_protocol_used", func(p *PortusWitnessPayload) { p.Receipt.ProtocolUsed = "ssh/scp" }, ErrPortusInvalidReceipt},
		{"inconsistent_fallback_flag", func(p *PortusWitnessPayload) { p.Receipt.FallbackFromV2 = true }, ErrPortusInvalidReceipt},
		{"missing_result_object", func(p *PortusWitnessPayload) { p.Receipt.Result = nil }, ErrPortusInvalidReceipt},
		{"sender_digest_drift", func(p *PortusWitnessPayload) { p.Receipt.SenderSHA256 = strings.Repeat("c", 64) }, portus.ErrIntegrity},
		{"receipt_sha256_pin_mismatch", func(p *PortusWitnessPayload) { p.ExpectedReceiptSHA256 = strings.Repeat("0", 64) }, portus.ErrIntegrity},
	}

	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			p := basePayload()
			tc.mutate(&p)
			_, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
				Payload: mustJSON(t, p),
			})
			check(t, err != nil, "%s: expected error, got nil", tc.name)
			if tc.wantErr != nil {
				check(t, errors.Is(err, tc.wantErr), "%s: err = %v, want errors.Is(%v)", tc.name, err, tc.wantErr)
			}
		})
	}

	// Strict JSON outer envelope rejections.
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"empty_payload", ""},
		{"no_action_or_checks", `{}`},
		{"both_action_and_checks", `{"action":"verify_grant","checks":[{"kind":"artifact_check","inline_content":"ok"}]}`},
		{"unsupported_action", `{"action":"exec_shell"}`},
		{"unknown_field", `{"action":"verify_grant","sneaky":true}`},
		{"duplicate_key", `{"action":"verify_grant","action":"verify_grant"}`},
		{"uppercase_key", `{"Action":"verify_grant"}`},
		{"trailing_json", `{"action":"verify_grant"}{}`},
	} {
		t.Run("strict_json_"+tc.name, func(t *testing.T) {
			_, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
				Payload: json.RawMessage(tc.raw),
			})
			check(t, err != nil, "strict_json_%s: expected error", tc.name)
		})
	}
}

func TestPortusWitness_ReadOnlyDestinationSecurityAndCrashRecovery(t *testing.T) {
	data := bytes.Repeat([]byte("portus-crash-recovery-and-fs-hardening\n"), 256)
	fx := makePortusTestFixture(t, data)
	eng := NewPortusWitnessEngine()
	submitFalse := false

	auditDest := func(eng *PortusWitnessEngine, destPath, destRoot string, receipt PortusTransferReceipt) (PortusVerifyResult, error) {
		resp, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, PortusWitnessPayload{
				Action:          "verify_transfer",
				NowUTC:          fx.now.Format(time.RFC3339Nano),
				IssuerPublic:    &fx.issuerPub,
				Approval:        &fx.approval,
				Expected:        &fx.scope,
				Receipt:         &receipt,
				DestinationPath: destPath,
				DestinationRoot: destRoot,
				SubmitReview:    &submitFalse,
			}),
		})
		res, _ := resp.Data.(PortusVerifyResult)
		return res, err
	}

	// 1. Interruption BEFORE publication (root.Link): orphaned .portus-*.part without published target -> REJECT (read-only),
	//    then resuming portus.Transfer publishes target (Nlink==1) -> APPROVE.
	t.Run("interruption_before_link_and_resume_recovery", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "resumed.bin")
		partPath := filepath.Join(dir, grant.PartialFilename(filepath.Base(dest), fx.approval))

		interruptedRes, err := portus.Transfer(context.Background(), bytes.NewReader(data), dest, fx.approval, portus.Options{MaxBytes: 128})
		check(t, errors.Is(err, portus.ErrInterrupted) && interruptedRes.SHA256 == "", "pre-link interrupt: res=%+v err=%v", interruptedRes, err)
		_, pStatErr := os.Lstat(partPath)
		check(t, pStatErr == nil, "expected .part file to exist")

		// Even with an otherwise valid receipt, read-only destination check rejects orphaned .portus-*.part without target.
		res, auditErr := auditDest(eng, dest, dir, fx.receipt)
		check(t, errors.Is(auditErr, ErrPortusOrphanedPartial) && !res.Passed && res.Destination != nil && res.Destination.OrphanedPartials == 1, "orphaned part: res=%+v err=%v", res, auditErr)
		// Witness must be strictly read-only: .part untouched, dest still absent.
		_, pAfter := os.Lstat(partPath)
		_, dAfter := os.Lstat(dest)
		check(t, pAfter == nil && errors.Is(dAfter, os.ErrNotExist), "witness mutated filesystem during pre-link rejection")

		// Resume transfer to completion -> witness approves.
		completedRes, err := portus.Transfer(context.Background(), bytes.NewReader(data), dest, fx.approval, portus.Options{})
		check(t, err == nil && completedRes.ResumedBytes == 128 && completedRes.SHA256 == fx.approval.SHA256, "resume transfer: %+v err=%v", completedRes, err)
		completedReceipt := PortusTransferReceipt{
			Schema:       PortusTransferReceiptSchema,
			Grant:        &fx.signed,
			Result:       &completedRes,
			ProtocolUsed: "portus/v2-binary",
		}
		okRes, okErr := auditDest(eng, dest, dir, completedReceipt)
		check(t, okErr == nil && okRes.Passed && okRes.Destination != nil && okRes.Destination.Verified && okRes.Destination.Nlink == 1, "post-resume audit: res=%+v err=%v", okRes, okErr)
	})

	// 2. Interruption AFTER root.Link and BEFORE root.Remove (Nlink==2): witness rejects unfinalized Nlink==2 read-only,
	//    then Portus recovery yields AlreadyPublished=true + Nlink==1 -> witness approves!
	t.Run("interruption_after_link_nlink2_and_already_published_recovery", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "recovered.bin")
		partPath := filepath.Join(dir, grant.PartialFilename(filepath.Base(dest), fx.approval))

		check(t, os.WriteFile(partPath, data, 0o600) == nil, "write part")
		check(t, os.Link(partPath, dest) == nil, "link part->dest")

		// Before Portus recovery completes cleanup, Nlink==2 is rejected without mutating disk.
		preRes, preErr := auditDest(eng, dest, dir, fx.receipt)
		check(t, errors.Is(preErr, ErrPortusUnfinalizedLink) && !preRes.Passed && preRes.Destination != nil && preRes.Destination.Nlink == 2, "pre-recovery nlink=2: res=%+v err=%v", preRes, preErr)
		_, pStillThere := os.Lstat(partPath)
		check(t, pStillThere == nil, "read-only witness must not unlink .part")

		// Run Portus recovery (zero source reads) -> AlreadyPublished=true, part removed, Nlink==1.
		neverRead := portusNeverReadAt(func([]byte, int64) (int, error) {
			t.Fatal("source must not be read when recovering post-link published file")
			return 0, nil
		})
		recResult, err := portus.Transfer(context.Background(), neverRead, dest, fx.approval, portus.Options{})
		check(t, err == nil && recResult.AlreadyPublished && recResult.SHA256 == fx.approval.SHA256 && recResult.ResumedBytes == 0 && recResult.WrittenBytes == 0, "portus recovery: %+v err=%v", recResult, err)
		_, pGone := os.Lstat(partPath)
		check(t, errors.Is(pGone, os.ErrNotExist), "part should be gone after Portus recovery")

		// Witness approves recovered AlreadyPublished receipt + Nlink==1 file on disk.
		recReceipt := PortusTransferReceipt{
			Schema:       PortusTransferReceiptSchema,
			Grant:        &fx.signed,
			Result:       &recResult,
			ProtocolUsed: "portus/v2-binary",
		}
		okRes, okErr := auditDest(eng, dest, dir, recReceipt)
		check(t, okErr == nil && okRes.Passed && okRes.AlreadyPublished && okRes.Destination != nil && okRes.Destination.Verified && okRes.Destination.Nlink == 1, "post-recovery audit: res=%+v err=%v", okRes, okErr)

		// Concurrent link-race AlreadyPublished receipt (ResumedBytes+WrittenBytes==Size) is also approved.
		raceResult := portus.Result{ResumedBytes: 0, WrittenBytes: fx.approval.Size, SHA256: fx.approval.SHA256, AlreadyPublished: true}
		raceReceipt := PortusTransferReceipt{Schema: PortusTransferReceiptSchema, Grant: &fx.signed, Result: &raceResult}
		raceRes, raceErr := auditDest(eng, dest, dir, raceReceipt)
		check(t, raceErr == nil && raceRes.Passed && raceRes.AlreadyPublished, "link-race AlreadyPublished: res=%+v err=%v", raceRes, raceErr)
	})

	// 3. Fail-closed destination security matrix: symlinks, parent symlink, FIFO, directory, foreign UID,
	//    unexpected Nlink==2/3, digest drift, size drift, root escape, reserved .portus- name, orphaned foreign .part.
	t.Run("fail_closed_destination_matrix", func(t *testing.T) {
		t.Run("symlink_dest", func(t *testing.T) {
			dir := t.TempDir()
			realFile := filepath.Join(dir, "real.bin")
			linkFile := filepath.Join(dir, "link.bin")
			check(t, os.WriteFile(realFile, data, 0o600) == nil && os.Symlink(realFile, linkFile) == nil, "setup symlink")
			_, err := auditDest(eng, linkFile, dir, fx.receipt)
			check(t, errors.Is(err, ErrPortusDestination) && strings.Contains(err.Error(), "symlink"), "symlink err=%v", err)
		})

		t.Run("symlink_parent_dir", func(t *testing.T) {
			dir := t.TempDir()
			realSub := filepath.Join(dir, "real")
			aliasSub := filepath.Join(dir, "alias")
			check(t, os.Mkdir(realSub, 0o700) == nil && os.WriteFile(filepath.Join(realSub, "out.bin"), data, 0o600) == nil, "setup real")
			check(t, os.Symlink(realSub, aliasSub) == nil, "setup alias")
			_, err := auditDest(eng, filepath.Join(aliasSub, "out.bin"), dir, fx.receipt)
			check(t, errors.Is(err, ErrPortusDestination), "parent symlink err=%v", err)
		})

		t.Run("fifo_nonblocking_rejection", func(t *testing.T) {
			dir := t.TempDir()
			pipePath := filepath.Join(dir, "pipe.bin")
			if err := syscall.Mkfifo(pipePath, 0o600); err != nil {
				t.Skipf("mkfifo unavailable: %v", err)
			}
			_, err := auditDest(eng, pipePath, dir, fx.receipt)
			check(t, errors.Is(err, ErrPortusDestination) && strings.Contains(err.Error(), "not a regular file"), "fifo err=%v", err)
		})

		t.Run("directory_dest", func(t *testing.T) {
			dir := t.TempDir()
			sub := filepath.Join(dir, "subdir")
			check(t, os.Mkdir(sub, 0o700) == nil, "mkdir")
			_, err := auditDest(eng, sub, dir, fx.receipt)
			check(t, errors.Is(err, ErrPortusDestination) && strings.Contains(err.Error(), "not a regular file"), "dir err=%v", err)
		})

		t.Run("foreign_uid", func(t *testing.T) {
			foreignEng := NewPortusWitnessEngine()
			foreignEng.GetEUID = func() int { return os.Geteuid() + 1 }
			_, err := auditDest(foreignEng, fx.destPath, fx.destDir, fx.receipt)
			check(t, errors.Is(err, ErrPortusDestination) && strings.Contains(err.Error(), "owner uid"), "foreign uid err=%v", err)
		})

		t.Run("unexpected_nlink2_unrelated", func(t *testing.T) {
			dir := t.TempDir()
			dest := filepath.Join(dir, "out.bin")
			other := filepath.Join(dir, "external-hardlink.bin")
			check(t, os.WriteFile(dest, data, 0o600) == nil && os.Link(dest, other) == nil, "setup hardlink")
			_, err := auditDest(eng, dest, dir, fx.receipt)
			check(t, errors.Is(err, ErrPortusDestination) && strings.Contains(err.Error(), "nlink=2"), "nlink2 err=%v", err)
		})

		t.Run("unexpected_nlink3", func(t *testing.T) {
			dir := t.TempDir()
			dest := filepath.Join(dir, "out.bin")
			part := filepath.Join(dir, grant.PartialFilename("out.bin", fx.approval))
			extra := filepath.Join(dir, "extra.bin")
			check(t, os.WriteFile(part, data, 0o600) == nil && os.Link(part, dest) == nil && os.Link(part, extra) == nil, "setup nlink3")
			_, err := auditDest(eng, dest, dir, fx.receipt)
			check(t, errors.Is(err, ErrPortusDestination) && strings.Contains(err.Error(), "nlink=3"), "nlink3 err=%v", err)
		})

		t.Run("digest_drift_same_size", func(t *testing.T) {
			dir := t.TempDir()
			dest := filepath.Join(dir, "tampered.bin")
			tampered := append([]byte(nil), data...)
			tampered[len(tampered)/2] ^= 0xff
			check(t, os.WriteFile(dest, tampered, 0o600) == nil, "write tampered")
			_, err := auditDest(eng, dest, dir, fx.receipt)
			check(t, errors.Is(err, portus.ErrIntegrity) && strings.Contains(err.Error(), "sha256 mismatch"), "digest drift err=%v", err)
		})

		t.Run("size_drift", func(t *testing.T) {
			dir := t.TempDir()
			dest := filepath.Join(dir, "short.bin")
			check(t, os.WriteFile(dest, data[:len(data)-1], 0o600) == nil, "write short")
			_, err := auditDest(eng, dest, dir, fx.receipt)
			check(t, errors.Is(err, portus.ErrIntegrity) && strings.Contains(err.Error(), "size"), "size drift err=%v", err)
		})

		t.Run("orphaned_foreign_partial_without_target", func(t *testing.T) {
			dir := t.TempDir()
			dest := filepath.Join(dir, "missing.bin")
			check(t, os.WriteFile(filepath.Join(dir, ".portus-deadbeef.part"), []byte("partial"), 0o600) == nil, "write orphan")
			res, err := auditDest(eng, dest, dir, fx.receipt)
			check(t, errors.Is(err, ErrPortusOrphanedPartial) && res.Destination != nil && res.Destination.OrphanedPartials == 1, "orphan err=%v res=%+v", err, res)
		})

		t.Run("escape_destination_root_and_reserved_name", func(t *testing.T) {
			otherDir := t.TempDir()
			outside := filepath.Join(otherDir, "outside.bin")
			check(t, os.WriteFile(outside, data, 0o600) == nil, "write outside")
			_, err := auditDest(eng, outside, fx.destDir, fx.receipt)
			check(t, errors.Is(err, ErrPortusDestination) && strings.Contains(err.Error(), "escapes root"), "escape abs err=%v", err)

			_, relErr := auditDest(eng, "../outside.bin", fx.destDir, fx.receipt)
			check(t, errors.Is(relErr, ErrPortusDestination), "escape rel err=%v", relErr)

			_, resErr := auditDest(eng, filepath.Join(fx.destDir, ".portus-reserved"), fx.destDir, fx.receipt)
			check(t, errors.Is(resErr, ErrPortusDestination), "reserved name err=%v", resErr)
		})
	})
}

func TestPortusWitness_ManagedReviewsAndInterruption(t *testing.T) {
	fx := makePortusTestFixture(t, []byte("managed-witness-portus-payload"))
	eng := NewPortusWitnessEngine()
	const reportHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	goodReceiptRaw := mustJSON(t, fx.receipt)
	badGrant := fx.signed.Clone()
	badGrant.Signature[0] ^= 0x01
	badReceipt := fx.receipt
	badReceipt.Grant = &badGrant
	badReceiptRaw := mustJSON(t, badReceipt)

	// 1. MCP artifact receipt read + expected_report_hash-bound nex_witness_review (approve & dissent).
	for _, tc := range []struct {
		name        string
		receiptRaw  []byte
		truncated   bool
		wantAction  string
		wantDissent bool
	}{
		{"approve_verified_receipt", goodReceiptRaw, false, "approve", false},
		{"dissent_forged_grant", badReceiptRaw, false, "dissent", true},
		{"dissent_truncated_artifact", goodReceiptRaw, true, "dissent", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli := &mockSidecarClient{
				mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
					switch tool {
					case "nex_artifact_read":
						check(t, args["swarm_id"] == fx.scope.SwarmID && args["task_name"] == fx.scope.TaskName, "read args: %+v", args)
						return portusArtifactResp(tc.receiptRaw, "", tc.truncated), nil
					case "nex_witness_review":
						check(t, args["expected_report_hash"] == reportHash && args["dissent"] == tc.wantDissent && args["park"] == true, "review args: %+v", args)
						return &exthelper.MCPCallResult{}, nil
					default:
						t.Fatalf("unexpected MCP tool %q", tool)
						return nil, nil
					}
				},
			}
			resp := mustTurn(t, eng, cli, exthelper.ExecAuthEnvelope{SwarmID: fx.scope.SwarmID}, exthelper.TurnRequest{
				TaskName: fx.scope.TaskName,
				Park:     true,
				Payload: mustJSON(t, PortusWitnessPayload{
					Action:             "verify_transfer",
					ExpectedReportHash: reportHash,
					NowUTC:             fx.now.Format(time.RFC3339Nano),
					IssuerPublic:       &fx.issuerPub,
					Approval:           &fx.approval,
					Expected:           &fx.scope,
					DestinationPath:    fx.destPath,
					DestinationRoot:    fx.destDir,
				}),
			})
			res := resp.Data.(PortusVerifyResult)
			check(t, resp.Action == tc.wantAction && resp.MCPCalls == 2 && res.ReviewSubmitted && res.Dissent == tc.wantDissent, "%s: resp=%+v res=%+v", tc.name, resp, res)
		})
	}

	// 2. Submitting nex_witness_review without expected_report_hash fails closed without RPC.
	t.Run("missing_expected_report_hash_fails_closed", func(t *testing.T) {
		calls := 0
		cli := &mockSidecarClient{mcpHandler: func(string, map[string]any) (*exthelper.MCPCallResult, error) {
			calls++
			return &exthelper.MCPCallResult{}, nil
		}}
		_, err := eng.HandleTurn(context.Background(), cli, exthelper.ExecAuthEnvelope{SwarmID: fx.scope.SwarmID}, exthelper.TurnRequest{
			TaskName: fx.scope.TaskName,
			Payload: mustJSON(t, PortusWitnessPayload{
				Action:       "verify_transfer",
				NowUTC:       fx.now.Format(time.RFC3339Nano),
				IssuerPublic: &fx.issuerPub,
				Approval:     &fx.approval,
				Expected:     &fx.scope,
				Receipt:      &fx.receipt,
			}),
		})
		check(t, err != nil && calls == 0, "missing expected_report_hash: err=%v calls=%d", err, calls)
	})

	// 3. Interruption on each side of nex_witness_review commit boundary + deterministic retry recovery.
	t.Run("interruption_before_and_during_witness_review", func(t *testing.T) {
		cancelledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		reviewCalls := 0
		preCli := &mockSidecarClient{mcpHandler: func(tool string, _ map[string]any) (*exthelper.MCPCallResult, error) {
			if tool == "nex_witness_review" {
				reviewCalls++
			}
			return &exthelper.MCPCallResult{}, nil
		}}
		turnReq := exthelper.TurnRequest{
			TaskName: fx.scope.TaskName,
			Payload: mustJSON(t, PortusWitnessPayload{
				Action:             "verify_transfer",
				ExpectedReportHash: reportHash,
				NowUTC:             fx.now.Format(time.RFC3339Nano),
				IssuerPublic:       &fx.issuerPub,
				Approval:           &fx.approval,
				Expected:           &fx.scope,
				Receipt:            &fx.receipt,
			}),
		}
		preResp, preErr := eng.HandleTurn(cancelledCtx, preCli, exthelper.ExecAuthEnvelope{SwarmID: fx.scope.SwarmID}, turnReq)
		check(t, errors.Is(preErr, context.Canceled) && preResp.Action == "review_failed" && reviewCalls == 0, "pre-cancel: resp=%+v err=%v calls=%d", preResp, preErr, reviewCalls)
		check(t, !preResp.Data.(PortusVerifyResult).ReviewSubmitted, "pre-cancel must not set ReviewSubmitted")

		attempt := 0
		var assessments []string
		flakyCli := &mockSidecarClient{mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
			check(t, tool == "nex_witness_review" && args["expected_report_hash"] == reportHash, "unexpected call: %s %+v", tool, args)
			assessments = append(assessments, args["assessment"].(string))
			attempt++
			if attempt == 1 {
				return nil, errors.New("transient sidecar disconnect")
			}
			return &exthelper.MCPCallResult{}, nil
		}}
		failResp, err := eng.HandleTurn(context.Background(), flakyCli, exthelper.ExecAuthEnvelope{SwarmID: fx.scope.SwarmID}, turnReq)
		check(t, err != nil && failResp.Action == "review_failed" && !failResp.Data.(PortusVerifyResult).ReviewSubmitted, "first attempt: resp=%+v err=%v", failResp, err)

		okResp := mustTurn(t, eng, flakyCli, exthelper.ExecAuthEnvelope{SwarmID: fx.scope.SwarmID}, turnReq)
		check(t, okResp.Action == "approve" && okResp.Data.(PortusVerifyResult).ReviewSubmitted, "retry: resp=%+v", okResp)
		check(t, len(assessments) == 2 && assessments[0] == assessments[1], "retry assessment drifted: %q vs %q", assessments[0], assessments[1])
	})

	// 4. Managed extcheck artifact_check contract (extcheck/cli.go + extcheck/helper.go + deliverExecutableReview).
	t.Run("managed_artifact_checks_and_narrow_capabilities", func(t *testing.T) {
		probeResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: json.RawMessage(`{"checks":[{"kind":"artifact_check","inline_content":"ok","must_contain":["ok"]}],"submit_review":false}`),
		})
		check(t, probeResp.Action == "approve" && probeResp.Data.(GateWitnessResult).Passed, "extcheck probe failed: %+v", probeResp)

		submitFalse := false
		narrowResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, PortusWitnessPayload{
				SubmitReview: &submitFalse,
				Checks: []GateCheckSpec{
					{Name: "cmd", Kind: "command", Argv: []string{"echo", "nope"}},
					{Name: "file", Kind: "file_exists", Path: "go.mod"},
					{Name: "json", Kind: "json_valid", InlineContent: `{}`},
					{Name: "art_path", Kind: "artifact_check", Path: "go.mod"},
				},
			}),
		})
		narrowRes := narrowResp.Data.(GateWitnessResult)
		check(t, narrowResp.Action == "dissent" && !narrowRes.Passed && narrowRes.ChecksFailed == 4, "narrow capabilities not enforced: %+v", narrowRes)

		const sample = "managed-portus-artifact"
		sampleDigest := sha256Hex([]byte(sample))
		for _, mismatch := range []bool{false, true} {
			wantDigest := sampleDigest
			if mismatch {
				wantDigest = strings.Repeat("0", 64)
			}
			cli := &mockSidecarClient{
				mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
					switch tool {
					case "nex_artifact_read":
						return portusArtifactResp([]byte(sample), sampleDigest, false), nil
					case "nex_witness_review":
						check(t, args["expected_report_hash"] == reportHash && args["dissent"] == mismatch, "review args=%+v", args)
						return &exthelper.MCPCallResult{}, nil
					default:
						t.Fatalf("unexpected tool %q", tool)
						return nil, nil
					}
				},
			}
			r := mustTurn(t, eng, cli, exthelper.ExecAuthEnvelope{SwarmID: "swm-extchk"}, exthelper.TurnRequest{
				TaskName: "chk-task",
				Payload: mustJSON(t, PortusWitnessPayload{
					ExpectedReportHash: reportHash,
					Checks:             []GateCheckSpec{{Name: "digest", Kind: "artifact_check", Slot: "output", ExpectedSHA256: wantDigest}},
				}),
			})
			gr := r.Data.(GateWitnessResult)
			check(t, r.MCPCalls == 2 && gr.ReviewSubmitted && gr.Dissent == mismatch, "managed check mismatch=%v: %+v", mismatch, gr)
		}
	})
}

func TestPortusCLI_FlagsOneshotAndNDJSON(t *testing.T) {
	fx := makePortusTestFixture(t, []byte("cli-portus-payload"))
	eng := NewPortusWitnessEngine()
	submitFalse := false

	var out, errBuf bytes.Buffer
	code := exthelper.RunCLI("nectere-portus-witness", eng, []string{"--version"}, strings.NewReader(""), &out, &errBuf)
	check(t, code == 0 && strings.HasPrefix(out.String(), "nectere-portus-witness ") && len(strings.Fields(out.String())) == 2, "--version: code=%d out=%q err=%q", code, out.String(), errBuf.String())

	out.Reset()
	errBuf.Reset()
	code = exthelper.RunCLI("nectere-portus-witness", eng, []string{"--unsupported-nectere-flag"}, strings.NewReader(""), &out, &errBuf)
	check(t, code == 2, "unknown flag exit = %d want 2", code)

	out.Reset()
	errBuf.Reset()
	code = exthelper.RunCLI("nectere-portus-witness", eng, []string{"--oneshot"}, strings.NewReader("{"), &out, &errBuf)
	check(t, code == 1, "--oneshot bad JSON exit = %d want 1", code)
	var badMsg exthelper.OutgoingMessage
	check(t, json.Unmarshal(out.Bytes(), &badMsg) == nil && !badMsg.OK && badMsg.ZeroLLMTokens && badMsg.Agent == "portus-transfer-witness", "bad frame reply: %+v", badMsg)

	// --oneshot valid verify_transfer -> exit 0.
	out.Reset()
	errBuf.Reset()
	validTurn := mustJSON(t, exthelper.IncomingMessage{
		ID:   "vt-1",
		Type: "turn",
		Payload: mustJSON(t, PortusWitnessPayload{
			Action:          "verify_transfer",
			NowUTC:          fx.now.Format(time.RFC3339Nano),
			IssuerPublic:    &fx.issuerPub,
			Approval:        &fx.approval,
			Expected:        &fx.scope,
			Receipt:         &fx.receipt,
			DestinationPath: fx.destPath,
			DestinationRoot: fx.destDir,
			SubmitReview:    &submitFalse,
		}),
	})
	code = exthelper.RunCLI("nectere-portus-witness", eng, []string{"--oneshot"}, bytes.NewReader(validTurn), &out, &errBuf)
	check(t, code == 0, "--oneshot valid exit = %d out=%s err=%s", code, out.String(), errBuf.String())
	var okEnv struct {
		ID            string             `json:"id"`
		Type          string             `json:"type"`
		OK            bool               `json:"ok"`
		Agent         string             `json:"agent"`
		ZeroLLMTokens bool               `json:"zero_llm_tokens"`
		Data          PortusVerifyResult `json:"data"`
	}
	check(t, json.Unmarshal(out.Bytes(), &okEnv) == nil && okEnv.OK && okEnv.ZeroLLMTokens && okEnv.Agent == "portus-transfer-witness" && okEnv.Data.Passed, "oneshot okEnv: %+v", okEnv)

	// Compile and exercise real cmd/nectere-portus-witness binary over NDJSON stdio (matching extcheck/cli.go flow).
	binPath := filepath.Join(t.TempDir(), "nectere-portus-witness")
	buildCmd := exec.Command("go", "build", "-o", binPath, "../cmd/nectere-portus-witness")
	if bOut, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/nectere-portus-witness: %v\n%s", err, bOut)
	}

	var stream bytes.Buffer
	stream.WriteString("{\n")
	enc := json.NewEncoder(&stream)
	for _, msg := range []exthelper.IncomingMessage{
		{ID: "p1", Type: "ping"},
		{ID: "t1", Type: "turn", Payload: json.RawMessage(`{"checks":[{"kind":"artifact_check","inline_content":"ok","must_contain":["ok"]}],"submit_review":false}`)},
		{ID: "t2", Type: "turn", Payload: mustJSON(t, PortusWitnessPayload{
			Action:          "verify_transfer",
			NowUTC:          fx.now.Format(time.RFC3339Nano),
			IssuerPublic:    &fx.issuerPub,
			Approval:        &fx.approval,
			Expected:        &fx.scope,
			Receipt:         &fx.receipt,
			DestinationPath: fx.destPath,
			DestinationRoot: fx.destDir,
			SubmitReview:    &submitFalse,
		})},
		{ID: "s1", Type: "shutdown"},
	} {
		check(t, enc.Encode(msg) == nil, "encode stream msg")
	}
	runCmd := exec.Command(binPath)
	runCmd.Stdin = &stream
	stdout, err := runCmd.Output()
	check(t, err == nil, "run nectere-portus-witness NDJSON: %v", err)

	scan := bufio.NewScanner(bytes.NewReader(stdout))
	wantFrames := []struct {
		id, typ string
		ok      bool
	}{
		{"", "error", false},
		{"p1", "pong", true},
		{"t1", "turn_result", true},
		{"t2", "turn_result", true},
		{"s1", "shutdown_ack", true},
	}
	for i, w := range wantFrames {
		check(t, scan.Scan(), "missing stdout frame %d", i)
		var got exthelper.OutgoingMessage
		check(t, json.Unmarshal(scan.Bytes(), &got) == nil, "parse frame %d", i)
		check(t, got.ID == w.id && got.Type == w.typ && got.OK == w.ok && got.ZeroLLMTokens && got.Agent == "portus-transfer-witness", "frame %d: got=%+v want=%+v", i, got, w)
		if w.typ == "pong" {
			check(t, got.ProtocolVersion == exthelper.ProtocolVersion, "pong protocol version = %d", got.ProtocolVersion)
		}
	}
	check(t, !scan.Scan() && scan.Err() == nil, "unexpected trailing NDJSON output")
}
