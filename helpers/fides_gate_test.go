package helpers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/WillBeebe/nectere/sdk/exthelper"
	"github.com/WillBeebe/nectere/v2/fides"
	"github.com/WillBeebe/nexum/v3/nex"
)

type fidesTestActor struct {
	key nex.Identity
	pub nex.Public
}

func fidesNewActor(t testing.TB) fidesTestActor {
	t.Helper()
	key, err := nex.NewIdentity()
	check(t.(*testing.T), err == nil, "nex.NewIdentity: %v", err)
	pub, err := key.Public()
	check(t.(*testing.T), err == nil, "key.Public: %v", err)
	return fidesTestActor{key: key, pub: pub}
}

type fidesTestFixture struct {
	owner, worker, witness fidesTestActor
	witnessFamily          string
}

func fidesNewFixture(t *testing.T, witnessFamily string) *fidesTestFixture {
	t.Helper()
	if witnessFamily == "" {
		witnessFamily = "google"
	}
	return &fidesTestFixture{
		owner:         fidesNewActor(t),
		worker:        fidesNewActor(t),
		witness:       fidesNewActor(t),
		witnessFamily: witnessFamily,
	}
}

func (f *fidesTestFixture) plan(t *testing.T) nex.GoalPlan {
	t.Helper()
	goal := nex.GoalSpec{
		Nonce:                "goal",
		Purpose:              "Fides gate sample build",
		ConstraintsHash:      nex.Hash("constraints"),
		CompletionPolicyHash: nex.Hash("completion"),
		Planners:             []nex.Public{f.owner.pub},
	}
	task := nex.TaskSpec{
		GoalID:            goal.ID(),
		Nonce:             "task",
		Purpose:           "Review sample build",
		Scope:             "sample",
		SpecificationHash: nex.Hash("spec"),
		AcceptanceHash:    nex.Hash("criteria"),
		FailurePolicyHash: nex.Hash("failure"),
		Authority:         f.owner.pub,
		Outputs:           []string{"build"},
		FailureOutputs:    []string{"partial"},
	}
	rev := nex.PlanRevision{
		GoalID:    task.GoalID,
		Head:      task.GoalID,
		Planner:   f.owner.pub.ID(),
		RequestID: "plan",
		Tasks:     []nex.TaskSpec{task},
	}
	signed := nex.SignedPlanRevision{
		Revision:  rev,
		Signature: nex.Sign(f.owner.key, nex.PlanSignatureDomain, rev),
	}
	plan := nex.GoalPlan{Spec: goal, Head: signed.Head(), Revisions: []nex.SignedPlanRevision{signed}}
	check(t, nex.VerifyGoalPlan(plan, task.GoalID, plan.Head) == nil, "verify goal plan")
	return plan
}

func (f *fidesTestFixture) handoff(t *testing.T, generation uint64, outcome nex.TaskOutcome, dissent bool) nex.TaskHandoffV3 {
	t.Helper()
	task := f.plan(t).Revisions[0].Revision.Tasks[0]
	protocolID := nex.Hash(struct {
		TaskID     string `json:"task_id"`
		Generation uint64 `json:"generation"`
		Authority  string `json:"authority"`
		Worker     string `json:"worker"`
		Witness    string `json:"witness"`
		Outcome    string `json:"outcome"`
		Dissent    bool   `json:"dissent"`
	}{
		TaskID: task.ID(), Generation: generation, Authority: f.owner.pub.ID(),
		Worker: f.worker.pub.ID(), Witness: f.witness.pub.ID(), Outcome: string(outcome), Dissent: dissent,
	})
	quorum := func() *nex.WitnessQuorum {
		return &nex.WitnessQuorum{RequiredM: 1, TotalN: 1, RequiredFamilies: 1}
	}
	var stages []nex.StageSpec
	var transitions []nex.TransitionRule
	if outcome == nex.TaskAccepted && dissent {
		stages = []nex.StageSpec{
			{
				ID: "initial", Name: "Initial attempt", Kind: nex.StageKindWork, Entry: true,
				AllowedWorkers: []string{f.worker.pub.ID()}, AllowedWitnesses: []string{f.witness.pub.ID()}, AllowedDeciders: []string{f.owner.pub.ID()},
				Quorum: quorum(),
			},
			{
				ID: "execute", Name: "Accepted rework", Kind: nex.StageKindWork, Terminal: true,
				AllowedWorkers: []string{f.worker.pub.ID()}, AllowedWitnesses: []string{f.witness.pub.ID()}, AllowedDeciders: []string{f.owner.pub.ID()},
				Quorum: quorum(),
			},
		}
		transitions = []nex.TransitionRule{{From: "initial", To: "execute", Condition: nex.TransitionOnRejected, Label: "rework"}}
	} else {
		stages = []nex.StageSpec{
			{
				ID: "execute", Name: "Execute work", Kind: nex.StageKindWork, Entry: true, Terminal: true,
				AllowedWorkers: []string{f.worker.pub.ID()}, AllowedWitnesses: []string{f.witness.pub.ID()}, AllowedDeciders: []string{f.owner.pub.ID()},
				Quorum: quorum(),
			},
		}
	}
	spec := nex.ProtocolSpecV3{
		Version:      nex.ProtocolVersionV3,
		ProtocolID:   protocolID,
		Nonce:        fmt.Sprintf("attempt-%d", generation),
		Purpose:      task.Purpose,
		Participants: []nex.Public{f.owner.pub, f.worker.pub, f.witness.pub},
		Stages:       stages,
		Transitions:  transitions,
		ReviewPolicy: nex.GradedReviewPolicy{BlockOnCritical: true, MaxAllowedMajor: 0, MinAverageScore: 0.75},
	}
	specDigest, err := spec.Digest()
	check(t, err == nil, "spec.Digest: %v", err)

	runStage := func(stageID string, approve bool, submittedAt int64) (nex.StageExecution, string) {
		t.Helper()
		report, rerr := nex.SignStageReport(f.worker.key, nex.StageReport{
			ProtocolID: protocolID, SpecDigest: specDigest, StageID: stageID, WorkerID: f.worker.pub.ID(),
			ModelFamily: "anthropic", Digest: nex.Hash("payload/" + stageID + "/" + fmt.Sprint(generation)),
			Summary: "sample build", SubmittedAt: submittedAt,
		})
		check(t, rerr == nil, "SignStageReport: %v", rerr)
		challenge, cerr := nex.ComputeReviewChallengeDigest(spec, stageID, report.Digest)
		check(t, cerr == nil, "ComputeReviewChallengeDigest: %v", cerr)
		sev, score, status := nex.SeverityAdvisory, 0.95, nex.QuorumAccepted
		if !approve {
			sev, score, status = nex.SeverityBlocking, 0.15, nex.QuorumRejected
		}
		rev, verr := nex.SignGradedReview(f.witness.key, nex.GradedReview{
			ProtocolID: protocolID, StageID: stageID, TargetDigest: report.Digest, ReviewerID: f.witness.pub.ID(),
			ModelFamily: f.witnessFamily, Severity: sev, Approve: approve, Score: score,
			Assessment: "sample review", ChallengeDigest: challenge,
		})
		check(t, verr == nil, "SignGradedReview: %v", verr)
		return nex.StageExecution{StageID: stageID, Report: &report, Reviews: []nex.GradedReview{rev}, Status: status}, report.Digest
	}

	transcript := nex.ProtocolV3Transcript{ProtocolID: protocolID}
	selectedStage, selectedReportDigest := "", ""
	if outcome == nex.TaskAccepted && dissent {
		st1, _ := runStage("initial", false, 1700000010)
		tr, terr := nex.SignStageTransition(f.owner.key, nex.StageTransitionRecord{
			ProtocolID: protocolID, SpecDigest: specDigest, FromStage: "initial", ToStage: "execute",
			Condition: nex.TransitionOnRejected, DeciderID: f.owner.pub.ID(), Timestamp: 1700000015,
		})
		check(t, terr == nil, "SignStageTransition: %v", terr)
		st2, rep2Digest := runStage("execute", true, 1700000020)
		transcript.Stages = []nex.StageExecution{st1, st2}
		transcript.Transitions = []nex.StageTransitionRecord{tr}
		selectedStage, selectedReportDigest = "execute", rep2Digest
	} else if outcome != nex.TaskIncomplete || dissent {
		approve := !dissent
		st, repDigest := runStage("execute", approve, 1700000010)
		transcript.Stages = []nex.StageExecution{st}
		selectedStage, selectedReportDigest = "execute", repDigest
	}
	trDigest, err := nex.ComputeProtocolV3TranscriptDigest(spec, transcript)
	check(t, err == nil, "ComputeProtocolV3TranscriptDigest: %v", err)

	claim, err := nex.SignTaskClaimV3(f.owner.key, nex.TaskClaimV3{
		GoalID: task.GoalID, TaskID: task.ID(), AuthorityID: f.owner.pub.ID(), WorkerID: f.worker.pub.ID(),
		RequestID: fmt.Sprintf("claim-%d", generation), ProtocolID: protocolID, SpecDigest: specDigest,
		ExpectedGeneration: generation - 1, Generation: generation, LeaseUntilHeight: 41,
	})
	check(t, err == nil, "SignTaskClaimV3: %v", err)

	ref := nex.ArtifactRef{Digest: nex.Hash("data"), Size: 6, MediaType: "text/plain"}
	tb := nex.TaskTerminalBindingV3{
		GoalID: task.GoalID, TaskID: task.ID(), AuthorityID: f.owner.pub.ID(), WorkerID: f.worker.pub.ID(),
		ProtocolID: protocolID, SpecDigest: specDigest, TranscriptDigest: trDigest,
		Generation: generation, FinalizedAtHeight: 8, SelectedStageID: selectedStage, SelectedReportDigest: selectedReportDigest,
		Outcome: outcome, ReasonHash: nex.Hash(string(outcome)),
	}
	if outcome == nex.TaskIncomplete {
		tb.FinalizedAtHeight = 40
		tb.ProtocolPhase = "incomplete"
		tb.ResolutionOutcome = "incomplete"
		if dissent {
			tb.WorkOutcome = nex.WorkAttempted
		} else {
			tb.WorkOutcome = nex.WorkUnreported
		}
	} else {
		slot, resolution, workOut, disp := "build", "accept", nex.WorkCompleted, nex.DispositionContinue
		if outcome == nex.TaskRejected {
			slot, resolution, workOut, disp = "partial", "reject", nex.WorkRejected, nex.DispositionRetry
		}
		tb.ProtocolPhase = "complete"
		tb.ResolutionOutcome = resolution
		tb.WorkOutcome = workOut
		tb.Disposition = disp
		tb.Manifest = &nex.EvidenceManifest{MethodHash: nex.Hash("method"), Outputs: []nex.NamedArtifact{{Name: slot, Ref: ref}}}
		tb.Artifacts = []nex.TaskArtifact{{Slot: slot, Digest: ref.Digest}}
	}
	terminal, err := nex.SignTaskTerminalBindingV3(f.owner.key, tb)
	check(t, err == nil, "SignTaskTerminalBindingV3: %v", err)

	h, err := nex.BuildTaskHandoffV3(task, claim, spec, transcript, terminal, nil, nex.TrustedSoDContextV3{})
	check(t, err == nil, "BuildTaskHandoffV3: %v", err)
	_, _, verr := nex.VerifyTaskHandoffV3(h, nex.TaskHandoffV3Pins{
		ExpectedTaskID:     task.ID(),
		ExpectedResultHash: nex.Hash(h.Result),
	})
	check(t, verr == nil, "verify handoff v3: %v", verr)
	return h
}

func fidesTestAppeal(t *testing.T, h nex.TaskHandoffV3, verdict string) (nex.AppealCase, nex.AppealProof, string) {
	t.Helper()
	minority := nex.AppealUphold
	if verdict == minority {
		minority = nex.AppealReject
	}
	votes := []string{verdict, verdict, minority}
	resolver := fidesNewActor(t)
	c := nex.AppealCase{
		Nonce:       "case",
		Dispute:     "Confidential dispute details",
		TaskID:      h.Task.ID(),
		ResultHash:  nex.Hash(h.Result),
		Resolver:    resolver.pub,
		Rules:       nex.AppealRules{Quorum: uint64(len(votes))},
		VoteCloseAt: 10,
		ResolveByAt: 20,
	}
	panel := make([]fidesTestActor, len(votes))
	for i := range panel {
		panel[i] = fidesNewActor(t)
		c.Panel = append(c.Panel, nex.AppealReviewer{Identity: panel[i].pub})
	}
	spec, err := nex.BuildAppealAccordSpec(c, h)
	check(t, err == nil, "BuildAppealAccordSpec: %v", err)
	a, err := nex.NewPublicAccordV3(spec)
	check(t, err == nil, "NewPublicAccordV3: %v", err)
	_, aerr := a.AttestEvidence(resolver.key, nex.AttestPayload{EvidenceID: nex.AppealHandoffEvidence, HandoffV3: &h}, 1)
	check(t, aerr == nil, "AttestEvidence: %v", aerr)
	reasons := make(map[string]string, len(votes))
	for i, vote := range votes {
		id := panel[i].pub.ID()
		reasons[id] = "Secret rationale for " + vote
		ballot, berr := nex.SignPublicAccordV3Ballot(panel[i].key, spec, a.ProposalStateDigest(), 1, map[string]nex.BallotPosition{vote: nex.BallotApprove}, nex.AppealRationaleHash(reasons[id]), int64(i+2))
		check(t, berr == nil, "SignPublicAccordV3Ballot: %v", berr)
		check(t, a.CastBallot(ballot) == nil, "CastBallot")
	}
	_, rerr := a.Resolve(resolver.key, nex.Hash("decided"), c.VoteCloseAt)
	check(t, rerr == nil, "Resolve: %v", rerr)
	bundle := a.Bundle()
	return c, nex.AppealProof{Accord: bundle, Rationales: reasons}, bundle.Outcome.Head
}

func fidesTestBinding(t *testing.T, principal, worker fidesTestActor, goalID string) fides.IdentityBinding {
	t.Helper()
	prop, err := fides.ProposeBinding(principal.key, worker.pub, goalID)
	check(t, err == nil, "ProposeBinding: %v", err)
	b, err := fides.AcceptBinding(prop, worker.key)
	check(t, err == nil, "AcceptBinding: %v", err)
	return b
}

func fidesMakeBatch(handoffs ...nex.TaskHandoffV3) (fides.Pins, fides.Receipts) {
	pins := fides.Pins{SubjectID: handoffs[0].Claim.WorkerID}
	for _, h := range handoffs {
		pins.Handoffs = append(pins.Handoffs, fides.HandoffPin{TaskID: h.Task.ID(), ResultHash: nex.Hash(h.Result)})
	}
	return pins, fides.Receipts{Handoffs: handoffs}
}

func fidesReceiptsWireJSON(t *testing.T, r fides.Receipts) json.RawMessage {
	t.Helper()
	return mustJSON(t, FidesReceiptsWire{
		Handoffs:    r.Handoffs,
		Appeals:     r.Appeals,
		Plan:        r.Plan,
		Bindings:    r.Bindings,
		Attestation: r.Attestation,
	})
}

func fidesWritePinFile(t *testing.T, rootDir, relPath string, pins fides.Pins) (string, string) {
	t.Helper()
	raw := must[[]byte](t)(json.Marshal(pins))
	full := filepath.Join(rootDir, filepath.FromSlash(relPath))
	check(t, os.MkdirAll(filepath.Dir(full), 0o700) == nil, "MkdirAll pin dir")
	check(t, os.WriteFile(full, raw, 0o600) == nil, "WriteFile pin")
	return full, sha256Hex(raw)
}

func fidesInt64(v int64) *int64 { return &v }

// fidesForgeAliasAttestation creates a syntactically valid CompletenessAttestation
// signed by aliasKey (which may reuse a participant's Ed25519 signing key with a
// different X25519 encryption key) to prove fides.ComputeStanding rejects key-alias reuse.
func fidesForgeAliasAttestation(t *testing.T, base fides.Standing, scopeHash string, rev uint64, aliasKey nex.Identity) fides.CompletenessAttestation {
	t.Helper()
	pub, err := aliasKey.Public()
	check(t, err == nil, "alias public: %v", err)
	a := fides.CompletenessAttestation{
		Attestor:       pub,
		SubjectID:      base.SubjectID,
		ScopeHash:      scopeHash,
		Revision:       rev,
		ReceiptSetRoot: base.ReceiptSetRoot,
	}
	payload := struct {
		Standing    fides.Standing                `json:"standing"`
		Attestation fides.CompletenessAttestation `json:"attestation"`
	}{base, a}
	a.Signature = nex.Sign(aliasKey, "fides/completeness-attestation/v1", payload)
	return a
}

func TestFidesGate_CoverageAndPolicyEvaluation(t *testing.T) {
	eng := NewFidesGateEngine()
	check(t, eng.Name() == "fides-standing-gate", "name = %q", eng.Name())
	check(t, slices.Contains(eng.Capabilities(), "artifact_check") && slices.Contains(eng.Capabilities(), "nex_witness_review"), "caps = %v", eng.Capabilities())

	pinRoot := t.TempDir()

	// 1. Selected coverage + validate_pins + direct EvaluateFidesStanding.
	fx1 := fidesNewFixture(t, "google")
	h1 := fx1.handoff(t, 1, nex.TaskAccepted, false)
	selPins, selRecs := fidesMakeBatch(h1)
	selFullPath, selPinSHA := fidesWritePinFile(t, pinRoot, "pins/selected.json", selPins)

	valResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
		Payload: mustJSON(t, FidesGatePayload{
			Action:            "validate_pins",
			PinPath:           "pins/selected.json",
			ExpectedPinSHA256: selPinSHA,
			Policy: &FidesStandingPolicy{
				MinAccepted:        fidesInt64(1),
				MaxDisputed:        fidesInt64(0),
				MinWitnessFamilies: fidesInt64(1),
				RequireCoverage:    "selected",
			},
		}),
	})
	valRes := valResp.Data.(FidesGateResult)
	check(t, valResp.Action == "validate_pins" && valRes.Passed && valRes.PinSHA256 == selPinSHA && valRes.HandoffPinCount == 1 && valRes.PinSource == "local_pin_file", "validate_pins: %+v", valRes)

	// Evaluate selected coverage using snake_case receipts AND direct fides.Receipts JSON (PascalCase) AND receipts_base64.
	for _, tc := range []struct {
		name    string
		payload FidesGatePayload
	}{
		{"snake_receipts", FidesGatePayload{
			Action:   "evaluate",
			PinPath:  "pins/selected.json",
			Receipts: fidesReceiptsWireJSON(t, selRecs),
			Policy: &FidesStandingPolicy{
				MinAccepted: fidesInt64(1), MaxDisputed: fidesInt64(0), MinWitnessFamilies: fidesInt64(1), RequireCoverage: "selected",
			},
		}},
		{"pascal_fides_receipts", FidesGatePayload{
			Action:         "evaluate_standing",
			TrustedPinPath: selFullPath,
			Receipts:       mustJSON(t, selRecs),
			Policy:         &FidesStandingPolicy{MinAccepted: fidesInt64(1), MaxDisputed: fidesInt64(0), RequireCoverage: "selected"},
		}},
		{"base64_receipts", FidesGatePayload{
			Action:                 "evaluate",
			PinPath:                "pins/selected.json",
			ReceiptsBase64:         base64.StdEncoding.EncodeToString(fidesReceiptsWireJSON(t, selRecs)),
			ExpectedReceiptsSHA256: sha256Hex(fidesReceiptsWireJSON(t, selRecs)),
			Policy:                 &FidesStandingPolicy{MinAccepted: fidesInt64(1)},
		}},
	} {
		t.Run("selected_"+tc.name, func(t *testing.T) {
			resp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
				Payload: mustJSON(t, tc.payload),
			})
			res := resp.Data.(FidesGateResult)
			check(t, resp.Action == "admit" && res.Passed && res.Admitted && !res.Dissent, "%s: resp=%+v res=%+v", tc.name, resp, res)
			check(t, res.Coverage == fides.Selected && res.Standing != nil && res.Standing.Accepted == 1 && res.Standing.Disputed == 0, "%s standing: %+v", tc.name, res.Standing)
			check(t, len(res.ReceiptSetRoot) == 64 && res.PinSHA256 == selPinSHA, "%s digests: %+v", tc.name, res)
		})
	}

	// Standalone trusted_pin_path (no WorkspaceRoot or TrustedPinRoot) and env-var defaults.
	standaloneResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, FidesGatePayload{
			Action:         "evaluate",
			TrustedPinPath: selFullPath,
			Receipts:       fidesReceiptsWireJSON(t, selRecs),
			Policy:         &FidesStandingPolicy{MinAccepted: fidesInt64(1), RequireCoverage: "selected"},
		}),
	})
	check(t, standaloneResp.Action == "admit" && standaloneResp.Data.(FidesGateResult).Admitted, "standalone trusted_pin_path failed: %+v", standaloneResp)

	envEng := NewFidesGateEngine()
	envEng.getenv = func(k string) string {
		switch k {
		case FidesPinRootEnv:
			return pinRoot
		case FidesPinPathEnv:
			return "pins/selected.json"
		default:
			return ""
		}
	}
	envResp := mustTurn(t, envEng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, FidesGatePayload{
			Action:   "evaluate",
			Receipts: fidesReceiptsWireJSON(t, selRecs),
			Policy:   &FidesStandingPolicy{MinAccepted: fidesInt64(1)},
		}),
	})
	check(t, envResp.Action == "admit" && envResp.Data.(FidesGateResult).Admitted, "env pin fallback failed: %+v", envResp)

	// 2. GoalScoped coverage (gen 1 rejected + gen 2 accepted with signed GoalPlan).
	fxGoal := fidesNewFixture(t, "anthropic")
	plan := fxGoal.plan(t)
	g1 := fxGoal.handoff(t, 1, nex.TaskRejected, true)
	g2 := fxGoal.handoff(t, 2, nex.TaskAccepted, false)
	goalPins, goalRecs := fidesMakeBatch(g1, g2)
	goalPins.Goal = &fides.GoalPin{GoalID: plan.Spec.ID(), PlanHead: plan.Head}
	goalRecs.Plan = &plan
	fidesWritePinFile(t, pinRoot, "pins/goal.json", goalPins)

	goalResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
		Payload: mustJSON(t, FidesGatePayload{
			Action:   "evaluate",
			PinPath:  "pins/goal.json",
			Receipts: fidesReceiptsWireJSON(t, goalRecs),
			Policy: &FidesStandingPolicy{
				MinAccepted:        fidesInt64(1),
				MaxRejected:        fidesInt64(1),
				MaxWithDissent:     fidesInt64(1),
				MaxDisputed:        fidesInt64(0),
				MinWitnessFamilies: fidesInt64(1),
				RequireCoverage:    "goal_scoped",
			},
		}),
	})
	goalRes := goalResp.Data.(FidesGateResult)
	check(t, goalResp.Action == "admit" && goalRes.Coverage == fides.GoalScoped && goalRes.HasGoalPin && goalRes.Standing.Accepted == 1 && goalRes.Standing.Rejected == 1, "goal_scoped: %+v", goalRes)

	// 3. Attested coverage with cross-swarm identity bindings, 2 witness families (google + anthropic),
	//    signed publication, and verify_standing round-trip.
	principal := fidesNewActor(t)
	observer := fidesNewActor(t)
	fxA := fidesNewFixture(t, "google")
	fxB := fidesNewFixture(t, "anthropic")
	ha := fxA.handoff(t, 1, nex.TaskAccepted, false)
	hb := fxB.handoff(t, 1, nex.TaskAccepted, false)
	bindA := fidesTestBinding(t, principal, fxA.worker, ha.Task.GoalID)
	bindB := fidesTestBinding(t, principal, fxB.worker, hb.Task.GoalID)
	attPins, attRecs := fidesMakeBatch(ha, hb)
	attPins.SubjectID = principal.pub.ID()
	attPins.BindingHashes = []string{nex.Hash(bindA), nex.Hash(bindB)}
	attRecs.Bindings = []fides.IdentityBinding{bindB, bindA}
	scopeHash := nex.Hash("operator-scope-wave2")
	att, err := fides.IssueAttestation(attPins, attRecs, scopeHash, 3, observer.key)
	check(t, err == nil, "IssueAttestation: %v", err)
	attPin := att.Pin()
	attPins.Attestation = &attPin
	attRecs.Attestation = &att
	fidesWritePinFile(t, pinRoot, "pins/attested.json", attPins)

	expectedStanding, violations, err := EvaluateFidesStanding(attPins, attRecs, FidesStandingPolicy{
		MinAccepted:        fidesInt64(2),
		MaxDisputed:        fidesInt64(0),
		MinWitnessFamilies: fidesInt64(2),
		MinWitnessIDs:      fidesInt64(2),
		MinAuthorityIDs:    fidesInt64(2),
		RequireCoverage:    "attested",
	})
	check(t, err == nil && len(violations) == 0 && expectedStanding.Coverage == fides.Attested, "EvaluateFidesStanding: standing=%+v violations=%v err=%v", expectedStanding, violations, err)

	pub, err := fides.SignStanding(expectedStanding, principal.key, time.Unix(1800000000, 0))
	check(t, err == nil, "SignStanding: %v", err)

	attResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
		Payload: mustJSON(t, FidesGatePayload{
			Action:           "verify_standing",
			PinPath:          "pins/attested.json",
			Receipts:         fidesReceiptsWireJSON(t, attRecs),
			Publication:      mustJSON(t, pub),
			ExpectedStanding: mustJSON(t, expectedStanding),
			Policy: &FidesStandingPolicy{
				MinAccepted:        fidesInt64(2),
				MaxDisputed:        fidesInt64(0),
				MinWitnessFamilies: fidesInt64(2),
				RequireCoverage:    "attested",
				RequirePublication: true,
			},
		}),
	})
	attRes := attResp.Data.(FidesGateResult)
	check(t, attResp.Action == "admit" && attRes.Passed && attRes.Admitted && attRes.PublicationVerified && attRes.Coverage == fides.Attested && attRes.HasAttestationPin, "attested verify_standing: %+v", attRes)
	check(t, slices.Equal(attRes.Standing.WitnessFamilies, []string{"anthropic", "google"}), "witness families: %v", attRes.Standing.WitnessFamilies)

	// Attested coverage also satisfies weaker required coverage levels ("goal_scoped", "selected").
	for _, reqCov := range []string{"selected", "goal_scoped", "attested"} {
		resp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
			Payload: mustJSON(t, FidesGatePayload{
				Action:   "evaluate",
				PinPath:  "pins/attested.json",
				Receipts: fidesReceiptsWireJSON(t, attRecs),
				Policy:   &FidesStandingPolicy{RequireCoverage: reqCov},
			}),
		})
		check(t, resp.Action == "admit" && resp.Data.(FidesGateResult).Admitted, "attested should satisfy %s: %+v", reqCov, resp)
	}

	// Verify no raw private material leaks into marshaled result (even with appeals).
	ac, proof, head := fidesTestAppeal(t, h1, nex.AppealUphold)
	dispPins, dispRecs := fidesMakeBatch(h1)
	dispPins.Appeals = []fides.AppealPin{{Case: ac, Head: head}}
	dispRecs.Appeals = []nex.AppealProof{proof}
	fidesWritePinFile(t, pinRoot, "pins/disputed.json", dispPins)
	dispResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
		Payload: mustJSON(t, FidesGatePayload{
			Action:   "evaluate",
			PinPath:  "pins/disputed.json",
			Receipts: fidesReceiptsWireJSON(t, dispRecs),
			Policy:   &FidesStandingPolicy{MinAccepted: fidesInt64(1), MaxDisputed: fidesInt64(1)},
		}),
	})
	rawOut := string(mustJSON(t, dispResp))
	check(t, !strings.Contains(rawOut, "Confidential dispute") && !strings.Contains(rawOut, "Secret rationale"), "private appeal text leaked into output: %s", rawOut)
}

func TestFidesGate_FailClosedNegativeFixtures(t *testing.T) {
	eng := NewFidesGateEngine()
	pinRoot := t.TempDir()
	outsideDir := t.TempDir()

	fx1 := fidesNewFixture(t, "google")
	fx2 := fidesNewFixture(t, "anthropic")
	h1 := fx1.handoff(t, 1, nex.TaskAccepted, false)
	h2 := fx2.handoff(t, 1, nex.TaskAccepted, false)
	selPins, selRecs := fidesMakeBatch(h1)
	_, selPinSHA := fidesWritePinFile(t, pinRoot, "pins/valid.json", selPins)

	// 1. Publisher-supplied inline pins MUST fail closed by default.
	t.Run("refuse_inline_publisher_pins", func(t *testing.T) {
		for name, payload := range map[string]FidesGatePayload{
			"inline_raw": {
				Action: "evaluate", Pins: mustJSON(t, selPins), Receipts: fidesReceiptsWireJSON(t, selRecs),
			},
			"inline_self_marked_test_only_on_prod_engine": {
				Action: "evaluate", Pins: mustJSON(t, selPins), TestOnlyInlinePins: true, Receipts: fidesReceiptsWireJSON(t, selRecs),
			},
			"inline_base64": {
				Action: "evaluate", PinsBase64: base64.StdEncoding.EncodeToString(mustJSON(t, selPins)), Receipts: fidesReceiptsWireJSON(t, selRecs),
			},
			"test_only_flag_without_pins": {
				Action: "evaluate", TestOnlyInlinePins: true, PinPath: "pins/valid.json", Receipts: fidesReceiptsWireJSON(t, selRecs),
			},
		} {
			resp, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
				Payload: mustJSON(t, payload),
			})
			check(t, err != nil && resp.Action == "fail_closed", "%s should fail closed: resp=%+v err=%v", name, resp, err)
		}

		// Publisher trying to smuggle "pins" inside untrusted receipts JSON must fail closed.
		smuggled := []byte(`{"handoffs":` + string(mustJSON(t, selRecs.Handoffs)) + `,"pins":` + string(mustJSON(t, selPins)) + `}`)
		resp, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
			Payload: mustJSON(t, FidesGatePayload{
				Action:   "evaluate",
				PinPath:  "pins/valid.json",
				Receipts: json.RawMessage(smuggled),
			}),
		})
		check(t, err != nil && resp.Action == "reject", "smuggled pins inside receipts must reject: resp=%+v err=%v", resp, err)

		// Test-only engine opt-in works ONLY when both AllowInlineTestPins and test_only_inline_pins are true and submit_review is false.
		testEng := NewFidesGateEngine()
		testEng.AllowInlineTestPins = true
		okResp := mustTurn(t, testEng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, FidesGatePayload{
				Action:             "evaluate",
				Pins:               mustJSON(t, selPins),
				TestOnlyInlinePins: true,
				Receipts:           fidesReceiptsWireJSON(t, selRecs),
				Policy:             &FidesStandingPolicy{MinAccepted: fidesInt64(1)},
			}),
		})
		check(t, okResp.Action == "admit" && okResp.Data.(FidesGateResult).PinSource == "test_only_inline_pins", "test-only inline pins: %+v", okResp)

		// Even with AllowInlineTestPins, missing payload flag, submit_review=true, or combining with pin_path fails closed.
		submitTrue := true
		for name, p := range map[string]FidesGatePayload{
			"missing_payload_flag": {Action: "evaluate", Pins: mustJSON(t, selPins), Receipts: fidesReceiptsWireJSON(t, selRecs)},
			"with_submit_review":   {Action: "evaluate", Pins: mustJSON(t, selPins), TestOnlyInlinePins: true, Receipts: fidesReceiptsWireJSON(t, selRecs), SubmitReview: &submitTrue, TaskName: "t1", ExpectedReportHash: "rh1"},
			"combined_with_path":   {Action: "evaluate", Pins: mustJSON(t, selPins), TestOnlyInlinePins: true, PinPath: "pins/valid.json", Receipts: fidesReceiptsWireJSON(t, selRecs)},
		} {
			_, err := testEng.HandleTurn(context.Background(), &mockSidecarClient{}, exthelper.ExecAuthEnvelope{SwarmID: "swm", WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
				Payload: mustJSON(t, p),
			})
			check(t, err != nil, "testEng %s must fail closed", name)
		}
	})

	// 2. Local pin file security hardening: os.OpenRoot + O_NOFOLLOW + SameFile + bounded size.
	t.Run("local_pin_file_hardening", func(t *testing.T) {
		outsidePin, _ := fidesWritePinFile(t, outsideDir, "outside.json", selPins)
		check(t, os.Symlink(outsidePin, filepath.Join(pinRoot, "escape-link.json")) == nil, "symlink outside")
		check(t, os.Symlink(filepath.Join(pinRoot, "pins", "valid.json"), filepath.Join(pinRoot, "internal-link.json")) == nil, "symlink internal")
		check(t, os.Symlink(filepath.Join(pinRoot, "pins"), filepath.Join(pinRoot, "dir-link")) == nil, "symlink dir")
		rootSymlink := filepath.Join(outsideDir, "root-link")
		check(t, os.Symlink(pinRoot, rootSymlink) == nil, "symlink root")
		check(t, os.WriteFile(filepath.Join(pinRoot, "empty.json"), nil, 0o600) == nil, "empty file")
		check(t, os.WriteFile(filepath.Join(pinRoot, "oversized.json"), bytes.Repeat([]byte(" "), maxFidesPinBytes+16), 0o600) == nil, "oversized file")
		fifoPath := filepath.Join(pinRoot, "pin.fifo")
		check(t, syscall.Mkfifo(fifoPath, 0o600) == nil, "mkfifo")

		for name, tc := range map[string]struct {
			root    string
			payload FidesGatePayload
		}{
			"traversal_dotdot":    {pinRoot, FidesGatePayload{Action: "validate_pins", PinPath: "../outside.json"}},
			"abs_in_pin_path":     {pinRoot, FidesGatePayload{Action: "validate_pins", PinPath: outsidePin}},
			"trusted_escape":      {pinRoot, FidesGatePayload{Action: "validate_pins", TrustedPinPath: outsidePin}},
			"symlink_escape":      {pinRoot, FidesGatePayload{Action: "validate_pins", PinPath: "escape-link.json"}},
			"symlink_internal":    {pinRoot, FidesGatePayload{Action: "validate_pins", PinPath: "internal-link.json"}},
			"symlink_parent_dir":  {pinRoot, FidesGatePayload{Action: "validate_pins", PinPath: "dir-link/valid.json"}},
			"symlink_root":        {rootSymlink, FidesGatePayload{Action: "validate_pins", PinPath: "pins/valid.json"}},
			"symlink_root_abs":    {rootSymlink, FidesGatePayload{Action: "validate_pins", TrustedPinPath: filepath.Join(pinRoot, "pins", "valid.json")}},
			"directory_as_pin":    {pinRoot, FidesGatePayload{Action: "validate_pins", PinPath: "pins"}},
			"empty_pin_file":      {pinRoot, FidesGatePayload{Action: "validate_pins", PinPath: "empty.json"}},
			"oversized_pin_file":  {pinRoot, FidesGatePayload{Action: "validate_pins", PinPath: "oversized.json"}},
			"fifo_pin_file":       {pinRoot, FidesGatePayload{Action: "validate_pins", PinPath: "pin.fifo"}},
			"missing_pin_file":    {pinRoot, FidesGatePayload{Action: "validate_pins", PinPath: "pins/missing.json"}},
			"sha256_mismatch":     {pinRoot, FidesGatePayload{Action: "validate_pins", PinPath: "pins/valid.json", ExpectedPinSHA256: strings.Repeat("0", 64)}},
			"backslash_path":      {pinRoot, FidesGatePayload{Action: "validate_pins", PinPath: `pins\valid.json`}},
			"missing_root":        {"", FidesGatePayload{Action: "validate_pins", PinPath: "pins/valid.json"}},
			"relative_standalone": {"", FidesGatePayload{Action: "validate_pins", TrustedPinPath: "pins/valid.json"}},
			"both_pin_paths":      {pinRoot, FidesGatePayload{Action: "validate_pins", PinPath: "pins/valid.json", TrustedPinPath: filepath.Join(pinRoot, "pins", "valid.json")}},
		} {
			resp, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: tc.root}, exthelper.TurnRequest{
				Payload: mustJSON(t, tc.payload),
			})
			check(t, err != nil && resp.Action == "fail_closed", "hardening %s unexpectedly passed: resp=%+v err=%v", name, resp, err)
		}
	})

	// 3. Fides cryptographic & pin invariant negative fixtures.
	t.Run("fides_pin_and_crypto_invariants", func(t *testing.T) {
		// Missing HandoffPin (2 receipts supplied, only 1 pinned).
		_, twoRecs := fidesMakeBatch(h1, h2)
		resp, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
			Payload: mustJSON(t, FidesGatePayload{Action: "evaluate", PinPath: "pins/valid.json", Receipts: fidesReceiptsWireJSON(t, twoRecs)}),
		})
		check(t, err != nil && resp.Action == "reject" && resp.Data.(FidesGateResult).Standing == nil, "missing HandoffPin: resp=%+v err=%v", resp, err)

		// Extra HandoffPin (2 pins, only 1 receipt supplied).
		twoPins, _ := fidesMakeBatch(h1, h2)
		fidesWritePinFile(t, pinRoot, "pins/two.json", twoPins)
		resp, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
			Payload: mustJSON(t, FidesGatePayload{Action: "evaluate", PinPath: "pins/two.json", Receipts: fidesReceiptsWireJSON(t, selRecs)}),
		})
		check(t, err != nil && resp.Action == "reject" && resp.Data.(FidesGateResult).Standing == nil, "extra HandoffPin: resp=%+v err=%v", resp, err)

		// Duplicate HandoffPin in pin file.
		dupPins := fides.Pins{SubjectID: selPins.SubjectID, Handoffs: []fides.HandoffPin{selPins.Handoffs[0], selPins.Handoffs[0]}}
		fidesWritePinFile(t, pinRoot, "pins/dup.json", dupPins)
		resp, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
			Payload: mustJSON(t, FidesGatePayload{Action: "evaluate", PinPath: "pins/dup.json", Receipts: fidesReceiptsWireJSON(t, selRecs)}),
		})
		check(t, err != nil && resp.Action == "fail_closed" && strings.Contains(err.Error(), "duplicate handoff pin"), "duplicate HandoffPin: resp=%+v err=%v", resp, err)

		// GoalPin without signed GoalPlan.
		plan := fx1.plan(t)
		goalPinOnly := selPins
		goalPinOnly.Goal = &fides.GoalPin{GoalID: plan.Spec.ID(), PlanHead: plan.Head}
		fidesWritePinFile(t, pinRoot, "pins/goal-only.json", goalPinOnly)
		resp, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
			Payload: mustJSON(t, FidesGatePayload{Action: "evaluate", PinPath: "pins/goal-only.json", Receipts: fidesReceiptsWireJSON(t, selRecs)}),
		})
		check(t, err != nil && resp.Action == "reject" && resp.Data.(FidesGateResult).Standing == nil, "GoalPin without GoalPlan: resp=%+v err=%v", resp, err)

		// Signed GoalPlan without GoalPin.
		planOnlyRecs := selRecs
		planOnlyRecs.Plan = &plan
		resp, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
			Payload: mustJSON(t, FidesGatePayload{Action: "evaluate", PinPath: "pins/valid.json", Receipts: fidesReceiptsWireJSON(t, planOnlyRecs)}),
		})
		check(t, err != nil && resp.Action == "reject" && resp.Data.(FidesGateResult).Standing == nil, "GoalPlan without GoalPin: resp=%+v err=%v", resp, err)

		// CompletenessAttestation without independent AttestationPin.
		observer := fidesNewActor(t)
		scopeHash := nex.Hash("unpinned-scope")
		att, err := fides.IssueAttestation(selPins, selRecs, scopeHash, 1, observer.key)
		check(t, err == nil, "IssueAttestation: %v", err)
		unpinnedRecs := selRecs
		unpinnedRecs.Attestation = &att
		resp, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
			Payload: mustJSON(t, FidesGatePayload{Action: "evaluate", PinPath: "pins/valid.json", Receipts: fidesReceiptsWireJSON(t, unpinnedRecs)}),
		})
		check(t, err != nil && resp.Action == "reject" && resp.Data.(FidesGateResult).Standing == nil, "unpinned CompletenessAttestation: resp=%+v err=%v", resp, err)

		// AttestationPin without CompletenessAttestation.
		attPin := att.Pin()
		attPinOnly := selPins
		attPinOnly.Attestation = &attPin
		fidesWritePinFile(t, pinRoot, "pins/att-pin-only.json", attPinOnly)
		resp, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
			Payload: mustJSON(t, FidesGatePayload{Action: "evaluate", PinPath: "pins/att-pin-only.json", Receipts: fidesReceiptsWireJSON(t, selRecs)}),
		})
		check(t, err != nil && resp.Action == "reject" && resp.Data.(FidesGateResult).Standing == nil, "AttestationPin without attestation: resp=%+v err=%v", resp, err)

		// Attestor reusing subject or participant (witness / owner) Ed25519 signing key via encryption-key alias!
		baseStanding, err := fides.ComputeStanding(selPins, selRecs)
		check(t, err == nil, "ComputeStanding base: %v", err)
		for roleName, reusedKey := range map[string]nex.Identity{
			"subject_worker_alias": fx1.worker.key,
			"witness_alias":        fx1.witness.key,
			"authority_alias":      fx1.owner.key,
		} {
			freshEnc, err := nex.NewIdentity()
			check(t, err == nil, "freshEnc: %v", err)
			alias := freshEnc
			alias.Signing = reusedKey.Signing
			aliasPub, err := alias.Public()
			check(t, err == nil, "aliasPub: %v", err)
			reusedPub, err := reusedKey.Public()
			check(t, err == nil, "reusedPub: %v", err)
			check(t, aliasPub.ID() != reusedPub.ID(), "%s must have distinct public ID", roleName)

			forgedAtt := fidesForgeAliasAttestation(t, baseStanding, nex.Hash("alias-"+roleName), 1, alias)
			forgedPin := forgedAtt.Pin()
			aliasPins := selPins
			aliasPins.Attestation = &forgedPin
			aliasRecs := selRecs
			aliasRecs.Attestation = &forgedAtt
			pinFile := fmt.Sprintf("pins/alias-%s.json", roleName)
			fidesWritePinFile(t, pinRoot, pinFile, aliasPins)

			resp, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
				Payload: mustJSON(t, FidesGatePayload{
					Action:   "evaluate",
					PinPath:  pinFile,
					Receipts: fidesReceiptsWireJSON(t, aliasRecs),
					Policy:   &FidesStandingPolicy{RequireCoverage: "attested"},
				}),
			})
			check(t, err != nil && resp.Action == "reject" && resp.Data.(FidesGateResult).Standing == nil,
				"attestor key-alias reuse (%s) must fail closed: resp=%+v err=%v", roleName, resp, err)
		}

		// Tampered standing in verify_standing must fail closed.
		inflated := baseStanding
		inflated.Accepted++
		resp, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
			Payload: mustJSON(t, FidesGatePayload{
				Action:           "verify_standing",
				PinPath:          "pins/valid.json",
				Receipts:         fidesReceiptsWireJSON(t, selRecs),
				ExpectedStanding: mustJSON(t, inflated),
			}),
		})
		check(t, err != nil && resp.Action == "reject", "inflated expected_standing must reject: resp=%+v err=%v", resp, err)

		// Tampered V3 handoff review (or retired V2 handoff JSON) must fail closed without mutating h1.
		tampered := h1
		tampered.Transcript.Stages = slices.Clone(h1.Transcript.Stages)
		tampered.Transcript.Stages[0].Reviews = slices.Clone(h1.Transcript.Stages[0].Reviews)
		tampered.Transcript.Stages[0].Reviews[0].Approve = false
		_, badV3Recs := fidesMakeBatch(tampered)
		resp, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
			Payload: mustJSON(t, FidesGatePayload{
				Action:   "evaluate",
				PinPath:  "pins/valid.json",
				Receipts: fidesReceiptsWireJSON(t, badV3Recs),
			}),
		})
		check(t, err != nil && resp.Action == "reject" && resp.Data.(FidesGateResult).Standing == nil, "tampered V3 review must reject: resp=%+v err=%v", resp, err)

		legacyV2Handoff := []byte(`{"handoffs":[{"Task":{},"Claim":{},"ClaimSignature":"AA==","Protocol":{},"Result":{}}]}`)
		resp, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
			Payload: mustJSON(t, FidesGatePayload{
				Action:   "evaluate",
				PinPath:  "pins/valid.json",
				Receipts: json.RawMessage(legacyV2Handoff),
			}),
		})
		check(t, err != nil && resp.Action == "reject" && resp.Data.(FidesGateResult).Standing == nil, "retired V2 handoff JSON must fail closed: resp=%+v err=%v", resp, err)
	})

	// 4. Policy threshold rejections (insufficient coverage/standing).
	t.Run("policy_threshold_rejections", func(t *testing.T) {
		// Selected coverage rejected when goal_scoped or attested is required.
		for _, reqCov := range []string{"goal_scoped", "attested"} {
			resp, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
				Payload: mustJSON(t, FidesGatePayload{
					Action:   "evaluate",
					PinPath:  "pins/valid.json",
					Receipts: fidesReceiptsWireJSON(t, selRecs),
					Policy:   &FidesStandingPolicy{RequireCoverage: reqCov},
				}),
			})
			check(t, err != nil && resp.Action == "reject", "selected when %s required: resp=%+v err=%v", reqCov, resp, err)
			res := resp.Data.(FidesGateResult)
			check(t, !res.Passed && !res.Admitted && res.Dissent && len(res.Violations) == 1 && strings.Contains(res.Violations[0], "coverage"), "violations: %+v", res)
		}

		// GoalScoped coverage rejected when attested is required.
		plan := fx1.plan(t)
		goalPins := selPins
		goalPins.Goal = &fides.GoalPin{GoalID: plan.Spec.ID(), PlanHead: plan.Head}
		goalRecs := selRecs
		goalRecs.Plan = &plan
		fidesWritePinFile(t, pinRoot, "pins/goal-check.json", goalPins)
		resp, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
			Payload: mustJSON(t, FidesGatePayload{
				Action:   "evaluate",
				PinPath:  "pins/goal-check.json",
				Receipts: fidesReceiptsWireJSON(t, goalRecs),
				Policy:   &FidesStandingPolicy{RequireCoverage: "attested"},
			}),
		})
		check(t, err != nil && resp.Action == "reject", "goal_scoped when attested required: resp=%+v err=%v", resp, err)

		// min_accepted, min_witness_families, max_disputed=0, require_publication violations.
		ac, proof, head := fidesTestAppeal(t, h1, nex.AppealRemand)
		dispPins, dispRecs := fidesMakeBatch(h1)
		dispPins.Appeals = []fides.AppealPin{{Case: ac, Head: head}}
		dispRecs.Appeals = []nex.AppealProof{proof}
		fidesWritePinFile(t, pinRoot, "pins/disputed-fail.json", dispPins)

		for name, tc := range map[string]struct {
			pin  string
			recs fides.Receipts
			pol  FidesStandingPolicy
			want string
		}{
			"min_accepted":         {"pins/valid.json", selRecs, FidesStandingPolicy{MinAccepted: fidesInt64(2)}, "min_accepted"},
			"min_witness_families": {"pins/valid.json", selRecs, FidesStandingPolicy{MinWitnessFamilies: fidesInt64(2)}, "min_witness_families"},
			"max_disputed_zero":    {"pins/disputed-fail.json", dispRecs, FidesStandingPolicy{MaxDisputed: fidesInt64(0)}, "max_disputed"},
			"require_publication":  {"pins/valid.json", selRecs, FidesStandingPolicy{RequirePublication: true}, "publication"},
		} {
			r, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
				Payload: mustJSON(t, FidesGatePayload{
					Action:   "evaluate",
					PinPath:  tc.pin,
					Receipts: fidesReceiptsWireJSON(t, tc.recs),
					Policy:   &tc.pol,
				}),
			})
			check(t, err != nil && r.Action == "reject" && strings.Contains(err.Error(), tc.want), "policy %s: resp=%+v err=%v", name, r, err)
		}

		// Invalid policy definitions fail closed.
		for name, badPol := range map[string]FidesStandingPolicy{
			"negative_min_accepted": {MinAccepted: fidesInt64(-1)},
			"negative_max_disputed": {MaxDisputed: fidesInt64(-1)},
			"negative_families":     {MinWitnessFamilies: fidesInt64(-2)},
			"unknown_coverage":      {RequireCoverage: "full"},
			"uppercase_coverage":    {RequireCoverage: "ATTESTED"},
		} {
			_, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
				Payload: mustJSON(t, FidesGatePayload{
					Action:   "evaluate",
					PinPath:  "pins/valid.json",
					Receipts: fidesReceiptsWireJSON(t, selRecs),
					Policy:   &badPol,
				}),
			})
			check(t, err != nil, "bad policy %s unexpectedly accepted", name)
		}
	})

	// 5. Strict JSON & envelope fail-closed checks.
	t.Run("strict_json_and_envelope", func(t *testing.T) {
		submitTrue := true
		deepNest := json.RawMessage(strings.Repeat(`{"a":`, 66) + `1` + strings.Repeat(`}`, 66))
		dupReceipts := []byte(`{"handoffs":[],"Handoffs":[]}`)
		check(t, os.WriteFile(filepath.Join(pinRoot, "pins", "unknown-key.json"), []byte(`{"subject_id":"`+selPins.SubjectID+`","handoffs":`+string(mustJSON(t, selPins.Handoffs))+`,"extra":1}`), 0o600) == nil, "write unknown-key pin")
		check(t, os.WriteFile(filepath.Join(pinRoot, "pins", "dup-key.json"), []byte(`{"subject_id":"`+selPins.SubjectID+`","subject_id":"`+selPins.SubjectID+`","handoffs":`+string(mustJSON(t, selPins.Handoffs))+`}`), 0o600) == nil, "write dup-key pin")

		for name, raw := range map[string]json.RawMessage{
			"empty_payload":     nil,
			"empty_object":      json.RawMessage(`{}`),
			"unknown_action":    json.RawMessage(`{"action":"bogus"}`),
			"unknown_outer_key": json.RawMessage(`{"action":"validate_pins","pin_path":"pins/valid.json","extra":true}`),
			"dup_outer_key":     json.RawMessage(`{"action":"validate_pins","action":"evaluate"}`),
			"upper_outer_key":   json.RawMessage(`{"Action":"validate_pins"}`),
			"trailing_json":     json.RawMessage(`{"action":"validate_pins","pin_path":"pins/valid.json"} {}`),
			"invalid_utf8":      json.RawMessage(append([]byte{0xff, 0xfe}, []byte(`{"action":"validate_pins"}`)...)),
			"excess_nesting":    deepNest,
			"action_and_checks": json.RawMessage(`{"action":"evaluate","checks":[{"kind":"artifact_check","inline_content":"ok"}]}`),
			"checks_and_pin":    json.RawMessage(`{"pin_path":"pins/valid.json","checks":[{"kind":"artifact_check","inline_content":"ok"}]}`),
			"validate_w_review": mustJSON(t, FidesGatePayload{Action: "validate_pins", PinPath: "pins/valid.json", SubmitReview: &submitTrue}),
			"missing_rep_hash":  mustJSON(t, FidesGatePayload{Action: "evaluate", PinPath: "pins/valid.json", Receipts: fidesReceiptsWireJSON(t, selRecs), SubmitReview: &submitTrue, TaskName: "t1"}),
			"bad_pin_sha":       mustJSON(t, FidesGatePayload{Action: "evaluate", PinPath: "pins/valid.json", ExpectedPinSHA256: "ABC", Receipts: fidesReceiptsWireJSON(t, selRecs)}),
			"bad_rec_sha":       mustJSON(t, FidesGatePayload{Action: "evaluate", PinPath: "pins/valid.json", ExpectedReceiptsSHA256: "xyz", Receipts: fidesReceiptsWireJSON(t, selRecs)}),
			"dup_case_receipts": mustJSON(t, FidesGatePayload{Action: "evaluate", PinPath: "pins/valid.json", Receipts: json.RawMessage(dupReceipts)}),
			"unknown_pin_field": mustJSON(t, FidesGatePayload{Action: "validate_pins", PinPath: "pins/unknown-key.json"}),
			"dup_pin_field":     mustJSON(t, FidesGatePayload{Action: "validate_pins", PinPath: "pins/dup-key.json"}),
			"missing_pin_and_r": mustJSON(t, FidesGatePayload{Action: "evaluate", ExpectedPinSHA256: selPinSHA}),
		} {
			_, err := eng.HandleTurn(context.Background(), &mockSidecarClient{}, exthelper.ExecAuthEnvelope{SwarmID: "swm-f", WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
				SwarmID: "swm-f", TaskName: "t1", Payload: raw,
			})
			check(t, err != nil, "envelope case %s unexpectedly passed", name)
		}
	})
}

func TestFidesGate_WitnessReviewFlowAndInterruption(t *testing.T) {
	eng := NewFidesGateEngine()
	pinRoot := t.TempDir()
	const reportHash = "report-hash-fides-gen1"

	observer := fidesNewActor(t)
	fx := fidesNewFixture(t, "google")
	h := fx.handoff(t, 1, nex.TaskAccepted, false)
	selPins, selRecs := fidesMakeBatch(h)
	fidesWritePinFile(t, pinRoot, "pins/selected.json", selPins)

	att, err := fides.IssueAttestation(selPins, selRecs, nex.Hash("witness-scope"), 1, observer.key)
	check(t, err == nil, "IssueAttestation: %v", err)
	attPin := att.Pin()
	attPins := selPins
	attPins.Attestation = &attPin
	attRecs := selRecs
	attRecs.Attestation = &att
	fidesWritePinFile(t, pinRoot, "pins/attested.json", attPins)

	attRecsBytes := fidesReceiptsWireJSON(t, attRecs)
	selRecsBytes := fidesReceiptsWireJSON(t, selRecs)

	makeArtifactResp := func(raw []byte, digest string, truncated bool) *exthelper.MCPCallResult {
		if digest == "" {
			digest = sha256Hex(raw)
		}
		return &exthelper.MCPCallResult{
			StructuredContent: map[string]any{
				"content":   string(raw),
				"digest":    digest,
				"truncated": truncated,
			},
		}
	}

	// 1. Live MCP witness review for evaluate: approve, coverage dissent, unpinned attestation dissent,
	//    truncated artifact dissent, bad digest artifact dissent.
	for _, tc := range []struct {
		name         string
		pinPath      string
		policy       FidesStandingPolicy
		artifactBody []byte
		digest       string
		truncated    bool
		wantAction   string
		wantDissent  bool
	}{
		{"attested_approve", "pins/attested.json", FidesStandingPolicy{MinAccepted: fidesInt64(1), MaxDisputed: fidesInt64(0), MinWitnessFamilies: fidesInt64(1), RequireCoverage: "attested"}, attRecsBytes, "", false, "approve", false},
		{"selected_when_attested_dissent", "pins/selected.json", FidesStandingPolicy{RequireCoverage: "attested"}, selRecsBytes, "", false, "dissent", true},
		{"unpinned_attestation_dissent", "pins/selected.json", FidesStandingPolicy{RequireCoverage: "selected"}, attRecsBytes, "", false, "dissent", true},
		{"truncated_receipts_dissent", "pins/attested.json", FidesStandingPolicy{RequireCoverage: "attested"}, attRecsBytes, "", true, "dissent", true},
		{"bad_digest_receipts_dissent", "pins/attested.json", FidesStandingPolicy{RequireCoverage: "attested"}, attRecsBytes, strings.Repeat("a", 64), false, "dissent", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli := &mockSidecarClient{
				mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
					switch tool {
					case "nex_artifact_read":
						check(t, args["slot"] == FidesReceiptsSlot, "slot = %v", args["slot"])
						return makeArtifactResp(tc.artifactBody, tc.digest, tc.truncated), nil
					case "nex_witness_review":
						check(t, args["swarm_id"] == "swm-fides" && args["task_name"] == "release-gate", "review target: %+v", args)
						check(t, args["expected_report_hash"] == reportHash, "expected_report_hash = %v", args["expected_report_hash"])
						check(t, args["dissent"] == tc.wantDissent, "dissent = %v want %v", args["dissent"], tc.wantDissent)
						check(t, args["park"] == true, "park not forwarded: %+v", args)
						return &exthelper.MCPCallResult{}, nil
					default:
						t.Fatalf("unexpected tool %q", tool)
						return nil, nil
					}
				},
			}
			pol := tc.policy
			resp := mustTurn(t, eng, cli, exthelper.ExecAuthEnvelope{SwarmID: "swm-fides", WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
				TaskName: "release-gate",
				Park:     true,
				Payload: mustJSON(t, FidesGatePayload{
					Action:             "evaluate",
					PinPath:            tc.pinPath,
					ExpectedReportHash: reportHash,
					Policy:             &pol,
				}),
			})
			res := resp.Data.(FidesGateResult)
			check(t, resp.Action == tc.wantAction && resp.MCPCalls == 2 && res.ReviewSubmitted && res.Dissent == tc.wantDissent && res.Passed == !tc.wantDissent,
				"%s: resp=%+v res=%+v", tc.name, resp, res)
		})
	}

	// Missing/untrusted local pin file must fail closed BEFORE reading artifacts or submitting nex_witness_review.
	t.Run("missing_pin_never_submits_review", func(t *testing.T) {
		mcpCalled := 0
		cli := &mockSidecarClient{
			mcpHandler: func(tool string, _ map[string]any) (*exthelper.MCPCallResult, error) {
				mcpCalled++
				t.Fatalf("unexpected MCP call %q when local pin file failed", tool)
				return nil, nil
			},
		}
		resp, err := eng.HandleTurn(context.Background(), cli, exthelper.ExecAuthEnvelope{SwarmID: "swm-fides", WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
			TaskName: "release-gate",
			Payload: mustJSON(t, FidesGatePayload{
				Action:             "evaluate",
				PinPath:            "pins/does-not-exist.json",
				ExpectedReportHash: reportHash,
			}),
		})
		check(t, err != nil && resp.Action == "fail_closed" && mcpCalled == 0 && !resp.Data.(FidesGateResult).ReviewSubmitted, "resp=%+v err=%v", resp, err)
	})

	// 2. Interruption on each side of the nex_witness_review state-visibility boundary & consistent retry recovery.
	t.Run("interruption_before_and_during_review", func(t *testing.T) {
		cancelledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		reviewCalls := 0
		preCancelCli := &mockSidecarClient{
			mcpHandler: func(tool string, _ map[string]any) (*exthelper.MCPCallResult, error) {
				if tool == "nex_witness_review" {
					reviewCalls++
					t.Fatal("nex_witness_review must not run when context is already cancelled")
				}
				return makeArtifactResp(attRecsBytes, "", false), nil
			},
		}
		turnReq := exthelper.TurnRequest{
			TaskName: "gate-retry",
			Payload: mustJSON(t, FidesGatePayload{
				Action:             "evaluate",
				PinPath:            "pins/attested.json",
				ExpectedReportHash: reportHash,
				Receipts:           attRecsBytes,
				Policy:             &FidesStandingPolicy{MinAccepted: fidesInt64(1), RequireCoverage: "attested"},
			}),
		}
		resp, err := eng.HandleTurn(cancelledCtx, preCancelCli, exthelper.ExecAuthEnvelope{SwarmID: "swm-fides", WorkspaceRoot: pinRoot}, turnReq)
		check(t, errors.Is(err, context.Canceled) && resp.Action == "review_failed" && reviewCalls == 0, "pre-cancel: resp=%+v err=%v", resp, err)
		check(t, !resp.Data.(FidesGateResult).ReviewSubmitted, "pre-cancel must not set ReviewSubmitted")

		// Failure during nex_witness_review RPC leaves ReviewSubmitted=false; retry yields one consistent commit.
		attempt := 0
		var assessments []string
		flakyCli := &mockSidecarClient{
			mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
				check(t, tool == "nex_witness_review" && args["expected_report_hash"] == reportHash, "unexpected call: %s %+v", tool, args)
				assessments = append(assessments, args["assessment"].(string))
				attempt++
				if attempt == 1 {
					return nil, errors.New("transient sidecar disconnect")
				}
				return &exthelper.MCPCallResult{}, nil
			},
		}
		failResp, err := eng.HandleTurn(context.Background(), flakyCli, exthelper.ExecAuthEnvelope{SwarmID: "swm-fides", WorkspaceRoot: pinRoot}, turnReq)
		check(t, err != nil && failResp.Action == "review_failed" && !failResp.Data.(FidesGateResult).ReviewSubmitted, "first attempt: resp=%+v err=%v", failResp, err)

		okResp := mustTurn(t, eng, flakyCli, exthelper.ExecAuthEnvelope{SwarmID: "swm-fides", WorkspaceRoot: pinRoot}, turnReq)
		okRes := okResp.Data.(FidesGateResult)
		check(t, okResp.Action == "approve" && okRes.ReviewSubmitted && okRes.Coverage == fides.Attested, "retry: resp=%+v res=%+v", okResp, okRes)
		check(t, len(assessments) == 2 && assessments[0] == assessments[1], "retry assessment drifted: %q vs %q", assessments[0], assessments[1])
	})

	// 3. Managed artifact_check contract (mirrors extcheck/cli.go and deliverExecutableReview).
	t.Run("managed_artifact_checks_and_narrow_capabilities", func(t *testing.T) {
		submitFalse := false
		probeResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: json.RawMessage(`{"checks":[{"kind":"artifact_check","inline_content":"ok","must_contain":["ok"]}],"submit_review":false}`),
		})
		check(t, probeResp.Action == "approve" && probeResp.Data.(GateWitnessResult).Passed, "extcheck CLI probe failed: %+v", probeResp)

		// Command, file_exists, json_valid, and path-based artifact_check are rejected fail-closed.
		narrowResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, FidesGatePayload{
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

		// Managed MCP artifact_check match and mismatch submit expected_report_hash-bound review.
		const sample = "managed-fides-artifact"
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
						return makeArtifactResp([]byte(sample), sampleDigest, false), nil
					case "nex_witness_review":
						check(t, args["expected_report_hash"] == reportHash && args["dissent"] == mismatch, "review args=%+v", args)
						return &exthelper.MCPCallResult{}, nil
					default:
						t.Fatalf("unexpected tool %q", tool)
						return nil, nil
					}
				},
			}
			r := mustTurn(t, eng, cli, exthelper.ExecAuthEnvelope{SwarmID: "swm-chk"}, exthelper.TurnRequest{
				TaskName: "chk-task",
				Payload: mustJSON(t, FidesGatePayload{
					ExpectedReportHash: reportHash,
					Checks:             []GateCheckSpec{{Name: "digest", Kind: "artifact_check", Slot: "output", ExpectedSHA256: wantDigest}},
				}),
			})
			gr := r.Data.(GateWitnessResult)
			check(t, gr.ReviewSubmitted && gr.Dissent == mismatch, "managed check mismatch=%v: %+v", mismatch, gr)
		}
	})
}

func TestFidesCLI_FlagsOneshotNDJSONAndDescriptor(t *testing.T) {
	eng := NewFidesGateEngine()
	pinRoot := t.TempDir()

	observer := fidesNewActor(t)
	fx := fidesNewFixture(t, "google")
	h := fx.handoff(t, 1, nex.TaskAccepted, false)
	pins, recs := fidesMakeBatch(h)
	att, err := fides.IssueAttestation(pins, recs, nex.Hash("cli-scope"), 1, observer.key)
	check(t, err == nil, "IssueAttestation: %v", err)
	attPin := att.Pin()
	pins.Attestation = &attPin
	recs.Attestation = &att
	pinFile, _ := fidesWritePinFile(t, pinRoot, "pins.json", pins)
	recsJSON := fidesReceiptsWireJSON(t, recs)

	// 1. Validate exthelper.RunCLI flags & --oneshot behavior.
	var out, errBuf bytes.Buffer
	code := exthelper.RunCLI("nectere-fides-gate", eng, []string{"--version"}, strings.NewReader(""), &out, &errBuf)
	check(t, code == 0 && strings.HasPrefix(out.String(), "nectere-fides-gate ") && len(strings.Fields(out.String())) == 2, "--version: code=%d out=%q err=%q", code, out.String(), errBuf.String())

	out.Reset()
	errBuf.Reset()
	code = exthelper.RunCLI("nectere-fides-gate", eng, []string{"--unsupported-nectere-flag"}, strings.NewReader(""), &out, &errBuf)
	check(t, code == 2, "unknown flag exit = %d want 2", code)

	// --oneshot malformed JSON -> exit 1.
	out.Reset()
	errBuf.Reset()
	code = exthelper.RunCLI("nectere-fides-gate", eng, []string{"--oneshot"}, strings.NewReader("{"), &out, &errBuf)
	check(t, code == 1, "--oneshot bad frame exit = %d want 1", code)
	var badMsg exthelper.OutgoingMessage
	check(t, json.Unmarshal(out.Bytes(), &badMsg) == nil && !badMsg.OK && badMsg.ZeroLLMTokens && badMsg.Agent == "fides-standing-gate", "bad frame reply: %+v", badMsg)

	// --oneshot inline publisher pins -> exit 1 (fail closed).
	out.Reset()
	errBuf.Reset()
	inlineTurn := must[[]byte](t)(json.Marshal(exthelper.IncomingMessage{
		ID: "bad-inline", Type: "turn",
		Payload: mustJSON(t, FidesGatePayload{Action: "evaluate", Pins: mustJSON(t, pins), TestOnlyInlinePins: true, Receipts: recsJSON}),
	}))
	code = exthelper.RunCLI("nectere-fides-gate", eng, []string{"--oneshot"}, bytes.NewReader(inlineTurn), &out, &errBuf)
	check(t, code == 1, "--oneshot inline pins exit = %d want 1", code)

	// --oneshot valid attested standing with local pin file -> exit 0.
	out.Reset()
	errBuf.Reset()
	goodTurn := must[[]byte](t)(json.Marshal(exthelper.IncomingMessage{
		ID: "eval-1", Type: "turn",
		Payload: mustJSON(t, FidesGatePayload{
			Action:         "evaluate",
			TrustedPinPath: pinFile,
			Receipts:       recsJSON,
			Policy:         &FidesStandingPolicy{MinAccepted: fidesInt64(1), MaxDisputed: fidesInt64(0), MinWitnessFamilies: fidesInt64(1), RequireCoverage: "attested"},
		}),
	}))
	code = exthelper.RunCLI("nectere-fides-gate", eng, []string{"--oneshot"}, bytes.NewReader(goodTurn), &out, &errBuf)
	check(t, code == 0, "--oneshot valid evaluate exit = %d out=%s err=%s", code, out.String(), errBuf.String())
	var okEnv struct {
		ID            string          `json:"id"`
		Type          string          `json:"type"`
		OK            bool            `json:"ok"`
		Agent         string          `json:"agent"`
		ZeroLLMTokens bool            `json:"zero_llm_tokens"`
		Data          FidesGateResult `json:"data"`
	}
	check(t, json.Unmarshal(out.Bytes(), &okEnv) == nil && okEnv.OK && okEnv.ZeroLLMTokens && okEnv.Agent == "fides-standing-gate", "oneshot env: %+v", okEnv)
	check(t, okEnv.Data.Admitted && okEnv.Data.Coverage == fides.Attested && okEnv.Data.Standing.Accepted == 1, "oneshot result: %+v", okEnv.Data)

	// 2. Compile and run the real cmd/nectere-fides-gate binary over NDJSON stdio (matching extcheck/cli.go).
	binPath := filepath.Join(t.TempDir(), "nectere-fides-gate")
	buildCmd := exec.Command("go", "build", "-o", binPath, "../cmd/nectere-fides-gate")
	if bOut, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("build cmd/nectere-fides-gate: %v\n%s", bErr, bOut)
	}

	var stream bytes.Buffer
	stream.WriteString("{\n")
	enc := json.NewEncoder(&stream)
	for _, msg := range []exthelper.IncomingMessage{
		{ID: "p1", Type: "ping"},
		{ID: "c1", Type: "turn", Payload: json.RawMessage(`{"checks":[{"kind":"artifact_check","inline_content":"ok","must_contain":["ok"]}],"submit_review":false}`)},
		{ID: "e1", Type: "turn", WorkspaceRoot: pinRoot, Payload: mustJSON(t, FidesGatePayload{
			Action:   "evaluate",
			PinPath:  "pins.json",
			Receipts: recsJSON,
			Policy:   &FidesStandingPolicy{MinAccepted: fidesInt64(1), RequireCoverage: "attested"},
		})},
		{ID: "s1", Type: "shutdown"},
	} {
		check(t, enc.Encode(msg) == nil, "encode stream msg")
	}
	runCmd := exec.Command(binPath)
	runCmd.Stdin = &stream
	stdout, err := runCmd.Output()
	check(t, err == nil, "run nectere-fides-gate NDJSON: %v", err)

	scan := bufio.NewScanner(bytes.NewReader(stdout))
	scan.Buffer(nil, exthelper.MaxProtocolLineBytes)
	wantFrames := []struct {
		id, typ string
		ok      bool
	}{
		{"", "error", false},
		{"p1", "pong", true},
		{"c1", "turn_result", true},
		{"e1", "turn_result", true},
		{"s1", "shutdown_ack", true},
	}
	for i, w := range wantFrames {
		check(t, scan.Scan(), "missing stdout frame %d", i)
		var got exthelper.OutgoingMessage
		check(t, json.Unmarshal(scan.Bytes(), &got) == nil, "parse frame %d", i)
		check(t, got.ID == w.id && got.Type == w.typ && got.OK == w.ok && got.ZeroLLMTokens && got.Agent == "fides-standing-gate", "frame %d: got=%+v want=%+v", i, got, w)
		if w.typ == "pong" {
			check(t, got.ProtocolVersion == exthelper.ProtocolVersion, "pong protocol version = %d", got.ProtocolVersion)
		}
	}
	check(t, !scan.Scan() && scan.Err() == nil, "unexpected trailing NDJSON output")

	// 3. Verify package descriptor conforms to BindExtension / extcheck witness requirements.
	descRaw, err := os.ReadFile(filepath.Join("..", "packages", "fides-standing-gate", "agents", "fides-standing-gate", "agent.json"))
	check(t, err == nil, "read agent.json: %v", err)
	var desc struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		MainAgent   bool   `json:"main_agent"`
		Subagent    bool   `json:"subagent"`
		Hidden      bool   `json:"hidden"`
		DefaultRole string `json:"default_role"`
		CommandSpec struct {
			Command string `json:"command"`
		} `json:"command_spec"`
	}
	check(t, json.Unmarshal(descRaw, &desc) == nil, "parse agent.json")
	check(t, desc.Name == "fides-standing-gate" && !desc.MainAgent && desc.Subagent && desc.Hidden && desc.DefaultRole == "verifier" && desc.CommandSpec.Command == "bin/nectere-fides-gate",
		"unexpected agent.json descriptor: %+v", desc)
}

func TestFidesGate_OfflineReplayMatrix_ApprovedIncompleteAlteredDisputed(t *testing.T) {
	eng := NewFidesGateEngine()
	pinRoot := t.TempDir()

	// 1. Approved evidence.
	fxOK := fidesNewFixture(t, "google")
	hOK := fxOK.handoff(t, 1, nex.TaskAccepted, false)
	okPins, okRecs := fidesMakeBatch(hOK)
	fidesWritePinFile(t, pinRoot, "pins/ok.json", okPins)
	okResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
		Payload: mustJSON(t, FidesGatePayload{
			Action:   "evaluate",
			PinPath:  "pins/ok.json",
			Receipts: fidesReceiptsWireJSON(t, okRecs),
			Policy:   &FidesStandingPolicy{MinAccepted: fidesInt64(1), MaxIncomplete: fidesInt64(0), MaxDisputed: fidesInt64(0)},
		}),
	})
	okRes := okResp.Data.(FidesGateResult)
	check(t, okResp.Action == "admit" && okRes.Passed && okRes.Admitted && !okRes.Dissent, "approved: resp=%+v res=%+v", okResp, okRes)
	check(t, okRes.Standing != nil && okRes.Standing.Accepted == 1 && okRes.Standing.Incomplete == 0 && okRes.Standing.Disputed == 0, "approved standing: %+v", okRes.Standing)

	// 2. Incomplete evidence (TaskIncomplete handoff rejected when max_incomplete=0, admitted when max_incomplete=1).
	fxInc := fidesNewFixture(t, "google")
	hInc := fxInc.handoff(t, 1, nex.TaskIncomplete, false)
	incPins, incRecs := fidesMakeBatch(hInc)
	fidesWritePinFile(t, pinRoot, "pins/incomplete.json", incPins)

	incRejResp, incRejErr := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
		Payload: mustJSON(t, FidesGatePayload{
			Action:   "evaluate",
			PinPath:  "pins/incomplete.json",
			Receipts: fidesReceiptsWireJSON(t, incRecs),
			Policy:   &FidesStandingPolicy{MaxIncomplete: fidesInt64(0)},
		}),
	})
	incRejRes := incRejResp.Data.(FidesGateResult)
	check(t, incRejErr != nil && incRejResp.Action == "reject" && !incRejRes.Admitted && incRejRes.Dissent, "incomplete reject: resp=%+v err=%v", incRejResp, incRejErr)
	check(t, incRejRes.Standing != nil && incRejRes.Standing.Incomplete == 1, "incomplete standing: %+v", incRejRes.Standing)
	check(t, strings.Contains(incRejErr.Error(), "incomplete=1 > max_incomplete=0"), "incomplete refusal reason: %v", incRejErr)

	incAdmResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
		Payload: mustJSON(t, FidesGatePayload{
			Action:   "evaluate",
			PinPath:  "pins/incomplete.json",
			Receipts: fidesReceiptsWireJSON(t, incRecs),
			Policy:   &FidesStandingPolicy{MaxIncomplete: fidesInt64(1)},
		}),
	})
	check(t, incAdmResp.Action == "admit" && incAdmResp.Data.(FidesGateResult).Standing.Incomplete == 1, "incomplete admit: %+v", incAdmResp)

	// Incomplete receipt batch (missing a pinned handoff) also fails closed without standing.
	fxExtra := fidesNewFixture(t, "anthropic")
	hExtra := fxExtra.handoff(t, 1, nex.TaskAccepted, false)
	missingPins, _ := fidesMakeBatch(hOK, hExtra)
	fidesWritePinFile(t, pinRoot, "pins/missing-handoff.json", missingPins)
	missResp, missErr := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
		Payload: mustJSON(t, FidesGatePayload{
			Action:   "evaluate",
			PinPath:  "pins/missing-handoff.json",
			Receipts: fidesReceiptsWireJSON(t, okRecs),
		}),
	})
	check(t, missErr != nil && missResp.Action == "reject" && missResp.Data.(FidesGateResult).Standing == nil, "missing handoff: resp=%+v err=%v", missResp, missErr)

	// 3. Altered evidence (tampered handoff review AND tampered signed publication).
	altHandoff := hOK
	altHandoff.Transcript.Stages = slices.Clone(hOK.Transcript.Stages)
	altHandoff.Transcript.Stages[0].Reviews = slices.Clone(hOK.Transcript.Stages[0].Reviews)
	altHandoff.Transcript.Stages[0].Reviews[0].Approve = false
	_, altRecs := fidesMakeBatch(altHandoff)
	altResp, altErr := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
		Payload: mustJSON(t, FidesGatePayload{
			Action:   "evaluate",
			PinPath:  "pins/ok.json",
			Receipts: fidesReceiptsWireJSON(t, altRecs),
		}),
	})
	check(t, altErr != nil && altResp.Action == "reject" && altResp.Data.(FidesGateResult).Standing == nil, "altered handoff: resp=%+v err=%v", altResp, altErr)

	baseStanding, sErr := fides.ComputeStanding(okPins, okRecs)
	check(t, sErr == nil, "ComputeStanding: %v", sErr)
	pub, pErr := fides.SignStanding(baseStanding, fxOK.worker.key, time.Unix(1800000000, 0))
	check(t, pErr == nil, "SignStanding: %v", pErr)
	badPub := pub
	badPub.Signature = slices.Clone(pub.Signature)
	badPub.Signature[0] ^= 0xff
	pubResp, pubErr := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
		Payload: mustJSON(t, FidesGatePayload{
			Action:      "evaluate",
			PinPath:     "pins/ok.json",
			Receipts:    fidesReceiptsWireJSON(t, okRecs),
			Publication: mustJSON(t, badPub),
			Policy:      &FidesStandingPolicy{RequirePublication: true},
		}),
	})
	check(t, pubErr != nil && pubResp.Action == "reject" && pubResp.Data.(FidesGateResult).Standing == nil, "altered publication: resp=%+v err=%v", pubResp, pubErr)

	// 4. Disputed evidence (AppealRemand rejected at max_disputed=0 with exact refusal reason; admitted at max_disputed=1 without leaking dispute text).
	ac, proof, head := fidesTestAppeal(t, hOK, nex.AppealRemand)
	dispPins, dispRecs := fidesMakeBatch(hOK)
	dispPins.Appeals = []fides.AppealPin{{Case: ac, Head: head}}
	dispRecs.Appeals = []nex.AppealProof{proof}
	fidesWritePinFile(t, pinRoot, "pins/disputed-matrix.json", dispPins)

	dispRejResp, dispRejErr := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
		Payload: mustJSON(t, FidesGatePayload{
			Action:   "evaluate",
			PinPath:  "pins/disputed-matrix.json",
			Receipts: fidesReceiptsWireJSON(t, dispRecs),
			Policy:   &FidesStandingPolicy{MaxDisputed: fidesInt64(0)},
		}),
	})
	dispRejRes := dispRejResp.Data.(FidesGateResult)
	check(t, dispRejErr != nil && dispRejResp.Action == "reject" && !dispRejRes.Admitted && dispRejRes.Dissent, "disputed reject: resp=%+v err=%v", dispRejResp, dispRejErr)
	check(t, dispRejRes.Standing != nil && dispRejRes.Standing.Disputed == 1, "disputed standing: %+v", dispRejRes.Standing)
	check(t, strings.Contains(dispRejErr.Error(), "disputed=1 > max_disputed=0"), "disputed refusal reason: %v", dispRejErr)

	dispAdmResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: pinRoot}, exthelper.TurnRequest{
		Payload: mustJSON(t, FidesGatePayload{
			Action:   "evaluate",
			PinPath:  "pins/disputed-matrix.json",
			Receipts: fidesReceiptsWireJSON(t, dispRecs),
			Policy:   &FidesStandingPolicy{MaxDisputed: fidesInt64(1)},
		}),
	})
	check(t, dispAdmResp.Action == "admit" && dispAdmResp.Data.(FidesGateResult).Standing.Disputed == 1, "disputed admit: %+v", dispAdmResp)
	rawDisp := string(mustJSON(t, dispAdmResp))
	check(t, !strings.Contains(rawDisp, "Confidential dispute") && !strings.Contains(rawDisp, "Secret rationale"), "disputed output leaked private text")
}
