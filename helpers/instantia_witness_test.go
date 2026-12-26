package helpers

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/WillBeebe/nectere/sdk/exthelper"
)

const (
	pinnedCalendarBeforeSHA = "549d19436b1135ea2e64280363966067e6dab5622491d1ec6edf3bc50837e5e2"
	pinnedCalendarAfterSHA  = "504c5b359f8c31b90157ec48f64ece9e84c98e005ba9b82e2715f97de2ef6ef4"
)

type instantiaEvaluator func(string) (string, error)

func instantiaIdentity(s string) (string, error) { return s, nil }
func instantiaDissent(s string) (string, error)  { return s + "!", nil }

type instantiaFixture struct {
	plan                        InstantiaPlan
	owner, challenger, reviewer ed25519.PrivateKey
	claim                       InstantiaClaim
	pin                         string
}

func makeInstantiaKey(t *testing.T, seedByte byte) ed25519.PrivateKey {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = seedByte
	return ed25519.NewKeyFromSeed(seed)
}

func instantiaPub(k ed25519.PrivateKey) ed25519.PublicKey {
	return k.Public().(ed25519.PublicKey)
}

func setupInstantiaFixture(t *testing.T, plan InstantiaPlan) instantiaFixture {
	t.Helper()
	owner := makeInstantiaKey(t, 11)
	challenger := makeInstantiaKey(t, 22)
	reviewer := makeInstantiaKey(t, 33)
	claim, err := InstantiaOpen(plan, owner, instantiaPub(challenger), instantiaPub(reviewer))
	check(t, err == nil, "InstantiaOpen: %v", err)
	return instantiaFixture{
		plan: plan, owner: owner, challenger: challenger, reviewer: reviewer,
		claim: claim, pin: claim.Digest(),
	}
}

func setupEchoInstantiaFixture(t *testing.T, cases ...InstantiaCase) instantiaFixture {
	t.Helper()
	if len(cases) == 0 {
		cases = []InstantiaCase{{Input: "", Expected: ""}, {Input: "x", Expected: "x"}}
	}
	return setupInstantiaFixture(t, InstantiaPlan{
		Rule:            "echo",
		CandidateSHA256: InstantiaSHA256([]byte("candidate")),
		Cases:           cases,
	})
}

func (f instantiaFixture) runner(fn instantiaEvaluator) InstantiaRunner {
	return InstantiaRunner{Plan: cloneInstantiaPlan(f.plan), Evaluate: fn}
}

func (f instantiaFixture) evidence(t *testing.T, first, replay instantiaEvaluator) InstantiaEvidence {
	t.Helper()
	ch, err := InstantiaSearch(f.claim, f.pin, f.challenger, f.runner(first))
	check(t, err == nil, "InstantiaSearch: %v", err)
	ev, err := InstantiaReplay(ch, f.pin, f.reviewer, f.runner(replay))
	check(t, err == nil, "InstantiaReplay: %v", err)
	return ev
}

func instantiaRoundTrip[T InstantiaClaim | InstantiaChallenge | InstantiaEvidence](t *testing.T, v T) T {
	t.Helper()
	raw := must[[]byte](t)(json.Marshal(v))
	got, err := InstantiaDecode[T](raw)
	check(t, err == nil && reflect.DeepEqual(got, v), "round trip of %T failed: err=%v", v, err)
	return got
}

func TestInstantiaWireParityAndShortestFinding(t *testing.T) {
	// 1. Canonical wire encoding, digest chain, and local re-execution order.
	fx := setupEchoInstantiaFixture(t)
	ev := fx.evidence(t, instantiaIdentity, instantiaIdentity)
	instantiaRoundTrip(t, fx.claim)
	instantiaRoundTrip(t, ev.Challenge)
	imported := instantiaRoundTrip(t, ev)

	claimRaw := must[[]byte](t)(json.Marshal(fx.claim))
	firstRaw := must[[]byte](t)(json.Marshal(ev.Challenge.First))
	check(t, InstantiaSHA256(claimRaw) == fx.pin &&
		ev.Challenge.First.Run.ClaimSHA256 == fx.pin &&
		ev.Replay.Run.ClaimSHA256 == fx.pin &&
		ev.Challenge.First.Run.Predecessor == "" &&
		ev.Replay.Run.Predecessor == InstantiaSHA256(firstRaw), "wrong claim or predecessor digest")

	var seenInputs []string
	got, err := InstantiaVerify(imported, fx.pin, fx.runner(func(s string) (string, error) {
		seenInputs = append(seenInputs, s)
		return instantiaIdentity(s)
	}))
	want := InstantiaResult{Verdict: InstantiaVerdictSurvived, ClaimSHA256: fx.pin, CandidateSHA256: fx.plan.CandidateSHA256, Cases: 2}
	check(t, err == nil && got == want && slices.Equal(seenInputs, []string{"", "x"}), "result=%+v inputs=%q err=%v", got, seenInputs, err)

	// 2. Shortest failing input wins by byte length, then bytewise lexicographic tie-break.
	tieFx := setupEchoInstantiaFixture(t,
		InstantiaCase{Input: "long", Expected: "LONG"},
		InstantiaCase{Input: "é", Expected: "É"}, // 2 bytes UTF-8
		InstantiaCase{Input: "z", Expected: "Z"}, // 1 byte
		InstantiaCase{Input: "", Expected: ""},   // passes
		InstantiaCase{Input: "a", Expected: "A"}, // 1 byte, "a" < "z"
	)
	tieRes, err := InstantiaVerify(tieFx.evidence(t, instantiaIdentity, instantiaIdentity), tieFx.pin, tieFx.runner(instantiaIdentity))
	wantFinding := InstantiaFinding{InstantiaCase: InstantiaCase{Input: "a", Expected: "A"}, Actual: "a"}
	check(t, err == nil && tieRes.Verdict == InstantiaVerdictConfirmed && tieRes.Cases == 5 && tieRes.Failures == 4 &&
		tieRes.Smallest != nil && *tieRes.Smallest == wantFinding, "wrong smallest finding: %+v err=%v", tieRes, err)

	// 3. Runner mutating caller's plan slice cannot mutate verified plan or claim digest.
	mutGot, err := InstantiaVerify(ev, fx.pin, InstantiaRunner{
		Plan: fx.plan,
		Evaluate: func(s string) (string, error) {
			fx.plan.Cases[1] = InstantiaCase{Input: "mutated", Expected: "edited"}
			return s, nil
		},
	})
	check(t, err == nil && mutGot.Verdict == InstantiaVerdictSurvived && fx.claim.Digest() == fx.pin, "runner mutated plan: %+v err=%v", mutGot, err)

	// 4. Built-in reference calendar runners match catena/instantia/calendar digests byte-for-byte.
	beforeRunner, beforeSrc, err := InstantiaReferenceCalendarRunner("before")
	check(t, err == nil && beforeRunner.Plan.CandidateSHA256 == pinnedCalendarBeforeSHA && InstantiaSHA256(beforeSrc) == pinnedCalendarBeforeSHA, "before candidate=%s", beforeRunner.Plan.CandidateSHA256)
	afterRunner, afterSrc, err := InstantiaReferenceCalendarRunner("after")
	check(t, err == nil && afterRunner.Plan.CandidateSHA256 == pinnedCalendarAfterSHA && InstantiaSHA256(afterSrc) == pinnedCalendarAfterSHA, "after candidate=%s", afterRunner.Plan.CandidateSHA256)

	eng := NewInstantiaWitnessEngine()
	check(t, eng.Name() == "instantia-refutation-witness", "agent name=%q", eng.Name())

	afterFx := setupInstantiaFixture(t, afterRunner.Plan)
	afterEv := afterFx.evidence(t, afterRunner.Evaluate, afterRunner.Evaluate)
	afterEvBytes := must[[]byte](t)(json.Marshal(afterEv))

	// verify_claim succeeds with and without explicit runner.
	claimResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, InstantiaWitnessPayload{
			Action:      "verify_claim",
			ClaimSHA256: afterFx.pin,
			Runner:      "reference/calendar",
			Claim:       mustJSON(t, afterFx.claim),
		}),
	})
	claimRes := claimResp.Data.(InstantiaWitnessResult)
	check(t, claimResp.Action == "verify_claim" && claimRes.Passed && !claimRes.Dissent &&
		claimRes.ClaimSHA256 == afterFx.pin && claimRes.CandidateSHA256 == pinnedCalendarAfterSHA && claimRes.Cases == 8,
		"verify_claim after: %+v", claimRes)

	// verify_evidence on reference/calendar/after auto-resolves by CandidateSHA256 and approves.
	evalResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, InstantiaWitnessPayload{
			Action:      "verify_evidence",
			ClaimSHA256: afterFx.pin,
			Evidence:    json.RawMessage(afterEvBytes),
		}),
	})
	evalRes := evalResp.Data.(InstantiaWitnessResult)
	check(t, evalResp.Action == "verify_evidence" && evalRes.Passed && !evalRes.Dissent &&
		evalRes.Verdict == InstantiaVerdictSurvived && evalRes.Cases == 8 && evalRes.Failures == 0 && evalRes.Smallest == nil,
		"verify_evidence after: %+v", evalRes)
	var wireRes InstantiaResult
	check(t, json.Unmarshal(evalRes.ResultJSON, &wireRes) == nil && wireRes.Verdict == InstantiaVerdictSurvived && wireRes.ClaimSHA256 == afterFx.pin, "wire result: %+v", wireRes)

	// verify_evidence on reference/calendar/before reproduces smallest failing timestamp and dissents/rejects.
	beforeFx := setupInstantiaFixture(t, beforeRunner.Plan)
	beforeEv := beforeFx.evidence(t, beforeRunner.Evaluate, beforeRunner.Evaluate)
	beforeEvBytes := must[[]byte](t)(json.Marshal(beforeEv))
	refuteResp, refuteErr := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, InstantiaWitnessPayload{
			Action:      "verify_evidence",
			ClaimSHA256: beforeFx.pin,
			Runner:      "reference/calendar",
			Evidence:    json.RawMessage(beforeEvBytes),
		}),
	})
	check(t, refuteErr != nil && refuteResp.Action == "reject", "expected reject on before: resp=%+v err=%v", refuteResp, refuteErr)
	refuteRes := refuteResp.Data.(InstantiaWitnessResult)
	wantSmallest := InstantiaFinding{
		InstantiaCase: InstantiaCase{Input: "2024-03-01T00:30:00+01:00", Expected: "2024-03-01"},
		Actual:        "2024-02-29",
	}
	check(t, !refuteRes.Passed && refuteRes.Dissent && refuteRes.Verdict == InstantiaVerdictConfirmed &&
		refuteRes.Smallest != nil && *refuteRes.Smallest == wantSmallest && len(refuteRes.ResultJSON) == 0,
		"before refutation result: %+v", refuteRes)
}

func TestInstantiaFailClosedNegativeFixtures(t *testing.T) {
	fx := setupEchoInstantiaFixture(t)
	ev := fx.evidence(t, instantiaIdentity, instantiaIdentity)
	evBytes := must[[]byte](t)(json.Marshal(ev))

	// 1. Canonical decoder rejects non-canonical documents while accepting JSON framing whitespace.
	_, err := InstantiaDecode[InstantiaEvidence](append(bytes.Clone(evBytes), '\n'))
	check(t, err == nil, "refused JSON framing newline: %v", err)
	replace := func(before, after string) []byte { return bytes.Replace(evBytes, []byte(before), []byte(after), 1) }
	for name, bad := range map[string][]byte{
		"non_json_whitespace": append(bytes.Clone(evBytes), []byte("\u00a0")...),
		"empty":               nil,
		"null":                []byte("null"),
		"truncated":           evBytes[:len(evBytes)-1],
		"extra_value":         append(bytes.Clone(evBytes), '0'),
		"invalid_utf8":        replace("echo", "\xff"),
		"duplicate_key":       replace(`"rule":"echo"`, `"rule":"echo","rule":"echo"`),
		"unknown_field":       replace(`"rule":`, `"unknown":1,"rule":`),
		"case_alias":          replace(`"rule":`, `"Rule":`),
		"alternate_escape":    replace("echo", `\u0065cho`),
		"interior_whitespace": replace(`"rule":`, `"rule": `),
		"oversized":           append(bytes.Clone(evBytes), bytes.Repeat([]byte{' '}, InstantiaMaxBytes+1-len(evBytes))...),
	} {
		t.Run("decode_"+name, func(t *testing.T) {
			_, decErr := InstantiaDecode[InstantiaEvidence](bad)
			check(t, decErr != nil, "accepted malformed or noncanonical evidence: %s", name)
		})
	}

	// 2. Plan bounds: MaxCases=64 and 512-byte UTF-8 pass; >MaxCases (65) and other violations fail closed.
	maxPlan := fx.plan
	maxPlan.Cases = make([]InstantiaCase, InstantiaMaxCases)
	for i := range maxPlan.Cases {
		maxPlan.Cases[i].Input = fmt.Sprint(i)
	}
	maxPlan.Cases[0].Expected = strings.Repeat("é", 256) // 512 bytes
	check(t, maxPlan.Validate() == nil, "valid boundary plan rejected")
	for name, mutate := range map[string]func(*InstantiaPlan){
		"missing_rule":     func(p *InstantiaPlan) { p.Rule = "" },
		"uppercase_digest": func(p *InstantiaPlan) { p.CandidateSHA256 = strings.ToUpper(p.CandidateSHA256) },
		"short_digest":     func(p *InstantiaPlan) { p.CandidateSHA256 = p.CandidateSHA256[:63] },
		"empty_suite":      func(p *InstantiaPlan) { p.Cases = nil },
		"over_max_cases":   func(p *InstantiaPlan) { p.Cases = append(p.Cases, InstantiaCase{Input: "extra"}) },
		"duplicate_input":  func(p *InstantiaPlan) { p.Cases[1].Input = p.Cases[0].Input },
		"oversize_text":    func(p *InstantiaPlan) { p.Cases[0].Expected += "x" },
		"invalid_utf8":     func(p *InstantiaPlan) { p.Cases[0].Input = "\xff" },
	} {
		t.Run("plan_"+name, func(t *testing.T) {
			bad := cloneInstantiaPlan(maxPlan)
			mutate(&bad)
			_, openErr := InstantiaOpen(bad, fx.owner, instantiaPub(fx.challenger), instantiaPub(fx.reviewer))
			check(t, openErr != nil, "accepted malformed plan %s", name)
		})
	}

	// 3. Role separation & broken private keys fail closed before runner runs.
	for _, pair := range [][2]ed25519.PublicKey{
		{instantiaPub(fx.owner), instantiaPub(fx.reviewer)},
		{instantiaPub(fx.challenger), instantiaPub(fx.owner)},
		{instantiaPub(fx.challenger), instantiaPub(fx.challenger)},
		{instantiaPub(fx.challenger), nil},
	} {
		_, openErr := InstantiaOpen(fx.plan, fx.owner, pair[0], pair[1])
		check(t, openErr != nil, "accepted invalid role assignment")
	}
	brokenKey := ed25519.PrivateKey(bytes.Clone(fx.owner))
	brokenKey[len(brokenKey)-1] ^= 1
	_, brokenErr := InstantiaOpen(fx.plan, brokenKey, instantiaPub(fx.challenger), instantiaPub(fx.reviewer))
	check(t, brokenErr != nil, "accepted inconsistent private key")

	neverRun := fx.runner(func(string) (string, error) {
		t.Fatal("runner invoked before validation completed")
		return "", nil
	})
	_, err = InstantiaSearch(fx.claim, fx.pin, fx.reviewer, neverRun)
	check(t, err != nil, "reviewer signed challenge")
	_, err = InstantiaReplay(ev.Challenge, fx.pin, fx.challenger, neverRun)
	check(t, err != nil, "challenger signed replay")

	// 4. Reject before evaluation on pin/plan mismatch and every tampered chain field.
	otherEv := fx.evidence(t, instantiaDissent, instantiaDissent)
	_, err = InstantiaVerify(ev, InstantiaSHA256([]byte("wrong-pin")), neverRun)
	check(t, err != nil, "accepted wrong claim pin")
	for name, mutate := range map[string]func(*InstantiaEvidence){
		"schema":           func(e *InstantiaEvidence) { e.Challenge.Claim.Terms.Schema = "instantia/claim/v2" },
		"nonce":            func(e *InstantiaEvidence) { e.Challenge.Claim.Terms.Nonce = "" },
		"owner_sig":        func(e *InstantiaEvidence) { e.Challenge.Claim.Signature[0] ^= 1 },
		"first_sig":        func(e *InstantiaEvidence) { e.Challenge.First.Signature[0] ^= 1 },
		"replay_sig":       func(e *InstantiaEvidence) { e.Replay.Signature = nil },
		"first_output":     func(e *InstantiaEvidence) { e.Challenge.First.Run.Actual[0] = "edited" },
		"replay_output":    func(e *InstantiaEvidence) { e.Replay.Run.Actual[0] = "edited" },
		"replay_count":     func(e *InstantiaEvidence) { e.Replay.Run.Actual = nil },
		"avail_mismatch":   func(e *InstantiaEvidence) { e.Replay.Run.Available = false },
		"cross_run_splice": func(e *InstantiaEvidence) { e.Replay = otherEv.Replay },
		"swapped_roles":    func(e *InstantiaEvidence) { e.Challenge.First, e.Replay = e.Replay, e.Challenge.First },
		"over_max_cases": func(e *InstantiaEvidence) {
			extra := make([]InstantiaCase, InstantiaMaxCases+1)
			for i := range extra {
				extra[i] = InstantiaCase{Input: fmt.Sprint(i)}
			}
			e.Challenge.Claim.Terms.Plan.Cases = extra
		},
	} {
		t.Run("tamper_"+name, func(t *testing.T) {
			bad := instantiaRoundTrip(t, ev)
			mutate(&bad)
			_, verErr := InstantiaVerify(bad, fx.pin, neverRun)
			check(t, verErr != nil, "accepted tampered evidence %s", name)
			if name == "owner_sig" {
				check(t, bad.Challenge.Claim.Check(bad.Challenge.Claim.Digest(), fx.plan) != nil, "rehashed tampered owner sig accepted")
			}
		})
	}

	// 5. Available=false and runner disagreement yield inconclusive -> witness dissents/rejects.
	eng := NewInstantiaWitnessEngineWithRegistry(NewInstantiaRunnerRegistry())
	incFx := setupEchoInstantiaFixture(t, InstantiaCase{Input: "a", Expected: "A"})
	for name, runs := range map[string][3]instantiaEvaluator{
		"challenger_unavailable": {nil, instantiaIdentity, instantiaIdentity},
		"reviewer_unavailable":   {instantiaIdentity, nil, instantiaIdentity},
		"local_unavailable":      {instantiaIdentity, instantiaIdentity, nil},
		"challenger_dissent":     {instantiaDissent, instantiaIdentity, instantiaIdentity},
		"reviewer_dissent":       {instantiaIdentity, instantiaDissent, instantiaIdentity},
		"local_dissent":          {instantiaIdentity, instantiaIdentity, instantiaDissent},
	} {
		t.Run("inconclusive_"+name, func(t *testing.T) {
			rName := "probe-" + name
			check(t, eng.RegisterProbeRunner(rName, incFx.plan, runs[2]) == nil, "register probe")
			badEv := incFx.evidence(t, runs[0], runs[1])
			resp, turnErr := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
				Payload: mustJSON(t, InstantiaWitnessPayload{
					Action:         "verify_evidence",
					ClaimSHA256:    incFx.pin,
					Runner:         rName,
					EvidenceBase64: base64.StdEncoding.EncodeToString(must[[]byte](t)(json.Marshal(badEv))),
				}),
			})
			check(t, turnErr != nil && resp.Action == "reject", "%s: resp=%+v err=%v", name, resp, turnErr)
			res := resp.Data.(InstantiaWitnessResult)
			check(t, !res.Passed && res.Dissent && res.Verdict == InstantiaVerdictInconclusive && res.Smallest == nil, "%s res=%+v", name, res)
		})
	}

	// 6. Local runner error, oversize output (>512 bytes), and invalid UTF-8 abort fail-closed.
	for name, fn := range map[string]instantiaEvaluator{
		"error":        func(string) (string, error) { return "", errors.New("runner boom") },
		"oversize":     func(string) (string, error) { return strings.Repeat("a", InstantiaMaxTextBytes+1), nil },
		"invalid_utf8": func(string) (string, error) { return "\xff", nil },
	} {
		t.Run("runner_abort_"+name, func(t *testing.T) {
			_, verErr := InstantiaVerify(ev, fx.pin, fx.runner(fn))
			check(t, verErr != nil, "accepted failing runner %s", name)
		})
	}

	// 7. Outer envelope & authority fail-closed checks (including CandidateSHA256 mismatch & unknown runner).
	submitTrue := true
	check(t, eng.RegisterProbeRunner("echo-ok", fx.plan, instantiaIdentity) == nil, "register echo-ok")
	for name, rawPayload := range map[string]json.RawMessage{
		"empty_object":       json.RawMessage(`{}`),
		"unknown_action":     json.RawMessage(`{"action":"bogus"}`),
		"unknown_outer_key":  json.RawMessage(`{"action":"verify_claim","bogus":1}`),
		"dup_outer_key":      json.RawMessage(`{"action":"verify_evidence","action":"verify_claim"}`),
		"action_and_checks":  json.RawMessage(`{"action":"verify_evidence","checks":[{"kind":"artifact_check","inline_content":"ok"}]}`),
		"ambiguous_evidence": mustJSON(t, InstantiaWitnessPayload{Action: "verify_evidence", ClaimSHA256: fx.pin, Evidence: json.RawMessage(evBytes), EvidenceBase64: base64.StdEncoding.EncodeToString(evBytes)}),
		"bad_claim_pin":      mustJSON(t, InstantiaWitnessPayload{Action: "verify_evidence", ClaimSHA256: "NOT-HEX", Evidence: json.RawMessage(evBytes)}),
		"bad_candidate_pin":  mustJSON(t, InstantiaWitnessPayload{Action: "verify_evidence", ClaimSHA256: fx.pin, ExpectedCandidateSHA256: strings.Repeat("f", 64), Runner: "echo-ok", Evidence: json.RawMessage(evBytes)}),
		"unregistered_run":   mustJSON(t, InstantiaWitnessPayload{Action: "verify_evidence", ClaimSHA256: fx.pin, Runner: "missing-runner", Evidence: json.RawMessage(evBytes)}),
		"claim_with_review":  mustJSON(t, InstantiaWitnessPayload{Action: "verify_claim", Claim: mustJSON(t, fx.claim), SubmitReview: &submitTrue}),
		"missing_report_pin": mustJSON(t, InstantiaWitnessPayload{Action: "verify_evidence", ClaimSHA256: fx.pin, Runner: "echo-ok", Evidence: json.RawMessage(evBytes), SubmitReview: &submitTrue, TaskName: "t1"}),
	} {
		t.Run("envelope_"+name, func(t *testing.T) {
			_, turnErr := eng.HandleTurn(context.Background(), &mockSidecarClient{}, exthelper.ExecAuthEnvelope{SwarmID: "swm-i"}, exthelper.TurnRequest{
				SwarmID: "swm-i", TaskName: "t1", Payload: rawPayload,
			})
			check(t, turnErr != nil, "envelope case %s unexpectedly succeeded", name)
		})
	}
}

func TestInstantiaPluggableCommandRunnerAndPathContainment(t *testing.T) {
	wsDir := t.TempDir()
	binDir := filepath.Join(wsDir, "bin")
	subDir := filepath.Join(wsDir, "sub")
	check(t, os.MkdirAll(binDir, 0o700) == nil && os.MkdirAll(subDir, 0o700) == nil, "mkdir workspace")

	writeExec := func(rel, body string) (string, string) {
		t.Helper()
		full := filepath.Join(wsDir, rel)
		check(t, os.WriteFile(full, []byte(body), 0o700) == nil, "write %s", rel)
		return rel, InstantiaSHA256([]byte(body))
	}

	// 1. Passing workspace-contained arg-mode command runner (also verifies credential env stripping).
	t.Setenv("NECTERE_EXEC_TOKEN", "secret-token-must-not-leak")
	argScript, argSHA := writeExec("bin/echo_arg.sh", "#!/bin/sh\nif [ -n \"${NECTERE_EXEC_TOKEN:-}\" ]; then echo LEAKED; exit 0; fi\nprintf '%s\\n' \"$1\"\n")
	argPlan := InstantiaPlan{
		Rule:            "cmd/echo-arg",
		CandidateSHA256: argSHA,
		Cases:           []InstantiaCase{{Input: "alpha", Expected: "alpha"}, {Input: "beta", Expected: "beta"}},
	}
	argFx := setupInstantiaFixture(t, argPlan)
	argEv := argFx.evidence(t, instantiaIdentity, instantiaIdentity)

	eng := NewInstantiaWitnessEngineWithRegistry(NewInstantiaRunnerRegistry())
	check(t, eng.RegisterCommandRunner("cmd-arg", InstantiaCommandRunnerSpec{
		Plan: argPlan, Executable: argScript, WorkDir: "sub", InputMode: "arg", TimeoutSeconds: 5,
	}) == nil, "register cmd-arg")

	resp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: wsDir}, exthelper.TurnRequest{
		Payload: mustJSON(t, InstantiaWitnessPayload{
			Action:      "verify_evidence",
			ClaimSHA256: argFx.pin,
			Runner:      "cmd-arg",
			Evidence:    mustJSON(t, argEv),
		}),
	})
	res := resp.Data.(InstantiaWitnessResult)
	check(t, resp.Action == "verify_evidence" && res.Passed && !res.Dissent && res.Verdict == InstantiaVerdictSurvived && res.Cases == 2,
		"cmd-arg result: %+v", res)

	// 2. Refuted stdin-mode command runner with separate CandidatePath + ExecutableSHA256 pinning.
	candRel := "sub/candidate.txt"
	candBytes := []byte("candidate-v1")
	check(t, os.WriteFile(filepath.Join(wsDir, candRel), candBytes, 0o600) == nil, "write candidate")
	stdinScript, stdinExecSHA := writeExec("bin/buggy_stdin.sh", "#!/bin/sh\nval=$(cat)\nprintf 'bug:%s\\n' \"$val\"\n")
	stdinPlan := InstantiaPlan{
		Rule:            "cmd/stdin-probe",
		CandidateSHA256: InstantiaSHA256(candBytes),
		Cases:           []InstantiaCase{{Input: "long-in", Expected: "long-in"}, {Input: "b", Expected: "b"}, {Input: "a", Expected: "a"}},
	}
	bugEval := func(s string) (string, error) { return "bug:" + s, nil }
	stdinFx := setupInstantiaFixture(t, stdinPlan)
	stdinEv := stdinFx.evidence(t, bugEval, bugEval)
	check(t, eng.RegisterCommandRunner("cmd-stdin", InstantiaCommandRunnerSpec{
		Plan: stdinPlan, Executable: stdinScript, ExecutableSHA256: stdinExecSHA, CandidatePath: candRel, InputMode: "stdin",
	}) == nil, "register cmd-stdin")

	refResp, refErr := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: wsDir}, exthelper.TurnRequest{
		Payload: mustJSON(t, InstantiaWitnessPayload{
			Action:      "verify_evidence",
			ClaimSHA256: stdinFx.pin,
			Runner:      "cmd-stdin",
			Evidence:    mustJSON(t, stdinEv),
		}),
	})
	check(t, refErr != nil && refResp.Action == "reject", "expected reject on cmd-stdin: %+v err=%v", refResp, refErr)
	refRes := refResp.Data.(InstantiaWitnessResult)
	check(t, refRes.Verdict == InstantiaVerdictConfirmed && refRes.Failures == 3 &&
		refRes.Smallest != nil && refRes.Smallest.Input == "a" && refRes.Smallest.Actual == "bug:a",
		"cmd-stdin smallest: %+v", refRes)

	// 3. Fail-closed path containment, symlink rejection, hash mismatch, timeout, and output bounds.
	outsideDir := t.TempDir()
	outsideBin := filepath.Join(outsideDir, "outside.sh")
	outsideBody := []byte("#!/bin/sh\necho ok\n")
	check(t, os.WriteFile(outsideBin, outsideBody, 0o700) == nil, "write outside bin")
	check(t, os.Symlink(outsideBin, filepath.Join(wsDir, "bin/escape_link.sh")) == nil, "symlink outside")
	check(t, os.Symlink(filepath.Join(wsDir, argScript), filepath.Join(wsDir, "bin/internal_link.sh")) == nil, "symlink internal")
	check(t, os.Symlink(outsideDir, filepath.Join(wsDir, "escape_dir")) == nil, "symlink dir outside")
	nonExec := filepath.Join(wsDir, "bin/nonexec.sh")
	check(t, os.WriteFile(nonExec, outsideBody, 0o600) == nil, "write nonexec")

	outsidePlan := InstantiaPlan{
		Rule: "escape-test", CandidateSHA256: InstantiaSHA256(outsideBody),
		Cases: []InstantiaCase{{Input: "x", Expected: "ok"}},
	}
	for name, tc := range map[string]struct {
		ws   string
		spec InstantiaCommandRunnerSpec
	}{
		"empty_workspace":       {"", InstantiaCommandRunnerSpec{Plan: argPlan, Executable: argScript}},
		"dotdot_escape":         {wsDir, InstantiaCommandRunnerSpec{Plan: outsidePlan, Executable: "../outside.sh"}},
		"absolute_escape":       {wsDir, InstantiaCommandRunnerSpec{Plan: outsidePlan, Executable: outsideBin}},
		"symlink_escape":        {wsDir, InstantiaCommandRunnerSpec{Plan: outsidePlan, Executable: "bin/escape_link.sh"}},
		"symlink_internal":      {wsDir, InstantiaCommandRunnerSpec{Plan: argPlan, Executable: "bin/internal_link.sh"}},
		"symlink_ancestor_dir":  {wsDir, InstantiaCommandRunnerSpec{Plan: outsidePlan, Executable: "escape_dir/outside.sh"}},
		"workdir_escape":        {wsDir, InstantiaCommandRunnerSpec{Plan: argPlan, Executable: argScript, WorkDir: "../"}},
		"workdir_symlink":       {wsDir, InstantiaCommandRunnerSpec{Plan: argPlan, Executable: argScript, WorkDir: "escape_dir"}},
		"candidate_path_escape": {wsDir, InstantiaCommandRunnerSpec{Plan: outsidePlan, Executable: argScript, CandidatePath: "../outside.sh"}},
		"non_executable":        {wsDir, InstantiaCommandRunnerSpec{Plan: outsidePlan, Executable: "bin/nonexec.sh"}},
		"directory_as_exec":     {wsDir, InstantiaCommandRunnerSpec{Plan: argPlan, Executable: "sub"}},
		"candidate_sha_wrong":   {wsDir, InstantiaCommandRunnerSpec{Plan: outsidePlan, Executable: argScript}},
	} {
		t.Run("contain_"+name, func(t *testing.T) {
			_, rerr := ResolveInstantiaCommandRunner(tc.ws, tc.spec)
			check(t, rerr != nil, "ResolveInstantiaCommandRunner accepted %s", name)
		})
	}

	// Bounded timeout enforcement.
	slowScript, slowSHA := writeExec("bin/slow.sh", "#!/bin/sh\nsleep 5\necho ok\n")
	slowRunner, err := ResolveInstantiaCommandRunner(wsDir, InstantiaCommandRunnerSpec{
		Plan:           InstantiaPlan{Rule: "slow", CandidateSHA256: slowSHA, Cases: []InstantiaCase{{Input: "a", Expected: "ok"}}},
		Executable:     slowScript,
		TimeoutSeconds: 1,
	})
	check(t, err == nil, "resolve slow runner: %v", err)
	_, slowErr := slowRunner.EvaluateCtx(context.Background(), "a")
	check(t, slowErr != nil && strings.Contains(slowErr.Error(), "timed out"), "expected timeout error, got %v", slowErr)

	// Bounded output enforcement (fails closed rather than silently truncating).
	noisyScript, noisySHA := writeExec("bin/noisy.sh", "#!/bin/sh\nawk 'BEGIN{for(i=0;i<200;i++) printf \"aaaaaaaaaa\"}'\n")
	noisyRunner, err := ResolveInstantiaCommandRunner(wsDir, InstantiaCommandRunnerSpec{
		Plan:           InstantiaPlan{Rule: "noisy", CandidateSHA256: noisySHA, Cases: []InstantiaCase{{Input: "a", Expected: "aaa"}}},
		Executable:     noisyScript,
		MaxOutputBytes: 64,
	})
	check(t, err == nil, "resolve noisy runner: %v", err)
	_, noisyErr := noisyRunner.EvaluateCtx(context.Background(), "a")
	check(t, noisyErr != nil && strings.Contains(noisyErr.Error(), "exceeded"), "expected bounded output error, got %v", noisyErr)

	// Non-zero exit fails closed.
	failScript, failSHA := writeExec("bin/fail.sh", "#!/bin/sh\necho bad >&2\nexit 7\n")
	failRunner, err := ResolveInstantiaCommandRunner(wsDir, InstantiaCommandRunnerSpec{
		Plan:       InstantiaPlan{Rule: "fail", CandidateSHA256: failSHA, Cases: []InstantiaCase{{Input: "a", Expected: "a"}}},
		Executable: failScript,
	})
	check(t, err == nil, "resolve fail runner: %v", err)
	_, failErr := failRunner.EvaluateCtx(context.Background(), "a")
	check(t, failErr != nil, "expected error on non-zero exit")
}

func TestInstantiaWitnessReviewRevalidateAndInterruption(t *testing.T) {
	eng := NewInstantiaWitnessEngine()
	afterRunner, _, err := InstantiaReferenceCalendarRunner("after")
	check(t, err == nil, "after runner")
	beforeRunner, _, err := InstantiaReferenceCalendarRunner("before")
	check(t, err == nil, "before runner")

	afterFx := setupInstantiaFixture(t, afterRunner.Plan)
	afterEvBytes := must[[]byte](t)(json.Marshal(afterFx.evidence(t, afterRunner.Evaluate, afterRunner.Evaluate)))
	expectedAfterOut := must[[]byte](t)(json.Marshal(InstantiaResult{
		Verdict: InstantiaVerdictSurvived, ClaimSHA256: afterFx.pin, CandidateSHA256: pinnedCalendarAfterSHA, Cases: 8,
	}))

	beforeFx := setupInstantiaFixture(t, beforeRunner.Plan)
	beforeEvBytes := must[[]byte](t)(json.Marshal(beforeFx.evidence(t, beforeRunner.Evaluate, beforeRunner.Evaluate)))
	unavailEvBytes := must[[]byte](t)(json.Marshal(afterFx.evidence(t, afterRunner.Evaluate, nil)))

	tampered := instantiaRoundTrip(t, afterFx.evidence(t, afterRunner.Evaluate, afterRunner.Evaluate))
	tampered.Replay.Signature[0] ^= 1
	tamperedBytes := must[[]byte](t)(json.Marshal(tampered))

	const reportHash = "report-hash-instantia-gen1"
	makeArtifactResp := func(raw []byte, digest string, truncated bool) *exthelper.MCPCallResult {
		if digest == "" {
			digest = sha256Hex(raw)
		}
		return &exthelper.MCPCallResult{
			StructuredContent: map[string]any{"content": string(raw), "digest": digest, "truncated": truncated},
		}
	}

	// 1. Revalidate witness flow over authenticated MCP artifacts + expected_report_hash binding.
	for _, tc := range []struct {
		name           string
		pin            string
		proofBytes     []byte
		proofDigest    string
		proofTruncated bool
		outputBytes    []byte
		forbidOutput   bool
		wantAction     string
		wantDissent    bool
		wantCalls      int
		wantAssessSub  string
	}{
		{"valid_approve", afterFx.pin, afterEvBytes, "", false, expectedAfterOut, false, "approve", false, 3, "no_counterexample_in_suite"},
		{"confirmed_counterexample_dissent", beforeFx.pin, beforeEvBytes, "", false, expectedAfterOut, true, "dissent", true, 2, "2024-03-01T00:30:00+01:00"},
		{"unavailable_inconclusive_dissent", afterFx.pin, unavailEvBytes, "", false, expectedAfterOut, true, "dissent", true, 2, "inconclusive"},
		{"tampered_sig_dissent", afterFx.pin, tamperedBytes, "", false, expectedAfterOut, true, "dissent", true, 2, "verification failed"},
		{"substituted_output_dissent", afterFx.pin, afterEvBytes, "", false, []byte(`{"verdict":"no_counterexample_in_suite"}`), false, "dissent", true, 3, "does not match the verified Instantia result"},
		{"truncated_proof_dissent", afterFx.pin, afterEvBytes, "", true, expectedAfterOut, true, "dissent", true, 2, "digest-verified"},
		{"bad_digest_proof_dissent", afterFx.pin, afterEvBytes, strings.Repeat("a", 64), false, expectedAfterOut, true, "dissent", true, 2, "digest-verified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli := &mockSidecarClient{
				mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
					switch tool {
					case "nex_artifact_read":
						slot, _ := args["slot"].(string)
						if slot == InstantiaCounterexampleSlot {
							return makeArtifactResp(tc.proofBytes, tc.proofDigest, tc.proofTruncated), nil
						}
						if slot == InstantiaOutputSlot {
							if tc.forbidOutput {
								t.Fatalf("read output slot before proof verified in %s", tc.name)
							}
							return makeArtifactResp(tc.outputBytes, "", false), nil
						}
						t.Fatalf("unexpected slot %q", slot)
						return nil, nil
					case "nex_witness_review":
						check(t, args["swarm_id"] == "swm-inst" && args["task_name"] == "inst-task", "review target: %+v", args)
						check(t, args["expected_report_hash"] == reportHash, "expected_report_hash=%v want %s", args["expected_report_hash"], reportHash)
						check(t, args["dissent"] == tc.wantDissent, "dissent=%v want %v", args["dissent"], tc.wantDissent)
						check(t, args["park"] == true, "park not forwarded: %+v", args)
						check(t, strings.Contains(args["assessment"].(string), tc.wantAssessSub), "assessment=%q missing %q", args["assessment"], tc.wantAssessSub)
						return &exthelper.MCPCallResult{}, nil
					default:
						t.Fatalf("unexpected tool %q", tool)
						return nil, nil
					}
				},
			}
			resp := mustTurn(t, eng, cli, exthelper.ExecAuthEnvelope{SwarmID: "swm-inst"}, exthelper.TurnRequest{
				TaskName: "inst-task",
				Park:     true,
				Payload: mustJSON(t, InstantiaWitnessPayload{
					Action:             "revalidate",
					ClaimSHA256:        tc.pin,
					ExpectedReportHash: reportHash,
				}),
			})
			res := resp.Data.(InstantiaWitnessResult)
			check(t, resp.Action == tc.wantAction && resp.MCPCalls == tc.wantCalls, "%s: resp=%+v", tc.name, resp)
			check(t, res.ReviewSubmitted && res.Dissent == tc.wantDissent && res.Passed == !tc.wantDissent, "%s: res=%+v", tc.name, res)
			if tc.name == "confirmed_counterexample_dissent" {
				check(t, res.Smallest != nil && res.Smallest.Input == "2024-03-01T00:30:00+01:00" && res.Smallest.Actual == "2024-02-29", "missing smallest finding: %+v", res)
			}
		})
	}

	// 2. Interruption on each side of the nex_witness_review boundary + consistent retry recovery.
	t.Run("interruption_and_retry", func(t *testing.T) {
		cancelledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		reviewCalls := 0
		preCancelCli := &mockSidecarClient{
			mcpHandler: func(tool string, _ map[string]any) (*exthelper.MCPCallResult, error) {
				if tool == "nex_witness_review" {
					reviewCalls++
					t.Fatal("nex_witness_review must not run when context is already cancelled")
				}
				return makeArtifactResp(afterEvBytes, "", false), nil
			},
		}
		turnReq := exthelper.TurnRequest{
			TaskName: "inst-retry",
			Payload: mustJSON(t, InstantiaWitnessPayload{
				Action:             "verify_evidence",
				ClaimSHA256:        afterFx.pin,
				ExpectedReportHash: reportHash,
				Evidence:           json.RawMessage(afterEvBytes),
			}),
		}
		resp, err := eng.HandleTurn(cancelledCtx, preCancelCli, exthelper.ExecAuthEnvelope{SwarmID: "swm-inst"}, turnReq)
		check(t, errors.Is(err, context.Canceled) && resp.Action == "review_failed" && reviewCalls == 0, "pre-cancel: resp=%+v err=%v", resp, err)
		check(t, !resp.Data.(InstantiaWitnessResult).ReviewSubmitted, "pre-cancel marked ReviewSubmitted")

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
		failResp, err := eng.HandleTurn(context.Background(), flakyCli, exthelper.ExecAuthEnvelope{SwarmID: "swm-inst"}, turnReq)
		check(t, err != nil && failResp.Action == "review_failed" && !failResp.Data.(InstantiaWitnessResult).ReviewSubmitted, "first attempt: resp=%+v err=%v", failResp, err)
		okResp := mustTurn(t, eng, flakyCli, exthelper.ExecAuthEnvelope{SwarmID: "swm-inst"}, turnReq)
		okRes := okResp.Data.(InstantiaWitnessResult)
		check(t, okResp.Action == "approve" && okRes.ReviewSubmitted && len(assessments) == 2 && assessments[0] == assessments[1], "retry drifted: %+v", okRes)
	})

	// 3. Managed artifact_check contract (extcheck/cli.go + deliverExecutableReview) & narrow capabilities.
	t.Run("managed_artifact_checks_only", func(t *testing.T) {
		submitFalse := false
		probeResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: json.RawMessage(`{"checks":[{"kind":"artifact_check","inline_content":"ok","must_contain":["ok"]}],"submit_review":false}`),
		})
		check(t, probeResp.Action == "approve" && probeResp.Data.(GateWitnessResult).Passed, "extcheck probe failed: %+v", probeResp)

		narrowResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, InstantiaWitnessPayload{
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

		const sample = "managed-instantia-artifact"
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
				Payload: mustJSON(t, InstantiaWitnessPayload{
					ExpectedReportHash: reportHash,
					Checks:             []GateCheckSpec{{Name: "digest", Kind: "artifact_check", Slot: "output", ExpectedSHA256: wantDigest}},
				}),
			})
			gr := r.Data.(GateWitnessResult)
			check(t, gr.ReviewSubmitted && gr.Dissent == mismatch, "managed check mismatch=%v: %+v", mismatch, gr)
		}
	})

	// 4. Concurrent verification stress test under -race.
	t.Run("concurrent_race_safety", func(t *testing.T) {
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
					Payload: mustJSON(t, InstantiaWitnessPayload{
						Action: "verify_evidence", ClaimSHA256: afterFx.pin, Evidence: json.RawMessage(afterEvBytes),
					}),
				})
				check(t, r.Data.(InstantiaWitnessResult).Verdict == InstantiaVerdictSurvived, "concurrent verdict: %+v", r)
			}()
		}
		wg.Wait()
	})
}

func TestInstantiaCLI_FlagsOneshotNDJSONAndZeroCycle(t *testing.T) {
	eng := NewInstantiaWitnessEngine()
	afterRunner, _, err := InstantiaReferenceCalendarRunner("after")
	check(t, err == nil, "after runner")
	beforeRunner, _, err := InstantiaReferenceCalendarRunner("before")
	check(t, err == nil, "before runner")

	afterFx := setupInstantiaFixture(t, afterRunner.Plan)
	afterEvBytes := must[[]byte](t)(json.Marshal(afterFx.evidence(t, afterRunner.Evaluate, afterRunner.Evaluate)))
	beforeFx := setupInstantiaFixture(t, beforeRunner.Plan)
	beforeEvBytes := must[[]byte](t)(json.Marshal(beforeFx.evidence(t, beforeRunner.Evaluate, beforeRunner.Evaluate)))

	// 1. CLI flags & oneshot modes via exthelper.RunCLI.
	var out, errBuf bytes.Buffer
	code := exthelper.RunCLI("nectere-instantia-witness", eng, []string{"--version"}, strings.NewReader(""), &out, &errBuf)
	check(t, code == 0 && strings.HasPrefix(out.String(), "nectere-instantia-witness ") && len(strings.Fields(out.String())) == 2, "--version: code=%d out=%q", code, out.String())

	out.Reset()
	errBuf.Reset()
	code = exthelper.RunCLI("nectere-instantia-witness", eng, []string{"--unsupported-nectere-flag"}, strings.NewReader(""), &out, &errBuf)
	check(t, code == 2, "unknown flag exit=%d want 2", code)

	out.Reset()
	errBuf.Reset()
	code = exthelper.RunCLI("nectere-instantia-witness", eng, []string{"--oneshot"}, strings.NewReader("{"), &out, &errBuf)
	check(t, code == 1, "--oneshot bad frame exit=%d want 1", code)

	// --oneshot confirmed_counterexample exits 1 and surfaces Smallest finding.
	out.Reset()
	errBuf.Reset()
	beforeTurn := must[[]byte](t)(json.Marshal(exthelper.IncomingMessage{
		ID: "refute-1", Type: "turn",
		Payload: mustJSON(t, InstantiaWitnessPayload{Action: "verify_evidence", ClaimSHA256: beforeFx.pin, Evidence: json.RawMessage(beforeEvBytes)}),
	}))
	code = exthelper.RunCLI("nectere-instantia-witness", eng, []string{"--oneshot"}, bytes.NewReader(beforeTurn), &out, &errBuf)
	check(t, code == 1, "--oneshot refuted exit=%d want 1", code)
	var refuteEnv struct {
		OK            bool                   `json:"ok"`
		Agent         string                 `json:"agent"`
		ZeroLLMTokens bool                   `json:"zero_llm_tokens"`
		Data          InstantiaWitnessResult `json:"data"`
	}
	check(t, json.Unmarshal(out.Bytes(), &refuteEnv) == nil && !refuteEnv.OK && refuteEnv.ZeroLLMTokens &&
		refuteEnv.Agent == "instantia-refutation-witness" && refuteEnv.Data.Verdict == InstantiaVerdictConfirmed &&
		refuteEnv.Data.Smallest != nil && refuteEnv.Data.Smallest.Input == "2024-03-01T00:30:00+01:00",
		"oneshot refuted env: %+v", refuteEnv)

	// --oneshot surviving evidence exits 0.
	out.Reset()
	errBuf.Reset()
	afterTurn := must[[]byte](t)(json.Marshal(exthelper.IncomingMessage{
		ID: "ok-1", Type: "turn",
		Payload: mustJSON(t, InstantiaWitnessPayload{Action: "verify_evidence", ClaimSHA256: afterFx.pin, Evidence: json.RawMessage(afterEvBytes)}),
	}))
	code = exthelper.RunCLI("nectere-instantia-witness", eng, []string{"--oneshot"}, bytes.NewReader(afterTurn), &out, &errBuf)
	check(t, code == 0, "--oneshot survived exit=%d out=%s err=%s", code, out.String(), errBuf.String())

	// 2. Compile and run real cmd/nectere-instantia-witness over NDJSON stdio.
	binPath := filepath.Join(t.TempDir(), "nectere-instantia-witness")
	buildCmd := exec.Command("go", "build", "-o", binPath, "../cmd/nectere-instantia-witness")
	if bOut, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("build cmd/nectere-instantia-witness: %v\n%s", bErr, bOut)
	}

	var stream bytes.Buffer
	stream.WriteString("{\n")
	enc := json.NewEncoder(&stream)
	for _, msg := range []exthelper.IncomingMessage{
		{ID: "p1", Type: "ping"},
		{ID: "chk1", Type: "turn", Payload: json.RawMessage(`{"checks":[{"kind":"artifact_check","inline_content":"ok","must_contain":["ok"]}],"submit_review":false}`)},
		{ID: "v1", Type: "turn", Payload: mustJSON(t, InstantiaWitnessPayload{Action: "verify_evidence", ClaimSHA256: afterFx.pin, Evidence: json.RawMessage(afterEvBytes)})},
		{ID: "s1", Type: "shutdown"},
	} {
		check(t, enc.Encode(msg) == nil, "encode stream msg")
	}
	runCmd := exec.Command(binPath)
	runCmd.Stdin = &stream
	stdout, err := runCmd.Output()
	check(t, err == nil, "run nectere-instantia-witness NDJSON: %v", err)

	scan := bufio.NewScanner(bytes.NewReader(stdout))
	wantFrames := []struct {
		id, typ string
		ok      bool
	}{
		{"", "error", false},
		{"p1", "pong", true},
		{"chk1", "turn_result", true},
		{"v1", "turn_result", true},
		{"s1", "shutdown_ack", true},
	}
	for i, w := range wantFrames {
		check(t, scan.Scan(), "missing stdout frame %d", i)
		var got exthelper.OutgoingMessage
		check(t, json.Unmarshal(scan.Bytes(), &got) == nil, "parse frame %d", i)
		check(t, got.ID == w.id && got.Type == w.typ && got.OK == w.ok && got.ZeroLLMTokens && got.Agent == "instantia-refutation-witness",
			"frame %d: got=%+v want=%+v", i, got, w)
	}
	check(t, !scan.Scan() && scan.Err() == nil, "unexpected trailing NDJSON output")

	// 3. Validate agent.json contract & verifier role inference safety.
	manifestRaw, err := os.ReadFile(filepath.Join("..", "packages", "instantia-refutation-witness", "agents", "instantia-refutation-witness", "agent.json"))
	check(t, err == nil, "read agent.json: %v", err)
	var manifest struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		MainAgent   bool   `json:"main_agent"`
		Subagent    bool   `json:"subagent"`
		Hidden      bool   `json:"hidden"`
		CommandSpec struct {
			Command string `json:"command"`
		} `json:"command_spec"`
	}
	check(t, json.Unmarshal(manifestRaw, &manifest) == nil, "unmarshal agent.json")
	check(t, manifest.Name == "instantia-refutation-witness" && !manifest.MainAgent && manifest.Subagent && manifest.Hidden &&
		manifest.CommandSpec.Command == "bin/nectere-instantia-witness", "manifest mismatch: %+v", manifest)
	check(t, !strings.Contains(strings.ToLower(manifest.Description), "coordinator") &&
		strings.Contains(strings.ToLower(manifest.Description), "witness"), "manifest role keywords: %q", manifest.Description)

	// 4. Confirm zero dependency on github.com/WillBeebe/instantia (no module cycle).
	depsOut, err := exec.Command("go", "list", "-f", `{{join .Deps "\n"}}`, "../cmd/nectere-instantia-witness").CombinedOutput()
	check(t, err == nil, "go list deps: %v\n%s", err, depsOut)
	check(t, !strings.Contains(string(depsOut), "github.com/WillBeebe/instantia"), "forbidden cycle dependency found in deps:\n%s", depsOut)
}
