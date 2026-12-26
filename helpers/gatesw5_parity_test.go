package helpers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/fabrica"
	"github.com/WillBeebe/nectere-extensions/helpers/internal/gatesw5"
	fabricaw5 "github.com/WillBeebe/nectere-extensions/helpers/internal/gatesw5/fabrica"
	"github.com/WillBeebe/nectere/sdk/exthelper"
	"github.com/WillBeebe/nectere/v2/fides"
)

func TestGatesW5_HexAndArtifactVerificationParity(t *testing.T) {
	good := strings.Repeat("0123456789abcdef", 4)
	upper := strings.ToUpper(good)
	oversized := good + strings.Repeat("a", 200)
	badUTF8 := strings.Repeat("\xff", 64)

	check(t, isLowerHex64(good), "expected valid 64 lowercase hex")
	check(t, !isLowerHex64(""), "empty hex must fail")
	check(t, !isLowerHex64(good[:63]), "63-byte hex must fail")
	check(t, !isLowerHex64(good+"0"), "65-byte hex must fail")
	check(t, !isLowerHex64(upper), "uppercase hex must fail")
	check(t, !isLowerHex64(oversized), "oversized hex (>128B) must fail")
	check(t, !isLowerHex64(badUTF8), "non-UTF8 hex must fail")

	// Direct gatesw5.TryVerifyMcpArtifactResponse parity
	dVal, dEmpty, dTL, dU8 := gatesStrMeta(good, 128)
	out, err := gatesw5.TryVerifyMcpArtifactResponse(true, true, false, dVal, dEmpty, dTL, dU8, dVal, dEmpty, dTL, dU8)
	check(t, err == nil && out.Ok, "valid artifact response should pass: %v %+v", err, out)

	outTrunc, err := gatesw5.TryVerifyMcpArtifactResponse(true, true, true, dVal, dEmpty, dTL, dU8, dVal, dEmpty, dTL, dU8)
	check(t, err == nil && !outTrunc.Ok, "truncated artifact must fail")

	// Oversized digest (>128B) passed explicitly with empty=false, too_long=true must fail cleanly without misclassifying as empty.
	oVal, oEmpty, oTL, oU8 := gatesStrMeta(oversized, 128)
	check(t, !oEmpty && oTL && oU8, "expected oversized meta flags")
	okHex, err := gatesw5.TryIsLowerHex64(oVal, oEmpty, oTL, oU8)
	check(t, err == nil && !okHex, "oversized digest must fail hex check")

	// Digest mismatch via readVerifiedMCPArtifact
	cli := &mockSidecarClient{mcpHandler: func(tool string, _ map[string]any) (*exthelper.MCPCallResult, error) {
		return &exthelper.MCPCallResult{StructuredContent: map[string]any{
			"content":   "hello",
			"truncated": false,
			"digest":    good,
		}}, nil
	}}
	_, _, verr := readVerifiedMCPArtifact(context.Background(), cli, "swm", "task", "output")
	check(t, verr != nil && strings.Contains(verr.Error(), "digest-verified"), "expected digest verification failure, got %v", verr)
}

func TestGatesW5_ChunkedCountLinesAndContentAssertions(t *testing.T) {
	check(t, countLines("") == 0, "empty countLines = %d", countLines(""))
	check(t, countLines("one") == 1, "single line without nl")
	check(t, countLines("one\n") == 1, "single line with trailing nl")
	check(t, countLines("\n") == 1, "single newline")
	check(t, countLines("\n\n") == 2, "two newlines")

	// Span multiple 4096-byte chunks with newlines exactly on chunk boundaries + binary non-UTF8 bytes.
	chunkBoundary := strings.Repeat("a", 4095) + "\n" + "\xff\xfe" + strings.Repeat("b", 4094) + "\n" + "tail"
	check(t, countLines(chunkBoundary) == 3, "multi-chunk countLines = %d want 3", countLines(chunkBoundary))
	check(t, countLines(chunkBoundary+"\n") == 3, "multi-chunk trailing nl = %d want 3", countLines(chunkBoundary+"\n"))

	// Oversized pattern (> 512 bytes) in MustContain / MustNotContain must never be truncated or wiped.
	longNeedle := strings.Repeat("needle-", 100) // 700 bytes
	content := "prefix " + longNeedle + " suffix"
	sum := sha256.Sum256([]byte(content))
	digest := hex.EncodeToString(sum[:])

	err := evaluateContentAssertions(content, GateCheckSpec{
		MinBytes:       len(content),
		MaxBytes:       len(content),
		MaxLines:       1,
		ExpectedSHA256: digest,
		MustContain:    []string{longNeedle},
		MustNotContain: []string{"forbidden-token"},
	})
	check(t, err == nil, "exact assertions with 700B needle failed: %v", err)

	missErr := evaluateContentAssertions("short content", GateCheckSpec{MustContain: []string{longNeedle}})
	check(t, missErr != nil && strings.Contains(missErr.Error(), longNeedle), "missing 700B needle error must keep full needle text: %v", missErr)

	banErr := evaluateContentAssertions(content, GateCheckSpec{MustNotContain: []string{longNeedle}})
	check(t, banErr != nil && strings.Contains(banErr.Error(), longNeedle), "banned 700B needle error must keep full needle text: %v", banErr)

	// truncateString parity
	check(t, truncateString("abcdef", 10) == "abcdef", "short string unchanged")
	check(t, truncateString("abcdef", 0) == "abcdef", "maxLen<=0 unchanged")
	check(t, truncateString("abcdef", 3) == "abc", "maxLen<=3 no ellipsis")
	check(t, truncateString("abcdef", 5) == "ab...", "maxLen=5 adds ellipsis")
}

func TestGatesW5_PacerNormalizationAndAIMDParity(t *testing.T) {
	nan := math.NaN()
	pol := normalizePacerPolicy(PacerPolicy{
		MinConcurrency:     0,
		MaxConcurrency:     0,
		DecreaseFactor:     nan,
		SoftQuotaFloorPct:  20,
		HardQuotaFloorPct:  25, // >= soft floor -> halves to 10
		ErrorRateTrigger:   1.5,
		VerifierReservePct: nan,
	})
	check(t, pol.MinConcurrency == defaultPacerMinConcurrency, "default min concurrency")
	check(t, pol.MaxConcurrency == defaultPacerMaxConcurrency, "default max concurrency")
	check(t, pol.DecreaseFactor == defaultPacerDecreaseFactor, "NaN decrease factor fallback")
	check(t, pol.HardQuotaFloorPct == 10.0, "hard >= soft halves to 10, got %v", pol.HardQuotaFloorPct)
	check(t, pol.ErrorRateTrigger == defaultPacerErrorRateTrigger, "invalid error rate trigger fallback")
	check(t, pol.VerifierReservePct == defaultPacerVerifierReserve, "NaN reserve pct fallback")

	eng := NewPacerEngine()
	fixedNow := time.Unix(1700000000, 0).UTC()
	eng.now = func() time.Time { return fixedNow }

	// Whitespace-only BucketID should fall back to Family; oversized >256B BucketID should preserve untouched full name.
	longID := "bucket-" + strings.Repeat("x", 300)
	dec := eng.evaluate("scope-edge", PacerInput{
		ReadyTasks:    4,
		ActiveWorkers: 1,
		QuotaBuckets: []QuotaBucketSample{
			{BucketID: "   ", Family: "fam-fallback", RemainingPct: 10.0},
			{BucketID: longID, RemainingPct: 12.0},
		},
		Policy: PacerPolicy{SoftQuotaFloorPct: 15.0, HardQuotaFloorPct: 5.0, CooldownSeconds: 10},
	}, fixedNow)
	check(t, dec.Action == "decrease", "expected decrease, got %s", dec.Action)
	check(t, dec.BackoffMs == 1000, "expected 1000ms first drop backoff, got %d", dec.BackoffMs)
	joined := strings.Join(dec.ThrottledBuckets, ",")
	check(t, strings.Contains(joined, "fam-fallback"), "whitespace bucket_id should fall back to family, got %v", dec.ThrottledBuckets)
	check(t, strings.Contains(joined, longID), "oversized >256B bucket_id must remain intact, got %v", dec.ThrottledBuckets)
}

func TestGatesW5_FidesPolicyAndPinsParity(t *testing.T) {
	neg := int64(-1)
	check(t, (FidesStandingPolicy{MinAccepted: &neg}).Validate() != nil, "negative min_accepted rejected")
	check(t, (FidesStandingPolicy{RequireCoverage: "invalid"}).Validate() != nil, "invalid coverage rejected")
	check(t, (FidesStandingPolicy{RequireCoverage: " attested "}).Validate() == nil, "whitespace-padded valid coverage accepted")

	minAcc := int64(5)
	maxRej := int64(1)
	minFam := int64(2)
	violations, err := EvaluateFidesPolicy(fides.Standing{
		Coverage:        fides.Selected,
		Accepted:        3,
		Rejected:        2,
		WitnessFamilies: []string{"claude"},
	}, FidesStandingPolicy{
		MinAccepted:        &minAcc,
		MaxRejected:        &maxRej,
		MinWitnessFamilies: &minFam,
		RequireCoverage:    "goal_scoped",
	})
	check(t, err == nil && len(violations) == 4, "expected 4 policy violations, got %v (err=%v)", violations, err)

	// Large uint64 counts on Standing without signed-to-unsigned truncation.
	largeLimit := int64(math.MaxInt64)
	largeViol, lerr := EvaluateFidesPolicy(fides.Standing{
		Coverage: fides.Attested,
		Accepted: math.MaxUint64,
	}, FidesStandingPolicy{MinAccepted: &largeLimit})
	check(t, lerr == nil && len(largeViol) == 0, "MaxUint64 accepted satisfies MaxInt64 min_accepted: %v %v", largeViol, lerr)

	// Pin validation edge cases
	hexA := strings.Repeat("a", 64)
	hexB := strings.Repeat("b", 64)
	errDup := fidesValidatePins(fides.Pins{
		SubjectID: hexA,
		Handoffs: []fides.HandoffPin{
			{TaskID: hexA, ResultHash: hexB},
			{TaskID: hexA, ResultHash: hexB},
		},
	})
	check(t, errDup != nil && strings.Contains(errDup.Error(), "duplicate handoff"), "duplicate handoff pin expected, got %v", errDup)

	errSelf := fidesValidatePins(fides.Pins{
		SubjectID: hexA,
		Handoffs:  []fides.HandoffPin{{TaskID: hexA, ResultHash: hexB}},
		Attestation: &fides.AttestationPin{
			AttestorID: hexA, ScopeHash: hexA, Digest: hexB, Revision: 1,
		},
	})
	check(t, errSelf != nil && strings.Contains(errSelf.Error(), "attestor cannot equal subject"), "self-attestation must fail: %v", errSelf)
}

func TestFabricaGW5_PolicyMathIDsPathsSlugsAndMounts(t *testing.T) {
	pol := fabricaGuardNormalizePolicy(FabricaGuardPolicy{
		BudgetWarnPct:                   98,
		BudgetHardPct:                   90,
		UnsettledHoldWarnRatio:          math.NaN(),
		UnsettledHoldHighRatio:          0.7,
		MaxUnsettledCallsPerReservation: -5,
		MaxUnsettledHoldAgeSeconds:      0,
		MaxFindings:                     9999,
	})
	check(t, pol.BudgetWarnPct == 90 && pol.BudgetHardPct == 90, "warn clamped to hard: %+v", pol)
	check(t, pol.UnsettledHoldWarnRatio == fabricaGuardDefaultHoldWarnRatio, "NaN hold warn fallback: %+v", pol)
	check(t, pol.MaxFindings == fabricaGuardHardMaxFindings, "MaxFindings clamped to hard max: %+v", pol)

	sum, ok := fabricaGuardCheckedAddInt64(math.MaxInt64, 1)
	check(t, !ok && sum == 0, "MaxInt64 + 1 must overflow")
	check(t, !fabricaGuardCountersReconcile(-1, 5, 4), "negative counters must not reconcile")
	check(t, fabricaGuardCountersReconcile(4, 6, 10), "4+6==10 reconciles")

	// Exact + oversized Grant ID & POSIX mount path parity
	check(t, fabricaGuardValidGrantID("gpt-5.4"), "valid grant id")
	check(t, !fabricaGuardValidGrantID("gpt-*"), "wildcard grant id rejected")
	check(t, !fabricaGuardValidGrantID(strings.Repeat("a", 600)+"*"), "oversized invalid grant id rejected")
	check(t, fabricaGuardValidGrantID(strings.Repeat("a", 600)), "oversized valid grant id accepted")

	check(t, fabricaGuardValidPOSIXMountPath("/var/ws/app"), "clean POSIX path valid")
	check(t, !fabricaGuardValidPOSIXMountPath("/"), "root path rejected")
	check(t, !fabricaGuardValidPOSIXMountPath("/var/ws/../etc"), "dotdot path rejected")
	check(t, !fabricaGuardPathsOverlap("/var/a", "/var/ab"), "sibling /var/a vs /var/ab must not overlap")
	check(t, fabricaGuardPathsOverlap("/var/a", "/var/a/sub"), "parent/child must overlap")

	check(t, fabricaGuardSlug("!!!") == "default", "empty slug falls back to default")
	check(t, len(fabricaGuardSlug(strings.Repeat("a", 80))) == 40, "slug truncated to 40 bytes")

	// Finalize safety when > 512 findings are present.
	aud := &fabricaGuardAuditor{policy: pol}
	for i := 0; i < 600; i++ {
		aud.findings = append(aud.findings, FabricaGuardFinding{
			Code: "synthetic_code", Severity: "warning", Detail: string(rune('a'+(i%26))) + " " + time.Duration(i).String(),
		})
	}
	res := aud.finalize()
	check(t, res.Status == "warn" && res.Summary.FindingsTotal == 600 && len(res.Findings) == pol.MaxFindings,
		"expected >512 finding count preservation, got status=%s total=%d len=%d", res.Status, res.Summary.FindingsTotal, len(res.Findings))

	// Direct fabricaw5 CallEvent settle order: wrong model + stale fence caught BEFORE already-settled idempotent retry.
	evOut, err := fabricaw5.TryEvaluateCallEventStep(fabricaw5.CallEventIn{
		Op: "settle", OpEmpty: false, FenceToken: 1,
		CallId: "c1", CallIdUtf8: true, HasState: true, ResFound: true, ResFence: 2,
		ResActive: true, ResHasGrants: true, CallExists: true,
		ExistingSettled: true, ExistingModelMatch: false, ExistingActualMatch: true,
		ExistingUpperTok: 100, ExistingUpperSpend: 1000,
	})
	check(t, err == nil && evOut.RejectedFence && evOut.RejectedModelMismatch && !evOut.MutateSettle,
		"settle must validate fence/model BEFORE settled short-circuit: %+v err=%v", evOut, err)

	// Unused fabrica import guard sanity
	check(t, fabrica.StatusActive != "", "fabrica package active status present")
}

func TestGatesW5_PacerNaNErrorRateNoSpuriousDecrease(t *testing.T) {
	eng := NewPacerEngine()
	fixedNow := time.Unix(1700000100, 0).UTC()
	eng.now = func() time.Time { return fixedNow }

	// NaN ErrorRate must NOT satisfy error_rate >= trigger under IEEE-754 parity (no spurious decrease).
	dec := eng.evaluate("scope-nan", PacerInput{
		ReadyTasks:    6,
		ActiveWorkers: 1,
		ErrorRate:     math.NaN(),
		QuotaBuckets: []QuotaBucketSample{
			{BucketID: "nan-bucket", RemainingPct: math.NaN()},
		},
	}, fixedNow)
	check(t, dec.Action == "increase", "NaN error_rate should not trigger decrease, got action=%s reasons=%v", dec.Action, dec.Reasons)
	check(t, dec.RecommendedConcurrency == defaultPacerInitialLimit+1, "expected concurrency increase to %d, got %d", defaultPacerInitialLimit+1, dec.RecommendedConcurrency)
	check(t, dec.CleanWindowStreak == 1, "expected clean_streak=1, got %d", dec.CleanWindowStreak)
	check(t, dec.BackoffMs == 0, "expected backoff=0, got %d", dec.BackoffMs)
	check(t, !strings.Contains(strings.Join(dec.Reasons, ";"), "error_rate"), "unexpected error_rate reason: %v", dec.Reasons)

	// -Inf ErrorRate must also not trigger decrease.
	decNegInf := eng.evaluate("scope-neginf", PacerInput{
		ReadyTasks:    6,
		ActiveWorkers: 1,
		ErrorRate:     math.Inf(-1),
	}, fixedNow)
	check(t, decNegInf.Action == "increase", "-Inf error_rate should not trigger decrease, got %s", decNegInf.Action)

	// Finite ErrorRate >= trigger (0.15) must trigger decrease.
	decTrig := eng.evaluate("scope-trig", PacerInput{
		ReadyTasks:    6,
		ActiveWorkers: 1,
		ErrorRate:     0.15,
	}, fixedNow)
	check(t, decTrig.Action == "decrease", "0.15 error_rate must trigger decrease, got %s", decTrig.Action)
	check(t, strings.Contains(strings.Join(decTrig.Reasons, ";"), "error_rate=0.15>=0.15"), "expected error_rate reason, got %v", decTrig.Reasons)
}

func TestFabricaGW5_HugeModelBudgetRatioAndRoundingParity(t *testing.T) {
	// Direct TryEvaluateModelBudget must not trap on huge used/limit ratios (e.g. 1e17 / 100 or MaxInt64 / 1).
	for _, tc := range []struct {
		usedTok, maxTok int64
	}{
		{1, 3},
		{2, 3},
		{1, 10000},
		{3, 10000},
		{5, 10000},
		{5001, 10000},
		{15, 100000},
		{25, 100000},
		{-50, 100},
		{100000000000000000, 100},
		{math.MaxInt64, 1},
	} {
		mb, err := fabricaw5.TryEvaluateModelBudget(
			tc.usedTok, 0, 0, 0,
			tc.maxTok, 0, 0,
			true, false, 80.0, 95.0, 0.50, 0.80,
		)
		check(t, err == nil, "TryEvaluateModelBudget(%d/%d) trapped: %v", tc.usedTok, tc.maxTok, err)
		wantPct := (float64(tc.usedTok) / float64(tc.maxTok)) * 100.0
		wantRounded := math.Round(wantPct*100) / 100
		check(t, mb.TokUtilRounded == wantRounded, "round_2dec(%d/%d) got %.17g want %.17g", tc.usedTok, tc.maxTok, mb.TokUtilRounded, wantRounded)
	}

	// End-to-end auditReservationModelCalls repro: limit.MaxTokens=100, settled Actual.Tokens=1e17 (Upper=1) + unsettled hold=90.
	aud := &fabricaGuardAuditor{
		now:           time.Unix(1700000000, 0).UTC(),
		policy:        fabricaGuardNormalizePolicy(FabricaGuardPolicy{}),
		resCharged:    make(map[string]map[string]fabrica.ModelUsage),
		resKnownCalls: make(map[string]map[string]fabrica.ModelCall),
		resLimits: map[string]map[string]fabrica.ModelLimit{
			"res-huge": {"m1": {Model: "m1", MaxTokens: 100}},
		},
	}
	res := &fabrica.Reservation{
		ID:     "res-huge",
		Status: fabrica.StatusActive,
		Grants: &fabrica.Grants{Models: []fabrica.ModelLimit{{Model: "m1", MaxTokens: 100}}},
		ModelCalls: map[string]fabrica.ModelCall{
			"c-settled": {Model: "m1", Upper: fabrica.ModelUsage{Tokens: 1}, Actual: fabrica.ModelUsage{Tokens: 100000000000000000}, Settled: true},
			"c-held":    {Model: "m1", Upper: fabrica.ModelUsage{Tokens: 90}, Settled: false},
		},
	}
	aud.auditReservationModelCalls(res)
	check(t, len(aud.modelBudgets) == 1, "expected 1 model budget status (not silently dropped), got %d", len(aud.modelBudgets))
	if len(aud.modelBudgets) == 1 {
		wantTokPct := math.Round(((float64(100000000000000090)/100.0)*100.0)*100) / 100
		check(t, aud.modelBudgets[0].TokenUtilizationPct == wantTokPct, "unexpected TokenUtilizationPct=%g want %g", aud.modelBudgets[0].TokenUtilizationPct, wantTokPct)
	}
	hasExceeded, hasHoldLeak := false, false
	for _, f := range aud.findings {
		if f.Code == "model_budget_exceeded" && f.CallID == "" {
			hasExceeded = true
		}
		if f.Code == "unsettled_upper_bound_leak" && f.Model == "m1" {
			hasHoldLeak = true
		}
	}
	check(t, hasExceeded, "expected cumulative model_budget_exceeded finding, got %+v", aud.findings)
	check(t, hasHoldLeak, "expected per-model unsettled_upper_bound_leak finding, got %+v", aud.findings)
}

func TestFabricaGW5_CallEventUnknownReservationZeroFenceAndTrimmedOp(t *testing.T) {
	aud := &fabricaGuardAuditor{
		now:           time.Unix(1700000000, 0).UTC(),
		policy:        fabricaGuardNormalizePolicy(FabricaGuardPolicy{}),
		resByID:       map[string]*fabrica.Reservation{},
		resCharged:    map[string]map[string]fabrica.ModelUsage{},
		resLimits:     map[string]map[string]fabrica.ModelLimit{},
		resKnownCalls: map[string]map[string]fabrica.ModelCall{},
	}
	st := &fabrica.State{}
	err := aud.auditCallEvents(st, []FabricaCallEvent{
		{Operation: "reserve", ReservationID: "res-unknown", FenceToken: 0, CallID: "c1", Model: "m1"},
		{Operation: "   ", ReservationID: "res-unknown", FenceToken: 1, CallID: "c2", Model: "m1"},
	})
	check(t, err == nil, "auditCallEvents failed: %v", err)
	hasFenceDrift, hasNotFound, hasUnsupported := false, false, false
	for _, f := range aud.findings {
		switch f.Code {
		case "fence_token_drift":
			hasFenceDrift = true
		case "reservation_not_found":
			hasNotFound = true
		case "unsupported_call_operation":
			hasUnsupported = true
		}
	}
	check(t, hasFenceDrift && hasNotFound, "unknown reservation with FenceToken==0 must emit BOTH fence_token_drift and reservation_not_found; got %+v", aud.findings)
	check(t, !hasUnsupported, "whitespace-only operation must default to reserve, not unsupported_call_operation; got %+v", aud.findings)
}

func TestFabricaGW5_SlugifyMultiByteRunes(t *testing.T) {
	check(t, fabricaGuardSlug("aαb") == "a-b", "multi-byte rune must emit single hyphen, got %q", fabricaGuardSlug("aαb"))
	check(t, fabricaGuardSlug("a😀b") == "a-b", "4-byte emoji must emit single hyphen, got %q", fabricaGuardSlug("a😀b"))
	check(t, fabricaGuardSlug("αa") == "a", "leading multi-byte rune skipped, got %q", fabricaGuardSlug("αa"))
	res, err := fabricaw5.TrySlugify("aαb")
	check(t, err == nil && res.F0 && res.F1 == "a-b", "direct TrySlugify(\"aαb\") got %+v err=%v", res, err)
}

func TestFabricaGW5_MountCleanPathAndControlsOversizedNonAlias(t *testing.T) {
	// Uncleaned non-symlink path "/var/ws/a/" with empty ResolvedPath must emit invalid_workspace_scope without spurious symlinked_workspace_mount.
	aud := &fabricaGuardAuditor{policy: fabricaGuardNormalizePolicy(FabricaGuardPolicy{})}
	aud.auditMountObservations([]FabricaMountObservation{
		{MachineID: "m1", ReservationID: "r1", Path: "/var/ws/a/", Kind: "directory", ActualKind: "directory"},
	})
	hasInvalid, hasSymlink := false, false
	for _, f := range aud.findings {
		if f.Code == "invalid_workspace_scope" {
			hasInvalid = true
		}
		if f.Code == "symlinked_workspace_mount" {
			hasSymlink = true
		}
	}
	check(t, hasInvalid && !hasSymlink, "uncleaned non-symlink path should emit invalid_workspace_scope only, got %+v", aud.findings)

	// Distinct oversized (>512B) model IDs must not alias to "" and falsely satisfy Controls.
	audCtrl := &fabricaGuardAuditor{policy: fabricaGuardNormalizePolicy(FabricaGuardPolicy{})}
	audCtrl.auditControlsMatch("r1", "", "m1",
		&fabrica.Controls{ModelGate: true, WorkspaceIsolation: true, Models: []fabrica.ModelLimit{{Model: strings.Repeat("a", 600), MaxTokens: 1000}}},
		&fabrica.Grants{Models: []fabrica.ModelLimit{{Model: strings.Repeat("b", 600), MaxTokens: 100}}},
		0, 0,
	)
	hasModelMismatch := false
	for _, f := range audCtrl.findings {
		if f.Code == "controls_model_ceiling_exceeded" {
			hasModelMismatch = true
		}
	}
	check(t, hasModelMismatch, "distinct oversized model IDs must not false-match Controls; got %+v", audCtrl.findings)
}

func TestFabricaGW5_MountObservationsStringOverflowAndNonUTF8Parity(t *testing.T) {
	hasCode := func(fs []FabricaGuardFinding, code string) bool {
		for _, f := range fs {
			if f.Code == code {
				return true
			}
		}
		return false
	}

	// (a) Different machines with >256B MachineIDs must NOT alias to "" and emit overlapping_workspace_mount.
	audDiffMach := &fabricaGuardAuditor{policy: fabricaGuardNormalizePolicy(FabricaGuardPolicy{})}
	audDiffMach.auditMountObservations([]FabricaMountObservation{
		{MachineID: strings.Repeat("a", 257), ReservationID: "r1", Path: "/var/ws/shared", Kind: "directory", ActualKind: "directory", Access: "read_write"},
		{MachineID: strings.Repeat("b", 257), ReservationID: "r2", Path: "/var/ws/shared", Kind: "directory", ActualKind: "directory", Access: "read_write"},
	})
	check(t, audDiffMach.summary.MountsAudited == 2, "expected MountsAudited=2, got %d", audDiffMach.summary.MountsAudited)
	check(t, !hasCode(audDiffMach.findings, "overlapping_workspace_mount"), "distinct >256B MachineIDs must not false-overlap; got %+v", audDiffMach.findings)

	// (a') Same >256B MachineID on overlapping mounts MUST emit overlapping_workspace_mount.
	audSameMach := &fabricaGuardAuditor{policy: fabricaGuardNormalizePolicy(FabricaGuardPolicy{})}
	audSameMach.auditMountObservations([]FabricaMountObservation{
		{MachineID: strings.Repeat("a", 257), ReservationID: "r1", Path: "/var/ws/shared", Kind: "directory", ActualKind: "directory", Access: "read_write"},
		{MachineID: strings.Repeat("a", 257), ReservationID: "r2", Path: "/var/ws/shared", Kind: "directory", ActualKind: "directory", Access: "read_write"},
	})
	check(t, hasCode(audSameMach.findings, "overlapping_workspace_mount"), "same >256B MachineID must emit overlapping_workspace_mount; got %+v", audSameMach.findings)

	// (b) >64B ActualKind disagreeing with Kind="file" MUST emit workspace_mount_kind_mismatch.
	audKind := &fabricaGuardAuditor{policy: fabricaGuardNormalizePolicy(FabricaGuardPolicy{})}
	audKind.auditMountObservations([]FabricaMountObservation{
		{MachineID: "m1", ReservationID: "r1", Path: "/var/ws/a", Kind: "file", ActualKind: strings.Repeat("x", 65), Access: "read"},
	})
	check(t, hasCode(audKind.findings, "workspace_mount_kind_mismatch"), ">64B ActualKind vs file must emit workspace_mount_kind_mismatch; got %+v", audKind.findings)

	// (b') Matching >64B Kind and ActualKind must NOT emit workspace_mount_kind_mismatch.
	audKindMatch := &fabricaGuardAuditor{policy: fabricaGuardNormalizePolicy(FabricaGuardPolicy{})}
	audKindMatch.auditMountObservations([]FabricaMountObservation{
		{MachineID: "m1", ReservationID: "r1", Path: "/var/ws/a", Kind: strings.Repeat("x", 65), ActualKind: strings.Repeat("x", 65), Access: "read"},
	})
	check(t, !hasCode(audKindMatch.findings, "workspace_mount_kind_mismatch"), "matching >64B Kind/ActualKind must not mismatch; got %+v", audKindMatch.findings)

	// (c) Shared >256B ReservationID across different machines must trigger sameRes overlap even for read+read.
	sharedRes := strings.Repeat("r", 257)
	audSameRes := &fabricaGuardAuditor{policy: fabricaGuardNormalizePolicy(FabricaGuardPolicy{})}
	audSameRes.auditMountObservations([]FabricaMountObservation{
		{MachineID: "m1", ReservationID: sharedRes, Path: "/var/ws/a", Kind: "directory", ActualKind: "directory", Access: "read"},
		{MachineID: "m2", ReservationID: sharedRes, Path: "/var/ws/a/sub", Kind: "directory", ActualKind: "directory", Access: "read"},
	})
	check(t, hasCode(audSameRes.findings, "overlapping_workspace_mount"), "shared >256B ReservationID must trigger overlapping_workspace_mount; got %+v", audSameRes.findings)

	// (d) >1024B ResolvedPath must still detect overlap (and valid >1024B path must not falsely flag invalid_workspace_scope).
	longBase := "/var/" + strings.Repeat("p", 1025)
	audLongPath := &fabricaGuardAuditor{policy: fabricaGuardNormalizePolicy(FabricaGuardPolicy{})}
	audLongPath.auditMountObservations([]FabricaMountObservation{
		{MachineID: "m1", ReservationID: "r1", Path: longBase, ResolvedPath: longBase, Kind: "directory", ActualKind: "directory", Access: "read_write"},
		{MachineID: "m1", ReservationID: "r2", Path: longBase + "/sub", ResolvedPath: longBase + "/sub", Kind: "directory", ActualKind: "directory", Access: "read_write"},
	})
	check(t, hasCode(audLongPath.findings, "overlapping_workspace_mount"), ">1024B ResolvedPath must emit overlapping_workspace_mount; got %+v", audLongPath.findings)
	check(t, !hasCode(audLongPath.findings, "invalid_workspace_scope"), "clean >1024B POSIX path must remain valid; got %+v", audLongPath.findings)

	// (e) Invalid UTF-8 MachineIDs must not alias to "".
	audBadUTF8 := &fabricaGuardAuditor{policy: fabricaGuardNormalizePolicy(FabricaGuardPolicy{})}
	audBadUTF8.auditMountObservations([]FabricaMountObservation{
		{MachineID: "m-\xff", ReservationID: "r1", Path: "/var/ws/shared", Kind: "directory", ActualKind: "directory", Access: "read_write"},
		{MachineID: "m-\xfe", ReservationID: "r2", Path: "/var/ws/shared", Kind: "directory", ActualKind: "directory", Access: "read_write"},
	})
	check(t, !hasCode(audBadUTF8.findings, "overlapping_workspace_mount"), "distinct invalid-UTF8 MachineIDs must not alias; got %+v", audBadUTF8.findings)

	// (f) Direct Fari TryAuditMountObservations refuses string overflow instead of aliasing.
	directRes, directErr := fabricaw5.TryAuditMountObservations([]fabricaw5.MountObsIn{
		{
			MachineIdTooLong: true, MachineIdUtf8: true,
			ReservationIdUtf8: true, Path: "/var/ws/shared", PathUtf8: true,
			CleanPath: "/var/ws/shared", CleanPathUtf8: true,
			ResolvedPath: "/var/ws/shared", ResolvedPathUtf8: true,
			Kind: "directory", KindUtf8: true, Access: "read_write", AccessUtf8: true,
			ActualKind: "directory", ActualKindUtf8: true, SymlinkEmpty: true,
		},
	}, false)
	check(t, directErr == nil && !directRes.Ok && directRes.ErrCode == "string_overflow", "direct Fari must reject string overflow cleanly; got %+v err=%v", directRes, directErr)
}

func TestGatesW5_PacerPosInfInt64OverflowAndBucketFallbackParity(t *testing.T) {
	eng := NewPacerEngine()
	fixedNow := time.Unix(1700000200, 0).UTC()
	eng.now = func() time.Time { return fixedNow }

	// 2(a) +Inf ErrorRate MUST trigger decrease (IEEE-754 parity: +Inf >= trigger).
	decPosInf := eng.evaluate("scope-posinf", PacerInput{
		ReadyTasks:    6,
		ActiveWorkers: 1,
		ErrorRate:     math.Inf(1),
	}, fixedNow)
	check(t, decPosInf.Action == "decrease", "+Inf error_rate must trigger decrease, got action=%s reasons=%v", decPosInf.Action, decPosInf.Reasons)
	check(t, decPosInf.RecommendedConcurrency == 2, "expected concurrency 4->2, got %d", decPosInf.RecommendedConcurrency)
	check(t, decPosInf.BackoffMs == 1000, "expected backoff 1000ms, got %d", decPosInf.BackoffMs)
	check(t, strings.Contains(strings.Join(decPosInf.Reasons, ";"), "error_rate=+Inf>=0.15"), "expected +Inf error_rate reason, got %v", decPosInf.Reasons)

	// Direct Fari NaN defense even if caller omits error_rate_is_nan.
	nanStep, nanErr := gatesw5.TryEvaluatePacerStep(gatesw5.PacerStepIn{
		NowUnix: 100, ReadyTasks: 6, ActiveWorkers: 1, ErrorRate: math.NaN(), ErrorRateIsNan: false,
	}, gatesw5.PacerStateRec{Limit: 4, Initialized: true})
	check(t, nanErr == nil && nanStep.Ok && nanStep.Action == "increase", "direct Fari NaN guard failed: %+v err=%v", nanStep, nanErr)

	// 2(b) Extreme Int64 values must NOT trap F5-BOUND or drop below MinConcurrency.
	decMaxBoth := eng.evaluate("scope-max-both", PacerInput{
		ReadyTasks:    math.MaxInt64,
		ActiveWorkers: 1,
		QueuedSpawns:  1,
	}, fixedNow)
	check(t, decMaxBoth.Action == "increase" && decMaxBoth.RecommendedConcurrency == defaultPacerInitialLimit+1 && decMaxBoth.RecommendedDispatchBatch == defaultPacerInitialLimit,
		"MaxInt64 ReadyTasks + QueuedSpawns=1 + ActiveWorkers=1 failed: %+v", decMaxBoth)

	decMaxActive := eng.evaluate("scope-max-active", PacerInput{
		ReadyTasks:    math.MaxInt64,
		ActiveWorkers: 1,
	}, fixedNow)
	check(t, decMaxActive.Action == "increase" && decMaxActive.RecommendedConcurrency == defaultPacerInitialLimit+1,
		"MaxInt64 ReadyTasks + ActiveWorkers=1 failed: %+v", decMaxActive)

	// Direct Fari extreme Int64 boundary tests (cooldown add/sub, dispatch_batch sub).
	for _, tc := range []struct {
		name string
		in   gatesw5.PacerStepIn
		cur  gatesw5.PacerStateRec
		want string
	}{
		{
			name: "cooldown_add_max",
			in:   gatesw5.PacerStepIn{NowUnix: math.MaxInt64, RateLimit429Count: 1, Policy: gatesw5.PacerPolicyRec{CooldownSeconds: 30}},
			cur:  gatesw5.PacerStateRec{Limit: 4, Initialized: true},
			want: "decrease",
		},
		{
			name: "cooldown_sub_min",
			in:   gatesw5.PacerStepIn{NowUnix: math.MinInt64, ReadyTasks: 10},
			cur:  gatesw5.PacerStateRec{Limit: 4, CooldownUntilUnix: math.MaxInt64, Initialized: true},
			want: "hold",
		},
		{
			name: "dispatch_sub_min_active",
			in:   gatesw5.PacerStepIn{NowUnix: 100, ReadyTasks: 10, ActiveWorkers: math.MinInt64},
			cur:  gatesw5.PacerStateRec{Limit: 4, Initialized: true},
			want: "increase",
		},
	} {
		out, err := gatesw5.TryEvaluatePacerStep(tc.in, tc.cur)
		check(t, err == nil && out.Ok && out.Action == tc.want, "direct Fari %s failed: out=%+v err=%v", tc.name, out, err)
	}

	// 2(b) >256 QuotaBuckets on uninitialized scope must use Go fallback (never hold with concurrency 0 or drop 429 braking).
	manyBuckets := make([]QuotaBucketSample, 260)
	for i := range manyBuckets {
		manyBuckets[i] = QuotaBucketSample{BucketID: fmt.Sprintf("b-%03d", i), RemainingPct: 80.0}
	}
	decMany429 := eng.evaluate("scope-many-429", PacerInput{
		ReadyTasks:        10,
		ActiveWorkers:     2,
		RateLimit429Count: 2,
		QuotaBuckets:      manyBuckets,
		Policy:            PacerPolicy{MinConcurrency: 2, InitialConcurrency: 8, MaxConcurrency: 16},
	}, fixedNow)
	check(t, decMany429.Action == "decrease", ">256 buckets + 429 must decrease, got %+v", decMany429)
	check(t, decMany429.PreviousConcurrency == 8 && decMany429.RecommendedConcurrency == 4, "expected 8->4 (>=MinConcurrency=2), got %d->%d", decMany429.PreviousConcurrency, decMany429.RecommendedConcurrency)
	check(t, decMany429.BackoffMs == 1000 && strings.Contains(strings.Join(decMany429.Reasons, ";"), "429_rate_limits=2"), "expected 429 braking preserved, got %+v", decMany429)

	// >256 QuotaBuckets where bucket #259 triggers hard brake.
	manyBucketsHard := append([]QuotaBucketSample(nil), manyBuckets...)
	manyBucketsHard[259].RemainingPct = 1.0
	decManyHard := eng.evaluate("scope-many-hard", PacerInput{
		ReadyTasks:   10,
		QuotaBuckets: manyBucketsHard,
		Policy:       PacerPolicy{MinConcurrency: 2, InitialConcurrency: 8, MaxConcurrency: 16},
	}, fixedNow)
	check(t, decManyHard.Action == "pause" && decManyHard.PauseNonCritical && decManyHard.RecommendedConcurrency == 2, "bucket #259 hard floor must pause at MinConcurrency=2, got %+v", decManyHard)
	check(t, strings.Contains(strings.Join(decManyHard.ThrottledBuckets, ","), "b-259"), "expected b-259 in ThrottledBuckets, got %v", decManyHard.ThrottledBuckets)
}

func TestGatesW5_GateWitnessPreChecksOver512BeforeRunning(t *testing.T) {
	runnerCalls := 0
	eng := NewGateWitnessEngine()
	eng.CommandRunner = func(_ context.Context, _ []string, _ string, _ time.Duration) (int, string, error) {
		runnerCalls++
		return 0, "ok", nil
	}
	checks := make([]GateCheckSpec, 513)
	for i := range checks {
		checks[i] = GateCheckSpec{Kind: "command", Argv: []string{"true"}}
	}
	resp, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, GateWitnessPayload{Checks: checks}),
	})
	check(t, err != nil && strings.Contains(err.Error(), "512"), "expected >512 limit error, got resp=%+v err=%v", resp, err)
	check(t, runnerCalls == 0, "expected pre-check to reject >512 checks before running any command, got %d calls", runnerCalls)
}
