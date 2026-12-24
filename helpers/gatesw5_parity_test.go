package helpers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/fabrica"
	"github.com/WillBeebe/nectere-extensions/helpers/internal/gatesw5"
	fabricaw5 "github.com/WillBeebe/nectere-extensions/helpers/internal/gatesw5/fabrica"
	"github.com/WillBeebe/nectere/v2/exthelper"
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
