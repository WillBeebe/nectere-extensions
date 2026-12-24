package helpers

import (
	"math"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/WillBeebe/nectere-extensions/helpers/internal/witnessw5"
	"github.com/WillBeebe/nexum/v3/portus"
)

func TestWitnessW5InstantiaPlanAndTextBoundsParity(t *testing.T) {
	cand := InstantiaSHA256([]byte("witnessw5-candidate"))
	valid512 := strings.Repeat("é", 256) // 512 UTF-8 bytes
	if len(valid512) != InstantiaMaxTextBytes || !utf8.ValidString(valid512) {
		t.Fatalf("test fixture setup wrong")
	}

	// Exact boundary: 64 unique cases and 512-byte Rule/Input/Expected pass both Go Validate() and witnessw5.
	plan := InstantiaPlan{
		Rule:            valid512,
		CandidateSHA256: cand,
		Cases:           make([]InstantiaCase, InstantiaMaxCases),
	}
	// Make all inputs distinct and <= 512 bytes.
	for i := range plan.Cases {
		plan.Cases[i] = InstantiaCase{
			Input:    strings.Repeat("x", 10) + string([]byte{'a' + byte(i/26), 'a' + byte(i%26)}),
			Expected: valid512,
		}
	}
	if err := plan.Validate(); err != nil {
		t.Fatalf("boundary 64-case / 512-byte plan rejected: %v", err)
	}
	wRes, wErr := witnessw5.TryValidateInstantiaPlan(toW5InstantiaPlanReq(plan))
	if wErr != nil || !wRes.Ok {
		t.Fatalf("witnessw5 TryValidateInstantiaPlan boundary failed: res=%+v err=%v", wRes, wErr)
	}

	// Negative boundary cases: 65 cases, 0 cases, 513-byte Rule, 513-byte Input/Expected, invalid UTF-8, duplicate input.
	negPlans := []struct {
		name string
		mod  func(*InstantiaPlan)
	}{
		{"zero_cases", func(p *InstantiaPlan) { p.Cases = nil }},
		{"over_64_cases", func(p *InstantiaPlan) { p.Cases = append(p.Cases, InstantiaCase{Input: "extra", Expected: "ok"}) }},
		{"empty_rule", func(p *InstantiaPlan) { p.Rule = "" }},
		{"513b_rule", func(p *InstantiaPlan) { p.Rule = valid512 + "x" }},
		{"bad_utf8_rule", func(p *InstantiaPlan) { p.Rule = "\xff" }},
		{"513b_input", func(p *InstantiaPlan) { p.Cases[0].Input = valid512 + "z" }},
		{"513b_expected", func(p *InstantiaPlan) { p.Cases[0].Expected = valid512 + "z" }},
		{"bad_utf8_expected", func(p *InstantiaPlan) { p.Cases[0].Expected = "ok\xff" }},
		{"dup_input", func(p *InstantiaPlan) { p.Cases[1].Input = p.Cases[0].Input }},
		{"upper_cand", func(p *InstantiaPlan) { p.CandidateSHA256 = strings.ToUpper(p.CandidateSHA256) }},
	}
	for _, tc := range negPlans {
		t.Run(tc.name, func(t *testing.T) {
			cp := cloneInstantiaPlan(plan)
			tc.mod(&cp)
			if err := cp.Validate(); err == nil {
				t.Fatalf("%s: expected Plan.Validate() error", tc.name)
			}
			r, err := witnessw5.TryValidateInstantiaPlan(toW5InstantiaPlanReq(cp))
			if err != nil || r.Ok {
				t.Fatalf("%s: witnessw5 returned res=%+v err=%v", tc.name, r, err)
			}
		})
	}
}

func TestWitnessW5InstantiaVerdictAndTieBreakParity(t *testing.T) {
	// Lexicographic byte tie-break across 1-byte and 2-byte failing inputs.
	outcomes := []witnessw5.InstantiaOutcomeIn{
		{Input: "é", Expected: "ok", FirstActual: "bad", ReplayActual: "bad", LocalActual: "bad"},
		{Input: "zz", Expected: "ok", FirstActual: "bad", ReplayActual: "bad", LocalActual: "bad"},
		{Input: "b", Expected: "ok", FirstActual: "bad", ReplayActual: "bad", LocalActual: "bad"},
		{Input: "a", Expected: "ok", FirstActual: "ok", ReplayActual: "ok", LocalActual: "ok"},
		{Input: "c", Expected: "ok", FirstActual: "bad", ReplayActual: "bad", LocalActual: "bad"},
	}
	v, err := witnessw5.TryEvaluateInstantiaVerdict(true, true, true, outcomes)
	if err != nil {
		t.Fatalf("TryEvaluateInstantiaVerdict err=%v", err)
	}
	if v.Verdict != InstantiaVerdictConfirmed || v.Cases != 5 || v.Failures != 4 || !v.HasSmallest || v.SmallestInput != "b" {
		t.Fatalf("unexpected verdict: %+v", v)
	}

	// Disagreement at index > 0 yields inconclusive without false counterexample.
	outcomes[3].ReplayActual = "drift"
	inc, err := witnessw5.TryEvaluateInstantiaVerdict(true, true, true, outcomes)
	if err != nil || inc.Verdict != InstantiaVerdictInconclusive || inc.HasSmallest {
		t.Fatalf("expected inconclusive on index>0 replay disagreement: %+v err=%v", inc, err)
	}
}

func TestWitnessW5PortusApprovalScopeReceiptAndDestParity(t *testing.T) {
	// 1. Approval parity (zero size vs empty SHA-256).
	if _, err := portusValidateApproval(&portus.Approval{SHA256: portusEmptySHA256, Size: 0}); err != nil {
		t.Fatalf("zero size with empty sha failed: %v", err)
	}
	nonEmptyDigest := InstantiaSHA256([]byte("non-empty"))
	if _, err := portusValidateApproval(&portus.Approval{SHA256: nonEmptyDigest, Size: 0}); err == nil {
		t.Fatalf("expected error on size=0 with non-empty digest")
	}

	// 2. Receipt overflow-safe size check (e.g., math.MaxInt64).
	res, err := witnessw5.TryValidatePortusReceipt(witnessw5.PortusReceiptReq{
		Schema:              PortusTransferReceiptSchema,
		SchemaValid:         true,
		ProtocolUsed:        "portus/v2-binary",
		ProtocolValid:       true,
		HasResult:           true,
		ResumedBytes:        math.MaxInt64,
		WrittenBytes:        1,
		ResultSha256:        nonEmptyDigest,
		ResultShaValid:      true,
		ResultShaLen:        64,
		ResultShaEqApproved: true,
		ApprovedSize:        math.MaxInt64,
	})
	if err != nil || res.Ok || res.Sentinel != 8 {
		t.Fatalf("overflow check expected Sentinel=8 ErrIntegrity, got res=%+v err=%v", res, err)
	}

	// 3. Destination policy matrix (absent+orphan, nlink=2+orphan, nlink=1+stale partial).
	dOrphan, err := witnessw5.TryEvaluatePortusDestPolicy(witnessw5.PortusDestAuditReq{
		HasTarget: false, OrphanedPartials: 1,
	})
	if err != nil || dOrphan.Ok || dOrphan.Sentinel != 10 {
		t.Fatalf("absent+orphan expected Sentinel=10, got %+v err=%v", dOrphan, err)
	}
	dUnfin, err := witnessw5.TryEvaluatePortusDestPolicy(witnessw5.PortusDestAuditReq{
		HasTarget: true, IsRegular: true, SameFile: true, UidKnown: true, UidMatch: true,
		Nlink: 2, OrphanedPartials: 1, FileSize: 10, ApprovedSize: 10, DigestMatch: true,
	})
	if err != nil || dUnfin.Ok || dUnfin.Sentinel != 11 {
		t.Fatalf("nlink=2+orphan expected Sentinel=11, got %+v err=%v", dUnfin, err)
	}
	dStaleOK, err := witnessw5.TryEvaluatePortusDestPolicy(witnessw5.PortusDestAuditReq{
		HasTarget: true, IsRegular: true, SameFile: true, UidKnown: true, UidMatch: true,
		Nlink: 1, OrphanedPartials: 1, FileSize: 10, ApprovedSize: 10, DigestMatch: true,
	})
	if err != nil || !dStaleOK.Ok || !dStaleOK.BoolVal {
		t.Fatalf("nlink=1+stale partial expected Ok=true,BoolVal=true, got %+v err=%v", dStaleOK, err)
	}

	// 4. Turn router handles oversized >64B action names cleanly without empty-string confusion.
	rLong, err := witnessw5.TryRouteTurnEnvelope(1, true, "", false, true, true, 0)
	if err != nil || rLong.Ok || rLong.ReasonCode != 4 {
		t.Fatalf("oversized action expected unsupported_action (4), got %+v err=%v", rLong, err)
	}
}
