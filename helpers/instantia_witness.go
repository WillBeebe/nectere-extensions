package helpers

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nectere-extensions/helpers/internal/witnessw5"
	"github.com/WillBeebe/nectere/v2/exthelper"
)

func w5TextBounds(s string, maxBytes int) (bounded string, isEmpty, validUTF8, tooLong bool, byteLen int64) {
	isEmpty = s == ""
	validUTF8 = utf8.ValidString(s)
	byteLen = int64(len(s))
	tooLong = len(s) > maxBytes
	if validUTF8 && !tooLong {
		bounded = s
	}
	return
}

const (
	// Wire schema, method domain, and reserved artifact slots (matching catena/instantia and nectere/internal/swarm).
	InstantiaSchema                = "instantia/claim/v1"
	InstantiaMethodDomain          = "nectere/instantia-gate/v1"
	InstantiaCounterexampleSlot    = "counterexample"
	InstantiaOutputSlot            = "output"
	InstantiaReferenceCalendarRule = "instantia/calendar/v1: preserve the calendar date at the supplied offset"

	// Canonical bounds and verdicts.
	InstantiaMaxBytes            = 1 << 20
	InstantiaMaxCases            = 64
	InstantiaMaxTextBytes        = 512
	InstantiaVerdictConfirmed    = "confirmed_counterexample"
	InstantiaVerdictSurvived     = "no_counterexample_in_suite"
	InstantiaVerdictInconclusive = "inconclusive"

	instantiaAgentName            = "instantia-refutation-witness"
	defaultInstantiaRunnerTimeout = 10 * time.Second
	maxInstantiaRunnerTimeout     = 60 * time.Second
	defaultInstantiaOutputBytes   = 4096
	maxInstantiaOutputBytes       = 65536
	maxInstantiaCandidateBytes    = 64 << 20
)

// InstantiaCase represents one deterministic input/expected probe case.
type InstantiaCase struct {
	Input    string `json:"input"`
	Expected string `json:"expected"`
}

// InstantiaPlan pins the behavioral rule, candidate digest, and finite test cases.
type InstantiaPlan struct {
	Rule            string          `json:"rule"`
	CandidateSHA256 string          `json:"candidate_sha256"`
	Cases           []InstantiaCase `json:"cases"`
}

// InstantiaTerms binds the schema, fresh nonce, three distinct Ed25519 role keys, and plan.
type InstantiaTerms struct {
	Schema     string            `json:"schema"`
	Nonce      string            `json:"nonce"`
	Owner      ed25519.PublicKey `json:"owner"`
	Challenger ed25519.PublicKey `json:"challenger"`
	Reviewer   ed25519.PublicKey `json:"reviewer"`
	Plan       InstantiaPlan     `json:"plan"`
}

// InstantiaClaim is the owner-signed Instantia claim document.
type InstantiaClaim struct {
	Terms     InstantiaTerms `json:"terms"`
	Signature []byte         `json:"signature"`
}

// InstantiaRun records one challenger or reviewer observation over a pinned claim.
type InstantiaRun struct {
	ClaimSHA256 string   `json:"claim_sha256"`
	Predecessor string   `json:"predecessor"`
	Available   bool     `json:"available"`
	Actual      []string `json:"actual"`
}

// InstantiaObservation binds a signed Run to the challenger or reviewer key.
type InstantiaObservation struct {
	Run       InstantiaRun `json:"run"`
	Signature []byte       `json:"signature"`
}

// InstantiaChallenge pairs the signed Claim with the challenger's signed First observation.
type InstantiaChallenge struct {
	Claim InstantiaClaim       `json:"claim"`
	First InstantiaObservation `json:"first"`
}

// InstantiaEvidence pairs a Challenge with the reviewer's signed Replay observation.
type InstantiaEvidence struct {
	Challenge InstantiaChallenge   `json:"challenge"`
	Replay    InstantiaObservation `json:"replay"`
}

// InstantiaFinding identifies a failing case and its observed actual output.
type InstantiaFinding struct {
	InstantiaCase
	Actual string `json:"actual"`
}

// InstantiaResult is the wire-compatible derived verification outcome.
type InstantiaResult struct {
	Verdict         string            `json:"verdict"`
	ClaimSHA256     string            `json:"claim_sha256"`
	CandidateSHA256 string            `json:"candidate_sha256"`
	Cases           int               `json:"cases"`
	Failures        int               `json:"failures"`
	Smallest        *InstantiaFinding `json:"smallest,omitempty"`
}

// InstantiaRunner is installed by the local operator. Plan equality is checked
// before execution. If both Evaluate and EvaluateCtx are nil, the runner records
// unavailability (leading to an inconclusive verdict). Any evaluation error aborts.
type InstantiaRunner struct {
	Plan        InstantiaPlan
	Evaluate    func(string) (string, error)
	EvaluateCtx func(context.Context, string) (string, error)
}

func (r InstantiaRunner) available() bool { return r.EvaluateCtx != nil || r.Evaluate != nil }
func (r InstantiaRunner) eval(ctx context.Context, input string) (string, error) {
	if r.EvaluateCtx != nil {
		return r.EvaluateCtx(ctx, input)
	}
	return r.Evaluate(input)
}
func InstantiaSHA256(b []byte) string { return sha256Hex(b) }
func instantiaWire(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
func instantiaSigningBytes(label string, v any) []byte {
	return append([]byte("instantia/v1/"+label+"\x00"), instantiaWire(v)...)
}
func (c InstantiaClaim) Digest() string { return sha256Hex(instantiaWire(c)) }

// InstantiaDecode strictly decodes canonical Instantia JSON matching json.Marshal.
func InstantiaDecode[T InstantiaClaim | InstantiaChallenge | InstantiaEvidence](b []byte) (T, error) {
	var v T
	if len(b) > InstantiaMaxBytes || !utf8.Valid(b) {
		return v, errors.New("invalid or oversized document")
	}
	b = bytes.Trim(b, " \t\r\n")
	if json.Unmarshal(b, &v) != nil || !bytes.Equal(b, instantiaWire(v)) {
		var zero T
		return zero, errors.New("expected canonical Instantia JSON")
	}
	return v, nil
}

func instantiaText(s string) bool {
	_, empty, validUTF8, tooLong, byteLen := w5TextBounds(s, InstantiaMaxTextBytes)
	ok, err := witnessw5.TryValidateInstantiaText(validUTF8, tooLong, byteLen, empty, true)
	return err == nil && ok
}
func validInstantiaPrivateKey(k ed25519.PrivateKey) bool {
	return len(k) == ed25519.PrivateKeySize && bytes.Equal(ed25519.NewKeyFromSeed(k.Seed()), k)
}
func cloneInstantiaPlan(p InstantiaPlan) InstantiaPlan {
	p.Cases = append([]InstantiaCase(nil), p.Cases...)
	return p
}

func toW5InstantiaPlanReq(p InstantiaPlan) witnessw5.InstantiaPlanReq {
	_, ruleEmpty, ruleValid, ruleTooLong, ruleLen := w5TextBounds(p.Rule, InstantiaMaxTextBytes)
	candB, _, candValid, candTooLong, candLen := w5TextBounds(p.CandidateSHA256, 128)
	capLen := min(len(p.Cases), InstantiaMaxCases+1)
	cases := make([]witnessw5.InstantiaCaseIn, 0, capLen)
	for i := 0; i < capLen; i++ {
		tc := p.Cases[i]
		inB, _, inValid, inTooLong, inLen := w5TextBounds(tc.Input, InstantiaMaxTextBytes)
		exB, _, exValid, exTooLong, exLen := w5TextBounds(tc.Expected, InstantiaMaxTextBytes)
		cases = append(cases, witnessw5.InstantiaCaseIn{
			Input:             inB,
			InputValidUtf8:    inValid,
			InputTooLong:      inTooLong,
			InputLen:          inLen,
			Expected:          exB,
			ExpectedValidUtf8: exValid,
			ExpectedTooLong:   exTooLong,
			ExpectedLen:       exLen,
		})
	}
	return witnessw5.InstantiaPlanReq{
		RuleEmpty:          ruleEmpty,
		RuleValidUtf8:      ruleValid,
		RuleTooLong:        ruleTooLong,
		RuleLen:            ruleLen,
		CandidateSha256:    candB,
		CandidateValidUtf8: candValid,
		CandidateTooLong:   candTooLong,
		CandidateLen:       candLen,
		CaseCount:          int64(len(p.Cases)),
		Cases:              cases,
	}
}

func toW5InstantiaTermsReq(t InstantiaTerms) witnessw5.InstantiaTermsReq {
	schemaB, _, schemaValid, schemaTooLong, _ := w5TextBounds(t.Schema, 64)
	nonceB, nonceEmpty, nonceValid, nonceTooLong, nonceLen := w5TextBounds(t.Nonce, 128)
	return witnessw5.InstantiaTermsReq{
		Schema:               schemaB,
		SchemaValid:          schemaValid,
		SchemaTooLong:        schemaTooLong,
		Nonce:                nonceB,
		NonceEmpty:           nonceEmpty,
		NonceValidUtf8:       nonceValid,
		NonceTooLong:         nonceTooLong,
		NonceLen:             nonceLen,
		Plan:                 toW5InstantiaPlanReq(t.Plan),
		OwnerLen:             int64(len(t.Owner)),
		ChallengerLen:        int64(len(t.Challenger)),
		ReviewerLen:          int64(len(t.Reviewer)),
		OwnerEqChallenger:    bytes.Equal(t.Owner, t.Challenger),
		OwnerEqReviewer:      bytes.Equal(t.Owner, t.Reviewer),
		ChallengerEqReviewer: bytes.Equal(t.Challenger, t.Reviewer),
	}
}

func mapW5InstantiaErr(res witnessw5.WitnessResult) error {
	switch res.ReasonCode {
	case 10, 11, 12:
		return errors.New("invalid plan")
	case 13, 14:
		return errors.New("invalid or repeated case")
	case 15, 16:
		return errors.New("invalid schema or nonce")
	case 17, 18:
		return errors.New("three distinct role keys required")
	case 19, 21:
		return errors.New("claim pin or signature mismatch")
	case 20:
		return errors.New("local rule, candidate or cases differ from claim")
	case 22:
		return errors.New("run does not match pinned challenge")
	case 23:
		return errors.New("invalid output")
	case 24:
		return errors.New("invalid observation signature")
	default:
		return fmt.Errorf("instantia witness verification failed (%s)", res.DetailTag)
	}
}

// Validate enforces Instantia plan bounds: non-empty rule (<=512 bytes UTF-8),
// lowercase 64-hex candidate_sha256, 1..64 unique bounded cases.
func (p InstantiaPlan) Validate() error {
	res, err := witnessw5.TryValidateInstantiaPlan(toW5InstantiaPlanReq(p))
	if err != nil {
		return err
	}
	if !res.Ok {
		return mapW5InstantiaErr(res)
	}
	return nil
}

func (t InstantiaTerms) validate() error {
	res, err := witnessw5.TryValidateInstantiaTerms(toW5InstantiaTermsReq(t))
	if err != nil {
		return err
	}
	if !res.Ok {
		return mapW5InstantiaErr(res)
	}
	return nil
}

// InstantiaOpen creates a fresh nonce-bound, owner-signed InstantiaClaim.
func InstantiaOpen(plan InstantiaPlan, owner ed25519.PrivateKey, challenger, reviewer ed25519.PublicKey) (InstantiaClaim, error) {
	if !validInstantiaPrivateKey(owner) {
		return InstantiaClaim{}, errors.New("invalid owner key")
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return InstantiaClaim{}, err
	}
	t := InstantiaTerms{
		Schema:     InstantiaSchema,
		Nonce:      hex.EncodeToString(nonce[:]),
		Owner:      owner.Public().(ed25519.PublicKey),
		Challenger: bytes.Clone(challenger),
		Reviewer:   bytes.Clone(reviewer),
		Plan:       cloneInstantiaPlan(plan),
	}
	if err := t.validate(); err != nil {
		return InstantiaClaim{}, err
	}
	return InstantiaClaim{
		Terms:     t,
		Signature: ed25519.Sign(owner, instantiaSigningBytes("claim", t)),
	}, nil
}

// Check validates claim terms, exact pin equality, owner Ed25519 signature, and
// canonical equality against the locally trusted plan.
func (c InstantiaClaim) Check(pin string, trusted InstantiaPlan) error {
	pinB, pinEmpty, pinValid, pinTooLong, pinLen := w5TextBounds(pin, 128)
	pinEqDigest := c.Digest() == pin
	sigOK := len(c.Terms.Owner) == ed25519.PublicKeySize && ed25519.Verify(c.Terms.Owner, instantiaSigningBytes("claim", c.Terms), c.Signature)
	trustedOK := trusted.Validate() == nil
	planWireEq := trustedOK && bytes.Equal(instantiaWire(c.Terms.Plan), instantiaWire(trusted))
	res, err := witnessw5.TryCheckInstantiaClaim(witnessw5.InstantiaClaimReq{
		Terms:             toW5InstantiaTermsReq(c.Terms),
		Pin:               pinB,
		PinEmpty:          pinEmpty,
		PinValidUtf8:      pinValid,
		PinTooLong:        pinTooLong,
		PinLen:            pinLen,
		PinEqDigest:       pinEqDigest,
		TrustedPlanValid:  trustedOK,
		PlanWireEqTrusted: planWireEq,
		OwnerSigValid:     sigOK,
	})
	if err != nil {
		return err
	}
	if !res.Ok {
		return mapW5InstantiaErr(res)
	}
	return nil
}

func instantiaEvaluate(ctx context.Context, pin, prev string, r InstantiaRunner) (InstantiaRun, error) {
	run := InstantiaRun{ClaimSHA256: pin, Predecessor: prev, Available: r.available()}
	if !run.Available {
		return run, nil
	}
	cases := append([]InstantiaCase(nil), r.Plan.Cases...)
	run.Actual = make([]string, 0, len(cases))
	for i, tc := range cases {
		if err := ctx.Err(); err != nil {
			return InstantiaRun{}, fmt.Errorf("runner cancelled before case %d: %w", i, err)
		}
		v, err := r.eval(ctx, tc.Input)
		if err != nil || !instantiaText(v) {
			if err != nil {
				return InstantiaRun{}, fmt.Errorf("runner failed at case %d: %w", i, err)
			}
			return InstantiaRun{}, fmt.Errorf("runner produced invalid output at case %d", i)
		}
		run.Actual = append(run.Actual, v)
	}
	return run, nil
}

func instantiaObserve(ctx context.Context, k ed25519.PrivateKey, want ed25519.PublicKey, pin, prev string, r InstantiaRunner) (InstantiaObservation, error) {
	if !validInstantiaPrivateKey(k) || !bytes.Equal(k.Public().(ed25519.PublicKey), want) {
		return InstantiaObservation{}, errors.New("unexpected signing role")
	}
	run, err := instantiaEvaluate(ctx, pin, prev, r)
	if err != nil {
		return InstantiaObservation{}, err
	}
	return InstantiaObservation{
		Run:       run,
		Signature: ed25519.Sign(k, instantiaSigningBytes("run", run)),
	}, nil
}

func (o InstantiaObservation) check(pub ed25519.PublicKey, pin, prev string, n int) error {
	r := o.Run
	allTextsValid := true
	for _, v := range r.Actual {
		if !instantiaText(v) {
			allTextsValid = false
			break
		}
	}
	sigOK := allTextsValid && len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, instantiaSigningBytes("run", r), o.Signature)
	res, err := witnessw5.TryCheckInstantiaObs(witnessw5.InstantiaObsReq{
		ClaimMatch:     r.ClaimSHA256 == pin,
		PredMatch:      r.Predecessor == prev,
		Available:      r.Available,
		ActualCount:    int64(len(r.Actual)),
		PlanCasesCount: int64(n),
		ActualIsNil:    r.Actual == nil,
		AllTextsValid:  allTextsValid,
		SigValid:       sigOK,
	})
	if err != nil {
		return err
	}
	if !res.Ok {
		return mapW5InstantiaErr(res)
	}
	return nil
}

// InstantiaSearch executes the challenger's signed observation against a pinned claim.
func InstantiaSearch(c InstantiaClaim, pin string, k ed25519.PrivateKey, r InstantiaRunner) (InstantiaChallenge, error) {
	if err := c.Check(pin, r.Plan); err != nil {
		return InstantiaChallenge{}, err
	}
	o, err := instantiaObserve(context.Background(), k, c.Terms.Challenger, pin, "", r)
	if err != nil {
		return InstantiaChallenge{}, err
	}
	return InstantiaChallenge{Claim: c, First: o}, nil
}

// Check verifies both the signed Claim and the challenger's signed First observation.
func (ch InstantiaChallenge) Check(pin string, p InstantiaPlan) error {
	if err := ch.Claim.Check(pin, p); err != nil {
		return err
	}
	return ch.First.check(ch.Claim.Terms.Challenger, pin, "", len(p.Cases))
}

// InstantiaReplay executes the reviewer's signed Replay chained to Challenge.First.
func InstantiaReplay(ch InstantiaChallenge, pin string, k ed25519.PrivateKey, r InstantiaRunner) (InstantiaEvidence, error) {
	if err := ch.Check(pin, r.Plan); err != nil {
		return InstantiaEvidence{}, err
	}
	o, err := instantiaObserve(context.Background(), k, ch.Claim.Terms.Reviewer, pin, sha256Hex(instantiaWire(ch.First)), r)
	if err != nil {
		return InstantiaEvidence{}, err
	}
	return InstantiaEvidence{Challenge: ch, Replay: o}, nil
}

// InstantiaVerify verifies the complete Ed25519 evidence chain and locally
// re-evaluates all cases, selecting the shortest failing input with bytewise tie-break.
func InstantiaVerify(e InstantiaEvidence, pin string, r InstantiaRunner) (InstantiaResult, error) {
	res, _, err := instantiaVerifyDetailed(context.Background(), e, pin, r)
	return res, err
}

// InstantiaVerifyContext runs InstantiaVerify with context cancellation.
func InstantiaVerifyContext(ctx context.Context, e InstantiaEvidence, pin string, r InstantiaRunner) (InstantiaResult, error) {
	res, _, err := instantiaVerifyDetailed(ctx, e, pin, r)
	return res, err
}

func instantiaVerifyDetailed(ctx context.Context, e InstantiaEvidence, pin string, r InstantiaRunner) (InstantiaResult, string, error) {
	ch := e.Challenge
	if err := ch.Check(pin, r.Plan); err != nil {
		return InstantiaResult{}, "", err
	}
	if err := e.Replay.check(ch.Claim.Terms.Reviewer, pin, sha256Hex(instantiaWire(ch.First)), len(r.Plan.Cases)); err != nil {
		return InstantiaResult{}, "", err
	}
	res := InstantiaResult{
		Verdict:         InstantiaVerdictInconclusive,
		ClaimSHA256:     pin,
		CandidateSHA256: r.Plan.CandidateSHA256,
	}
	var local InstantiaRun
	localAvail := r.available()
	if ch.First.Run.Available && e.Replay.Run.Available && localAvail &&
		bytes.Equal(instantiaWire(ch.First.Run.Actual), instantiaWire(e.Replay.Run.Actual)) {
		r.Plan = cloneInstantiaPlan(r.Plan)
		var evalErr error
		local, evalErr = instantiaEvaluate(ctx, pin, "", r)
		if evalErr != nil {
			return InstantiaResult{}, "", evalErr
		}
	}
	outcomes := make([]witnessw5.InstantiaOutcomeIn, len(r.Plan.Cases))
	for i, tc := range r.Plan.Cases {
		var fa, ra, la string
		if ch.First.Run.Available && i < len(ch.First.Run.Actual) {
			fa = ch.First.Run.Actual[i]
		}
		if e.Replay.Run.Available && i < len(e.Replay.Run.Actual) {
			ra = e.Replay.Run.Actual[i]
		}
		if local.Available && i < len(local.Actual) {
			la = local.Actual[i]
		}
		outcomes[i] = witnessw5.InstantiaOutcomeIn{
			Input: tc.Input, Expected: tc.Expected,
			FirstActual: fa, ReplayActual: ra, LocalActual: la,
		}
	}
	vOut, err := witnessw5.TryEvaluateInstantiaVerdict(ch.First.Run.Available, e.Replay.Run.Available, localAvail, outcomes)
	if err != nil {
		return InstantiaResult{}, "", err
	}
	res.Verdict = vOut.Verdict
	res.Cases = int(vOut.Cases)
	res.Failures = int(vOut.Failures)
	if vOut.HasSmallest {
		res.Smallest = &InstantiaFinding{
			InstantiaCase: InstantiaCase{Input: vOut.SmallestInput, Expected: vOut.SmallestExpected},
			Actual:        vOut.SmallestActual,
		}
	}
	return res, vOut.InconclusiveReason, nil
}

// --- Built-in Deterministic Reference Calendar Runner ---

const (
	instantiaCalendarBeforeSource = `// This is the intentionally incorrect candidate for the calendar exercise.
package main

import (
	"fmt"
	"os"
	"time"
)

func Format(input string) (string, error) {
	t, err := time.Parse(time.RFC3339, input)
	if err != nil {
		return "", err
	}
	return t.UTC().Format(time.DateOnly), nil
}

func main() {
	if len(os.Args) != 2 {
		os.Exit(2)
	}
	result, err := Format(os.Args[1])
	if err != nil {
		os.Exit(1)
	}
	fmt.Println(result)
}
`
	instantiaCalendarAfterSource = `// This revision keeps the date in the supplied offset.
package main

import (
	"fmt"
	"os"
	"time"
)

func Format(input string) (string, error) {
	t, err := time.Parse(time.RFC3339, input)
	if err != nil {
		return "", err
	}
	return t.Format(time.DateOnly), nil
}

func main() {
	if len(os.Args) != 2 {
		os.Exit(2)
	}
	result, err := Format(os.Args[1])
	if err != nil {
		os.Exit(1)
	}
	fmt.Println(result)
}
`
)

func instantiaReferenceCalendarCases() []InstantiaCase {
	return []InstantiaCase{
		{Input: "2024-03-01T00:30:00.000000000+01:00", Expected: "2024-03-01"},
		{Input: "2024-03-01T00:30:00.000+01:00", Expected: "2024-03-01"},
		{Input: "2024-03-01T00:30:00+01:00", Expected: "2024-03-01"},
		{Input: "2024-03-01T12:00:00Z", Expected: "2024-03-01"},
		{Input: "2024-02-29T23:00:00+01:00", Expected: "2024-02-29"},
		{Input: "2025-12-31T23:59:59-02:00", Expected: "2025-12-31"},
		{Input: "2026-01-02T06:10:00-05:00", Expected: "2026-01-02"},
		{Input: "2024-06-30T12:00:00+00:00", Expected: "2024-06-30"},
	}
}

// InstantiaReferenceCalendarRunner returns the built-in network-free deterministic
// reference calendar runner ("before" triggers confirmed_counterexample; "after"
// survives with no_counterexample_in_suite) with byte-for-byte parity to
// catena/instantia/calendar without importing that module.
func InstantiaReferenceCalendarRunner(revision string) (InstantiaRunner, []byte, error) {
	var src []byte
	var eval func(string) (string, error)
	switch revision {
	case "before":
		src = []byte(instantiaCalendarBeforeSource)
		eval = func(input string) (string, error) {
			t, err := time.Parse(time.RFC3339, input)
			if err != nil {
				return "", err
			}
			return t.UTC().Format(time.DateOnly), nil
		}
	case "after":
		src = []byte(instantiaCalendarAfterSource)
		eval = func(input string) (string, error) {
			t, err := time.Parse(time.RFC3339, input)
			if err != nil {
				return "", err
			}
			return t.Format(time.DateOnly), nil
		}
	default:
		return InstantiaRunner{}, nil, errors.New("choose before or after")
	}
	plan := InstantiaPlan{
		Rule:            InstantiaReferenceCalendarRule,
		CandidateSHA256: InstantiaSHA256(src),
		Cases:           instantiaReferenceCalendarCases(),
	}
	return InstantiaRunner{Plan: plan, Evaluate: eval}, bytes.Clone(src), nil
}

// --- Pluggable Operator-Pinned Runner Registry ---

// InstantiaRunnerResolver resolves an operator-pinned runner for a verified plan.
// Proofs never supply executable code or command paths.
type InstantiaRunnerResolver func(ctx context.Context, workspaceRoot string, plan InstantiaPlan) (InstantiaRunner, error)

// InstantiaCommandRunnerSpec defines an operator-pinned, workspace-contained
// deterministic local executable runner.
type InstantiaCommandRunnerSpec struct {
	Plan                InstantiaPlan `json:"plan"`
	Executable          string        `json:"executable"`
	ExecutableSHA256    string        `json:"executable_sha256,omitempty"`
	CandidatePath       string        `json:"candidate_path,omitempty"`
	Args                []string      `json:"args,omitempty"`
	WorkDir             string        `json:"work_dir,omitempty"`
	InputMode           string        `json:"input_mode,omitempty"` // "arg" (default) or "stdin"
	TimeoutSeconds      int           `json:"timeout_seconds,omitempty"`
	MaxOutputBytes      int           `json:"max_output_bytes,omitempty"`
	TrimTrailingNewline *bool         `json:"trim_trailing_newline,omitempty"`
}

// InstantiaRunnerRegistry stores operator-pinned Instantia runner resolvers.
type InstantiaRunnerRegistry struct {
	mu     sync.RWMutex
	byName map[string]InstantiaRunnerResolver
	byCand map[string][]string
}

// NewInstantiaRunnerRegistry returns an empty thread-safe runner registry.
func NewInstantiaRunnerRegistry() *InstantiaRunnerRegistry {
	return &InstantiaRunnerRegistry{
		byName: make(map[string]InstantiaRunnerResolver),
		byCand: make(map[string][]string),
	}
}

// DefaultInstantiaRunnerRegistry returns a registry pre-populated with the
// deterministic built-in reference calendar runners.
func DefaultInstantiaRunnerRegistry() *InstantiaRunnerRegistry {
	reg := NewInstantiaRunnerRegistry()
	beforeRunner, _, _ := InstantiaReferenceCalendarRunner("before")
	afterRunner, _, _ := InstantiaReferenceCalendarRunner("after")
	_ = reg.RegisterProbe("reference/calendar/before", beforeRunner.Plan, beforeRunner.Evaluate)
	_ = reg.RegisterProbe("reference/calendar/after", afterRunner.Plan, afterRunner.Evaluate)
	_ = reg.Register("reference/calendar", "", func(_ context.Context, _ string, plan InstantiaPlan) (InstantiaRunner, error) {
		for _, cand := range []InstantiaRunner{beforeRunner, afterRunner} {
			if plan.CandidateSHA256 == cand.Plan.CandidateSHA256 {
				if !bytes.Equal(instantiaWire(plan), instantiaWire(cand.Plan)) {
					return InstantiaRunner{}, errors.New("calendar plan differs from installed suite")
				}
				return InstantiaRunner{Plan: cloneInstantiaPlan(cand.Plan), Evaluate: cand.Evaluate}, nil
			}
		}
		return InstantiaRunner{}, fmt.Errorf("candidate_sha256 %s is not installed in reference/calendar", plan.CandidateSHA256)
	})
	return reg
}

// Register adds an operator-pinned runner resolver under a unique name.
// If candidateSHA256 is non-empty, it also indexes the runner for automatic lookup by candidate digest.
func (r *InstantiaRunnerRegistry) Register(name, candidateSHA256 string, resolver InstantiaRunnerResolver) error {
	name = strings.TrimSpace(name)
	if name == "" || resolver == nil {
		return errors.New("instantia-witness: runner name and resolver are required")
	}
	if candidateSHA256 != "" && !isLowerHex64(candidateSHA256) {
		return errors.New("instantia-witness: candidate_sha256 must be lowercase 64-hex SHA-256")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.byName[name]; exists {
		return fmt.Errorf("instantia-witness: runner %q is already registered", name)
	}
	r.byName[name] = resolver
	if candidateSHA256 != "" {
		r.byCand[candidateSHA256] = append(r.byCand[candidateSHA256], name)
	}
	return nil
}

// RegisterProbe registers an in-process pure Go probe runner pinned to plan.
// A nil eval registers an explicitly unavailable probe (yielding inconclusive).
func (r *InstantiaRunnerRegistry) RegisterProbe(name string, plan InstantiaPlan, eval func(string) (string, error)) error {
	if err := plan.Validate(); err != nil {
		return fmt.Errorf("instantia-witness: invalid probe plan: %w", err)
	}
	pinned := cloneInstantiaPlan(plan)
	return r.Register(name, pinned.CandidateSHA256, func(_ context.Context, _ string, got InstantiaPlan) (InstantiaRunner, error) {
		if got.CandidateSHA256 != pinned.CandidateSHA256 {
			return InstantiaRunner{}, fmt.Errorf("candidate_sha256 mismatch: got %s want %s", got.CandidateSHA256, pinned.CandidateSHA256)
		}
		if !bytes.Equal(instantiaWire(got), instantiaWire(pinned)) {
			return InstantiaRunner{}, errors.New("local rule, candidate or cases differ from pinned probe runner")
		}
		return InstantiaRunner{Plan: cloneInstantiaPlan(pinned), Evaluate: eval}, nil
	})
}

// RegisterCommand registers a workspace-contained deterministic local command runner.
func (r *InstantiaRunnerRegistry) RegisterCommand(name string, spec InstantiaCommandRunnerSpec) error {
	if err := spec.Plan.Validate(); err != nil {
		return fmt.Errorf("instantia-witness: invalid command runner plan: %w", err)
	}
	if strings.TrimSpace(spec.Executable) == "" || strings.ContainsRune(spec.Executable, 0) {
		return errors.New("instantia-witness: command runner executable is required")
	}
	if spec.ExecutableSHA256 != "" && !isLowerHex64(spec.ExecutableSHA256) {
		return errors.New("instantia-witness: executable_sha256 must be lowercase 64-hex SHA-256")
	}
	if strings.ContainsRune(spec.CandidatePath, 0) || strings.ContainsRune(spec.WorkDir, 0) {
		return errors.New("instantia-witness: invalid null byte in runner path")
	}
	mode := strings.ToLower(strings.TrimSpace(spec.InputMode))
	if mode != "" && mode != "arg" && mode != "stdin" {
		return fmt.Errorf("instantia-witness: unsupported input_mode %q", spec.InputMode)
	}
	pinned := spec
	pinned.Plan = cloneInstantiaPlan(spec.Plan)
	pinned.Args = slices.Clone(spec.Args)
	pinned.InputMode = mode
	if spec.TrimTrailingNewline != nil {
		v := *spec.TrimTrailingNewline
		pinned.TrimTrailingNewline = &v
	}
	return r.Register(name, pinned.Plan.CandidateSHA256, func(_ context.Context, workspaceRoot string, got InstantiaPlan) (InstantiaRunner, error) {
		if got.CandidateSHA256 != pinned.Plan.CandidateSHA256 {
			return InstantiaRunner{}, fmt.Errorf("candidate_sha256 mismatch: got %s want %s", got.CandidateSHA256, pinned.Plan.CandidateSHA256)
		}
		if !bytes.Equal(instantiaWire(got), instantiaWire(pinned.Plan)) {
			return InstantiaRunner{}, errors.New("local rule, candidate or cases differ from pinned command runner")
		}
		return ResolveInstantiaCommandRunner(workspaceRoot, pinned)
	})
}

// Resolve looks up a pinned runner by explicit name or unambiguously by plan.CandidateSHA256.
func (r *InstantiaRunnerRegistry) Resolve(ctx context.Context, name, workspaceRoot string, plan InstantiaPlan) (string, InstantiaRunner, error) {
	if r == nil {
		return "", InstantiaRunner{}, errors.New("instantia-witness: runner registry is not configured")
	}
	name = strings.TrimSpace(name)
	r.mu.RLock()
	var resolver InstantiaRunnerResolver
	if name != "" {
		resolver = r.byName[name]
	} else {
		names := r.byCand[plan.CandidateSHA256]
		if len(names) == 1 {
			name = names[0]
			resolver = r.byName[name]
		} else if len(names) > 1 {
			r.mu.RUnlock()
			return "", InstantiaRunner{}, fmt.Errorf("instantia-witness: multiple runners pinned for candidate_sha256 %s; specify runner name", plan.CandidateSHA256)
		}
	}
	r.mu.RUnlock()
	if resolver == nil {
		if name != "" {
			return "", InstantiaRunner{}, fmt.Errorf("instantia-witness: runner %q is not registered", name)
		}
		return "", InstantiaRunner{}, fmt.Errorf("instantia-witness: no pinned runner registered for candidate_sha256 %s", plan.CandidateSHA256)
	}
	runner, err := resolver(ctx, workspaceRoot, cloneInstantiaPlan(plan))
	if err != nil {
		return name, InstantiaRunner{}, err
	}
	return name, runner, nil
}

// ResolveInstantiaCommandRunner validates workspace containment (resolveSafePath +
// os.OpenRoot + O_NOFOLLOW + SameFile + candidate SHA-256 pinning) and constructs
// a bounded deterministic InstantiaRunner for spec.
func ResolveInstantiaCommandRunner(workspaceRoot string, spec InstantiaCommandRunnerSpec) (InstantiaRunner, error) {
	planErr := spec.Plan.Validate()
	wsRoot := strings.TrimSpace(workspaceRoot)
	candEmpty := strings.TrimSpace(spec.CandidatePath) == ""
	inputMode := strings.ToLower(strings.TrimSpace(spec.InputMode))
	modeB, modeEmpty, modeValid, modeTooLong, _ := w5TextBounds(inputMode, 32)
	cmdRes, cerr := witnessw5.TryNormalizeInstantiaCmdSpec(witnessw5.InstantiaCmdSpecReq{
		PlanValid:          planErr == nil,
		WsEmptyOrNul:       wsRoot == "" || strings.ContainsRune(wsRoot, 0),
		CandidatePathEmpty: candEmpty,
		ExecShaEmpty:       spec.ExecutableSHA256 == "",
		ExecShaEqPlan:      spec.ExecutableSHA256 == spec.Plan.CandidateSHA256,
		TimeoutSeconds:     int64(spec.TimeoutSeconds),
		MaxOutputBytes:     int64(spec.MaxOutputBytes),
		InputMode:          modeB,
		InputModeEmpty:     modeEmpty,
		InputModeValid:     modeValid,
		InputModeTooLong:   modeTooLong,
		TrimNlSet:          spec.TrimTrailingNewline != nil,
		TrimNlVal:          derefOr(spec.TrimTrailingNewline, true),
	})
	if cerr != nil {
		return InstantiaRunner{}, cerr
	}
	if !cmdRes.Ok {
		switch cmdRes.ReasonCode {
		case 40:
			return InstantiaRunner{}, fmt.Errorf("invalid command runner plan: %w", planErr)
		case 41:
			return InstantiaRunner{}, errors.New("command runner requires workspace_root")
		case 42:
			return InstantiaRunner{}, errors.New("executable_sha256 conflicts with plan candidate_sha256")
		default:
			return InstantiaRunner{}, fmt.Errorf("unsupported input_mode %q", spec.InputMode)
		}
	}
	absRoot, err := filepath.Abs(wsRoot)
	if err != nil {
		return InstantiaRunner{}, fmt.Errorf("invalid workspace_root: %w", err)
	}
	execWantSHA := spec.ExecutableSHA256
	if candEmpty {
		execWantSHA = spec.Plan.CandidateSHA256
	}
	execPath, execInfo, _, err := verifyWorkspaceContainedFile(absRoot, spec.Executable, true, execWantSHA)
	if err != nil {
		return InstantiaRunner{}, fmt.Errorf("runner executable: %w", err)
	}
	if !candEmpty {
		if _, _, _, err := verifyWorkspaceContainedFile(absRoot, spec.CandidatePath, false, spec.Plan.CandidateSHA256); err != nil {
			return InstantiaRunner{}, fmt.Errorf("runner candidate_path: %w", err)
		}
	}
	workDir := absRoot
	if strings.TrimSpace(spec.WorkDir) != "" {
		workDir, err = verifyWorkspaceContainedDir(absRoot, spec.WorkDir)
		if err != nil {
			return InstantiaRunner{}, fmt.Errorf("runner work_dir: %w", err)
		}
	}
	timeout := time.Duration(cmdRes.IntVal) * time.Second
	maxOut := int(cmdRes.IntVal2)
	if inputMode == "" {
		inputMode = "arg"
	}
	trimNL := cmdRes.BoolVal
	baseArgs := slices.Clone(spec.Args)

	return InstantiaRunner{
		Plan: cloneInstantiaPlan(spec.Plan),
		EvaluateCtx: func(ctx context.Context, input string) (string, error) {
			return runContainedInstantiaCommand(ctx, absRoot, spec.Executable, execPath, execInfo, workDir, baseArgs, inputMode, input, timeout, maxOut, trimNL)
		},
	}, nil
}

func openContainedWorkspaceRoot(absRoot, targetPath string, allowRoot bool) (*os.Root, string, string, error) {
	p := strings.TrimSpace(targetPath)
	if strings.ContainsRune(p, 0) {
		return nil, "", "", errors.New("invalid null byte in path")
	}
	if p == "" || p == "." {
		if allowRoot {
			return nil, absRoot, ".", nil
		}
		return nil, "", "", errors.New("path is required")
	}
	resolved, err := resolveSafePath(absRoot, p)
	if err != nil {
		return nil, "", "", err
	}
	rel, err := filepath.Rel(absRoot, resolved)
	if err != nil || !filepath.IsLocal(rel) || (!allowRoot && rel == ".") {
		return nil, "", "", fmt.Errorf("path %q escapes workspace root %q", targetPath, absRoot)
	}
	if rel == "." {
		return nil, absRoot, ".", nil
	}
	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return nil, "", "", fmt.Errorf("open workspace root: %w", err)
	}
	if err := checkNoSymlinkAncestors(root, rel); err != nil {
		_ = root.Close()
		return nil, "", "", fmt.Errorf("path %q escapes workspace root %q: %w", targetPath, absRoot, err)
	}
	return root, resolved, rel, nil
}

func verifyWorkspaceContainedFile(absRoot, targetPath string, requireExec bool, expectedSHA256 string) (string, os.FileInfo, string, error) {
	root, resolved, rel, err := openContainedWorkspaceRoot(absRoot, targetPath, false)
	if err != nil {
		return "", nil, "", err
	}
	defer root.Close()
	linfo, err := root.Lstat(rel)
	if err != nil {
		return "", nil, "", fmt.Errorf("stat %q: %w", targetPath, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return "", nil, "", fmt.Errorf("path %q is a symlink (rejected fail-closed)", targetPath)
	}
	if !linfo.Mode().IsRegular() {
		return "", nil, "", fmt.Errorf("path %q is not a regular file", targetPath)
	}
	if requireExec && linfo.Mode().Perm()&0o111 == 0 {
		return "", nil, "", fmt.Errorf("path %q is not executable", targetPath)
	}
	if linfo.Size() <= 0 || linfo.Size() > maxInstantiaCandidateBytes {
		return "", nil, "", fmt.Errorf("path %q has invalid size %d", targetPath, linfo.Size())
	}
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", nil, "", fmt.Errorf("open %q: %w", targetPath, err)
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return "", nil, "", fmt.Errorf("path %q changed during verification", targetPath)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxInstantiaCandidateBytes+1))
	if err != nil || n <= 0 || n > maxInstantiaCandidateBytes {
		return "", nil, "", fmt.Errorf("hash %q failed", targetPath)
	}
	actualSHA := hex.EncodeToString(h.Sum(nil))
	if expectedSHA256 != "" && actualSHA != expectedSHA256 {
		return "", nil, "", fmt.Errorf("candidate_sha256 mismatch for %q: got %s want %s", targetPath, actualSHA, expectedSHA256)
	}
	return resolved, finfo, actualSHA, nil
}

func verifyWorkspaceContainedDir(absRoot, dirPath string) (string, error) {
	root, resolved, rel, err := openContainedWorkspaceRoot(absRoot, dirPath, true)
	if err != nil {
		return "", err
	}
	if root == nil {
		return resolved, nil
	}
	defer root.Close()
	linfo, err := root.Lstat(rel)
	if err != nil {
		return "", fmt.Errorf("stat work_dir %q: %w", dirPath, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.IsDir() {
		return "", fmt.Errorf("work_dir %q must be a real directory inside workspace root", dirPath)
	}
	return resolved, nil
}

func checkNoSymlinkAncestors(root *os.Root, rel string) error {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	for i := 1; i < len(parts); i++ {
		prefix := filepath.FromSlash(strings.Join(parts[:i], "/"))
		info, err := root.Lstat(prefix)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("component %q is not a real directory", prefix)
		}
	}
	return nil
}

type boundedInstantiaWriter struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (w *boundedInstantiaWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.limit {
		w.overflow = true
		return 0, errors.New("runner stdout exceeded bounded output limit")
	}
	return w.buf.Write(p)
}

func runContainedInstantiaCommand(ctx context.Context, absRoot, relSpecPath, execPath string, verifiedInfo os.FileInfo, workDir string, baseArgs []string, inputMode, input string, timeout time.Duration, maxOut int, trimNL bool) (string, error) {
	// Narrow TOCTOU: re-confirm executable identity inside workspace root before exec.
	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return "", fmt.Errorf("reopen workspace root: %w", err)
	}
	rel, relErr := filepath.Rel(absRoot, execPath)
	if relErr != nil || !filepath.IsLocal(rel) {
		_ = root.Close()
		return "", fmt.Errorf("runner executable %q escapes workspace root", relSpecPath)
	}
	curInfo, statErr := root.Lstat(rel)
	_ = root.Close()
	if statErr != nil || !curInfo.Mode().IsRegular() || !os.SameFile(verifiedInfo, curInfo) {
		return "", fmt.Errorf("runner executable %q changed before execution", relSpecPath)
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	args := slices.Clone(baseArgs)
	if inputMode == "arg" {
		args = append(args, input)
	}
	cmd := exec.CommandContext(runCtx, execPath, args...)
	cmd.Dir = workDir
	cmd.Env = exthelper.SubprocessEnv(os.Environ())
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = time.Second

	if inputMode == "stdin" {
		cmd.Stdin = strings.NewReader(input)
	}
	stdout := boundedInstantiaWriter{limit: maxOut}
	stderr := limitedBuffer{limit: 1024}
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start runner: %w", err)
	}
	waitErr := cmd.Wait()
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	if runCtx.Err() != nil {
		return "", fmt.Errorf("runner timed out or cancelled: %w", runCtx.Err())
	}
	if stdout.overflow {
		return "", fmt.Errorf("runner output exceeded %d byte limit", maxOut)
	}
	if waitErr != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return "", fmt.Errorf("runner exited with error (%s): %w", detail, waitErr)
		}
		return "", fmt.Errorf("runner exited with error: %w", waitErr)
	}
	out := stdout.buf.String()
	if trimNL {
		if strings.HasSuffix(out, "\r\n") {
			out = strings.TrimSuffix(out, "\r\n")
		} else {
			out = strings.TrimSuffix(out, "\n")
		}
	}
	return out, nil
}

// --- Zero-Token Executable Witness Engine ---

// InstantiaWitnessPayload configures one deterministic Instantia verification
// turn or managed executable witness artifact_check turn.
type InstantiaWitnessPayload struct {
	Action                  string          `json:"action,omitempty"`
	SwarmID                 string          `json:"swarm_id,omitempty"`
	TaskName                string          `json:"task_name,omitempty"`
	ExpectedReportHash      string          `json:"expected_report_hash,omitempty"`
	ClaimSHA256             string          `json:"claim_sha256,omitempty"`
	ExpectedCandidateSHA256 string          `json:"expected_candidate_sha256,omitempty"`
	ExpectedProofSHA256     string          `json:"expected_proof_sha256,omitempty"`
	ExpectedOutputSHA256    string          `json:"expected_output_sha256,omitempty"`
	Runner                  string          `json:"runner,omitempty"`
	Claim                   json.RawMessage `json:"claim,omitempty"`
	ClaimBase64             string          `json:"claim_base64,omitempty"`
	Evidence                json.RawMessage `json:"evidence,omitempty"`
	EvidenceBase64          string          `json:"evidence_base64,omitempty"`
	ExpectedOutput          json.RawMessage `json:"expected_output,omitempty"`
	ExpectedOutputBase64    string          `json:"expected_output_base64,omitempty"`
	ProofSlot               string          `json:"proof_slot,omitempty"`
	OutputSlot              string          `json:"output_slot,omitempty"`
	SubmitReview            *bool           `json:"submit_review,omitempty"`
	Park                    *bool           `json:"park,omitempty"`
	ChallengeNote           string          `json:"challenge_note,omitempty"`
	Checks                  []GateCheckSpec `json:"checks,omitempty"`
}

// InstantiaWitnessResult is the structured output of one Instantia witness turn.
type InstantiaWitnessResult struct {
	Action          string            `json:"action"`
	MethodDomain    string            `json:"method_domain"`
	SwarmID         string            `json:"swarm_id,omitempty"`
	TaskName        string            `json:"task_name,omitempty"`
	Passed          bool              `json:"passed"`
	Dissent         bool              `json:"dissent"`
	Verdict         string            `json:"verdict,omitempty"`
	Runner          string            `json:"runner,omitempty"`
	Rule            string            `json:"rule,omitempty"`
	ClaimSHA256     string            `json:"claim_sha256,omitempty"`
	CandidateSHA256 string            `json:"candidate_sha256,omitempty"`
	ProofSHA256     string            `json:"proof_sha256,omitempty"`
	ResultSHA256    string            `json:"result_sha256,omitempty"`
	ResultBase64    string            `json:"result_base64,omitempty"`
	ResultJSON      json.RawMessage   `json:"result,omitempty"`
	Cases           int               `json:"cases,omitempty"`
	Failures        int               `json:"failures,omitempty"`
	Smallest        *InstantiaFinding `json:"smallest,omitempty"`
	ReviewSubmitted bool              `json:"review_submitted"`
	Assessment      string            `json:"assessment,omitempty"`
	Error           string            `json:"error,omitempty"`
}

// InstantiaWitnessEngine implements the signed extension "instantia-refutation-witness".
type InstantiaWitnessEngine struct {
	registry *InstantiaRunnerRegistry
}

// NewInstantiaWitnessEngine constructs an Instantia witness engine with the
// default built-in deterministic reference runners.
func NewInstantiaWitnessEngine() *InstantiaWitnessEngine {
	return &InstantiaWitnessEngine{registry: DefaultInstantiaRunnerRegistry()}
}

// NewInstantiaWitnessEngineWithRegistry constructs an Instantia witness engine
// backed by a caller-supplied operator runner registry.
func NewInstantiaWitnessEngineWithRegistry(reg *InstantiaRunnerRegistry) *InstantiaWitnessEngine {
	if reg == nil {
		reg = NewInstantiaRunnerRegistry()
	}
	return &InstantiaWitnessEngine{registry: reg}
}

// Registry returns the engine's operator-pinned runner registry.
func (e *InstantiaWitnessEngine) Registry() *InstantiaRunnerRegistry { return e.registry }

// RegisterRunner registers a custom operator-pinned runner resolver.
func (e *InstantiaWitnessEngine) RegisterRunner(name, candidateSHA256 string, resolver InstantiaRunnerResolver) error {
	return e.registry.Register(name, candidateSHA256, resolver)
}

// RegisterProbeRunner registers an in-process pure Go probe runner.
func (e *InstantiaWitnessEngine) RegisterProbeRunner(name string, plan InstantiaPlan, eval func(string) (string, error)) error {
	return e.registry.RegisterProbe(name, plan, eval)
}

// RegisterCommandRunner registers a workspace-contained deterministic command runner.
func (e *InstantiaWitnessEngine) RegisterCommandRunner(name string, spec InstantiaCommandRunnerSpec) error {
	return e.registry.RegisterCommand(name, spec)
}

func (e *InstantiaWitnessEngine) Name() string { return instantiaAgentName }

func (e *InstantiaWitnessEngine) Capabilities() []string {
	return []string{"verify_claim", "verify_evidence", "revalidate", "artifact_check", "nex_witness_review"}
}

func (e *InstantiaWitnessEngine) HandleTurn(ctx context.Context, client exthelper.SidecarClient, auth exthelper.ExecAuthEnvelope, req exthelper.TurnRequest) (exthelper.TurnResponse, error) {
	rawPayload := bytes.TrimSpace(req.Payload)
	if len(rawPayload) == 0 {
		if p := strings.TrimSpace(req.Prompt); strings.HasPrefix(p, "{") {
			rawPayload = []byte(p)
		}
	}
	if len(rawPayload) == 0 {
		_, rerr := witnessw5.TryRouteTurnEnvelope(0, false, "", true, true, false, 0)
		if rerr != nil {
			return exthelper.TurnResponse{Action: "fail_closed", Summary: "instantia-witness payload is required"}, rerr
		}
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "instantia-witness payload is required"}, errors.New("instantia-witness: payload is required (fail closed)")
	}
	var payload InstantiaWitnessPayload
	if err := decodeStrictEnvelope(rawPayload, &payload); err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "invalid instantia-witness payload"}, fmt.Errorf("instantia-witness: parse payload: %w", err)
	}

	swarmID := firstNonEmpty(payload.SwarmID, req.SwarmID, auth.SwarmID)
	taskName := firstNonEmpty(payload.TaskName, req.TaskName)
	workspaceRoot := firstNonEmpty(req.WorkspaceRoot, auth.WorkspaceRoot)
	reportHash := strings.TrimSpace(payload.ExpectedReportHash)
	action := strings.ToLower(strings.TrimSpace(payload.Action))
	actB, actEmpty, actValid, actTooLong, _ := w5TextBounds(action, 64)
	routeRes, err := witnessw5.TryRouteTurnEnvelope(0, true, actB, actEmpty, actValid, actTooLong, int64(len(payload.Checks)))
	if err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "witnessw5 router error"}, err
	}
	if !routeRes.Ok {
		switch routeRes.ReasonCode {
		case 2:
			return exthelper.TurnResponse{Action: "fail_closed", Summary: "cannot combine action and checks"}, errors.New("instantia-witness: cannot combine action and checks in one turn")
		case 3:
			return exthelper.TurnResponse{Action: "fail_closed", Summary: "action or checks is required"}, errors.New("instantia-witness: action or checks is required (fail closed)")
		default:
			return exthelper.TurnResponse{Action: "error", Summary: "unsupported instantia-witness action"}, fmt.Errorf("instantia-witness: unsupported action %q", payload.Action)
		}
	}
	switch routeRes.ActionCode {
	case 1:
		return e.handleArtifactChecks(ctx, client, swarmID, taskName, reportHash, payload, req.Park)
	case 10:
		return e.handleVerifyClaim(ctx, client, swarmID, taskName, workspaceRoot, payload)
	case 11:
		return e.handleVerifyEvidence(ctx, client, swarmID, taskName, workspaceRoot, reportHash, payload, req.Park)
	case 12:
		return e.handleRevalidate(ctx, client, swarmID, taskName, workspaceRoot, reportHash, payload, req.Park)
	default:
		return exthelper.TurnResponse{Action: "error", Summary: "unsupported instantia-witness action"}, fmt.Errorf("instantia-witness: unsupported action %q", payload.Action)
	}
}

func buildW5InstantiaPrecond(payload InstantiaWitnessPayload, client exthelper.SidecarClient, taskName, reportHash string, checkOutputSHA bool) witnessw5.InstantiaPrecondReq {
	cB, cEmpty, cValid, cTooLong, cLen := w5TextBounds(payload.ClaimSHA256, 128)
	cdB, cdEmpty, cdValid, cdTooLong, cdLen := w5TextBounds(payload.ExpectedCandidateSHA256, 128)
	pB, pEmpty, pValid, pTooLong, pLen := w5TextBounds(payload.ExpectedProofSHA256, 128)
	oB, oEmpty, oValid, oTooLong, oLen := w5TextBounds(payload.ExpectedOutputSHA256, 128)
	return witnessw5.InstantiaPrecondReq{
		HasClient:         client != nil,
		TaskEmpty:         taskName == "",
		ReportHashEmpty:   reportHash == "",
		SubmitReviewSet:   payload.SubmitReview != nil,
		SubmitReviewVal:   derefOr(payload.SubmitReview, false),
		ClaimSha:          cB,
		ClaimShaEmpty:     cEmpty,
		ClaimShaValid:     cValid,
		ClaimShaTooLong:   cTooLong,
		ClaimShaLen:       cLen,
		CandSha:           cdB,
		CandShaEmpty:      cdEmpty,
		CandShaValid:      cdValid,
		CandShaTooLong:    cdTooLong,
		CandShaLen:        cdLen,
		ProofSha:          pB,
		ProofShaEmpty:     pEmpty,
		ProofShaValid:     pValid,
		ProofShaTooLong:   pTooLong,
		ProofShaLen:       pLen,
		CheckOutputSha:    checkOutputSHA,
		OutputSha:         oB,
		OutputShaEmpty:    oEmpty,
		OutputShaValid:    oValid,
		OutputShaTooLong:  oTooLong,
		OutputShaLen:      oLen,
	}
}

func (e *InstantiaWitnessEngine) handleVerifyClaim(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, workspaceRoot string, payload InstantiaWitnessPayload) (exthelper.TurnResponse, error) {
	preRes, preErr := witnessw5.TryCheckInstantiaPreconditions(buildW5InstantiaPrecond(payload, client, taskName, "", false), true)
	if preErr != nil {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "instantia precondition error"}, preErr
	}
	if !preRes.Ok {
		switch preRes.ReasonCode {
		case 30:
			return exthelper.TurnResponse{Action: "fail_closed", Summary: "verify_claim cannot submit witness review"}, errors.New("instantia-witness: verify_claim cannot submit nex_witness_review (use verify_evidence or revalidate)")
		case 31:
			return exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid claim_sha256 format"}, errors.New("instantia-witness: claim_sha256 must be lowercase 64-hex SHA-256")
		default:
			return exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid expected_candidate_sha256 format"}, errors.New("instantia-witness: expected_candidate_sha256 must be lowercase 64-hex SHA-256")
		}
	}

	out := InstantiaWitnessResult{Action: "verify_claim", MethodDomain: InstantiaMethodDomain, SwarmID: swarmID, TaskName: taskName}
	reject := func(mcpCalls int, err error) (exthelper.TurnResponse, error) {
		out.Passed, out.Dissent, out.Error = false, true, err.Error()
		return exthelper.TurnResponse{Action: "reject", Data: out, MCPCalls: mcpCalls, Summary: "instantia verify_claim rejected: " + err.Error()}, err
	}

	raw, _, mcpCalls, err := loadInstantiaPayloadBytes(ctx, client, swarmID, taskName, payload.Claim, payload.ClaimBase64, payload.ProofSlot, InstantiaCounterexampleSlot, "claim", true)
	if err != nil {
		return reject(mcpCalls, err)
	}
	out.ProofSHA256 = sha256Hex(raw)
	claim, err := InstantiaDecode[InstantiaClaim](raw)
	if err != nil {
		return reject(mcpCalls, err)
	}
	pin := firstNonEmpty(payload.ClaimSHA256, claim.Digest())
	out.ClaimSHA256 = claim.Digest()
	if err := claim.Check(pin, claim.Terms.Plan); err != nil {
		return reject(mcpCalls, err)
	}
	out.ClaimSHA256, out.Rule, out.CandidateSHA256 = pin, claim.Terms.Plan.Rule, claim.Terms.Plan.CandidateSHA256
	if payload.ExpectedCandidateSHA256 != "" && claim.Terms.Plan.CandidateSHA256 != payload.ExpectedCandidateSHA256 {
		return reject(mcpCalls, fmt.Errorf("candidate_sha256 mismatch: got %s want %s", claim.Terms.Plan.CandidateSHA256, payload.ExpectedCandidateSHA256))
	}
	if runnerName := strings.TrimSpace(payload.Runner); runnerName != "" {
		resolvedName, runner, rerr := e.registry.Resolve(ctx, runnerName, workspaceRoot, claim.Terms.Plan)
		out.Runner = resolvedName
		if rerr != nil {
			return reject(mcpCalls, rerr)
		}
		if err := claim.Check(pin, runner.Plan); err != nil {
			return reject(mcpCalls, err)
		}
	}
	out.Passed, out.Dissent, out.Cases = true, false, len(claim.Terms.Plan.Cases)
	return exthelper.TurnResponse{
		Action: "verify_claim", Data: out, MCPCalls: mcpCalls,
		Summary: fmt.Sprintf("instantia verify_claim ok (claim=%.12s candidate=%.12s cases=%d)", out.ClaimSHA256, out.CandidateSHA256, out.Cases),
	}, nil
}

func validateInstantiaReviewPreconditions(action string, payload InstantiaWitnessPayload, client exthelper.SidecarClient, taskName, reportHash string, checkOutputSHA bool) (bool, *exthelper.TurnResponse, error) {
	preRes, preErr := witnessw5.TryCheckInstantiaPreconditions(buildW5InstantiaPrecond(payload, client, taskName, reportHash, checkOutputSHA), false)
	if preErr != nil {
		r := exthelper.TurnResponse{Action: "fail_closed", Summary: "instantia precondition error"}
		return false, &r, preErr
	}
	if !preRes.Ok {
		switch preRes.ReasonCode {
		case 31:
			r := exthelper.TurnResponse{Action: "fail_closed", Summary: action + " requires lowercase SHA-256 claim_sha256"}
			return false, &r, errors.New("instantia-witness: claim_sha256 must be lowercase 64-hex SHA-256")
		case 32:
			r := exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid expected_candidate_sha256 format"}
			return false, &r, errors.New("instantia-witness: expected_candidate_sha256 must be lowercase 64-hex SHA-256")
		case 33:
			r := exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid expected_proof_sha256 format"}
			return false, &r, errors.New("instantia-witness: expected_proof_sha256 must be lowercase 64-hex SHA-256")
		case 34:
			r := exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid expected_output_sha256 format"}
			return false, &r, errors.New("instantia-witness: expected_output_sha256 must be lowercase 64-hex SHA-256")
		default:
			r := exthelper.TurnResponse{Action: "error", Summary: "sidecar client, task_name, and expected_report_hash required for nex_witness_review"}
			return false, &r, errors.New("instantia-witness: sidecar client, task_name, and expected_report_hash are required to submit nex_witness_review")
		}
	}
	return preRes.BoolVal, nil, nil
}

func (e *InstantiaWitnessEngine) handleVerifyEvidence(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, workspaceRoot, reportHash string, payload InstantiaWitnessPayload, reqPark bool) (exthelper.TurnResponse, error) {
	submitReview, badResp, err := validateInstantiaReviewPreconditions("verify_evidence", payload, client, taskName, reportHash, false)
	if err != nil {
		return *badResp, err
	}
	out, _, mcpCalls, reason, verifyErr := e.verifyEvidencePipeline(ctx, client, swarmID, taskName, workspaceRoot, "verify_evidence", payload)
	return finishInstantiaTurn(ctx, client, swarmID, taskName, reportHash, "verify_evidence", out, reason, verifyErr, mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
}

func (e *InstantiaWitnessEngine) handleRevalidate(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, workspaceRoot, reportHash string, payload InstantiaWitnessPayload, reqPark bool) (exthelper.TurnResponse, error) {
	submitReview, badResp, err := validateInstantiaReviewPreconditions("revalidate", payload, client, taskName, reportHash, true)
	if err != nil {
		return *badResp, err
	}
	// Step 1: Verify the signed evidence and local runner BEFORE reading any output artifact (fail closed).
	out, derivedBytes, mcpCalls, reason, verifyErr := e.verifyEvidencePipeline(ctx, client, swarmID, taskName, workspaceRoot, "revalidate", payload)

	// Step 2: Only when verification survived with no_counterexample_in_suite, compare stored output bytes.
	if verifyErr == nil && out.Passed {
		actualOutput, hasOutput, outCalls, outErr := loadInstantiaPayloadBytes(ctx, client, swarmID, taskName, payload.ExpectedOutput, payload.ExpectedOutputBase64, payload.OutputSlot, InstantiaOutputSlot, "expected_output", false)
		mcpCalls += outCalls
		switch {
		case outErr != nil:
			verifyErr = outErr
		case hasOutput:
			if !bytes.Equal(actualOutput, derivedBytes) {
				verifyErr = errors.New("task output does not match the verified Instantia result")
			} else if payload.ExpectedOutputSHA256 != "" && out.ResultSHA256 != payload.ExpectedOutputSHA256 {
				verifyErr = fmt.Errorf("task output sha256 mismatch: got %s want %s", out.ResultSHA256, payload.ExpectedOutputSHA256)
			}
		case payload.ExpectedOutputSHA256 != "":
			if out.ResultSHA256 != payload.ExpectedOutputSHA256 {
				verifyErr = fmt.Errorf("task output sha256 mismatch: got %s want %s", out.ResultSHA256, payload.ExpectedOutputSHA256)
			}
		default:
			verifyErr = errors.New("instantia-witness: missing task output")
		}
	}
	return finishInstantiaTurn(ctx, client, swarmID, taskName, reportHash, "revalidate", out, reason, verifyErr, mcpCalls, submitReview, derefOr(payload.Park, reqPark), payload.ChallengeNote)
}

func (e *InstantiaWitnessEngine) verifyEvidencePipeline(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, workspaceRoot, action string, payload InstantiaWitnessPayload) (InstantiaWitnessResult, []byte, int, string, error) {
	out := InstantiaWitnessResult{Action: action, MethodDomain: InstantiaMethodDomain, SwarmID: swarmID, TaskName: taskName, ClaimSHA256: payload.ClaimSHA256}
	proofBytes, _, mcpCalls, err := loadInstantiaPayloadBytes(ctx, client, swarmID, taskName, payload.Evidence, payload.EvidenceBase64, payload.ProofSlot, InstantiaCounterexampleSlot, "evidence", true)
	if err != nil {
		return out, nil, mcpCalls, "", err
	}
	proofSHA := sha256Hex(proofBytes)
	out.ProofSHA256 = proofSHA
	if payload.ExpectedProofSHA256 != "" && proofSHA != payload.ExpectedProofSHA256 {
		return out, nil, mcpCalls, "", fmt.Errorf("instantia-witness: proof sha256 mismatch: got %s want %s", proofSHA, payload.ExpectedProofSHA256)
	}
	ev, err := InstantiaDecode[InstantiaEvidence](proofBytes)
	if err != nil {
		return out, nil, mcpCalls, "", err
	}
	claim := ev.Challenge.Claim
	// Pre-validate claim pin, owner signature, candidate pin, and both signed
	// observations BEFORE resolving or executing any local runner.
	if err := claim.Check(payload.ClaimSHA256, claim.Terms.Plan); err != nil {
		return out, nil, mcpCalls, "", err
	}
	out.Rule = claim.Terms.Plan.Rule
	out.CandidateSHA256 = claim.Terms.Plan.CandidateSHA256
	if payload.ExpectedCandidateSHA256 != "" && claim.Terms.Plan.CandidateSHA256 != payload.ExpectedCandidateSHA256 {
		return out, nil, mcpCalls, "", fmt.Errorf("candidate_sha256 mismatch: got %s want %s", claim.Terms.Plan.CandidateSHA256, payload.ExpectedCandidateSHA256)
	}
	if err := ev.Challenge.First.check(claim.Terms.Challenger, payload.ClaimSHA256, "", len(claim.Terms.Plan.Cases)); err != nil {
		return out, nil, mcpCalls, "", err
	}
	if err := ev.Replay.check(claim.Terms.Reviewer, payload.ClaimSHA256, sha256Hex(instantiaWire(ev.Challenge.First)), len(claim.Terms.Plan.Cases)); err != nil {
		return out, nil, mcpCalls, "", err
	}

	runnerName, runner, err := e.registry.Resolve(ctx, payload.Runner, workspaceRoot, claim.Terms.Plan)
	out.Runner = runnerName
	if err != nil {
		return out, nil, mcpCalls, "", err
	}

	res, inconclusiveReason, err := instantiaVerifyDetailed(ctx, ev, payload.ClaimSHA256, runner)
	if err != nil {
		return out, nil, mcpCalls, "", err
	}
	out.Verdict = res.Verdict
	out.Cases = res.Cases
	out.Failures = res.Failures
	if res.Smallest != nil {
		cp := *res.Smallest
		out.Smallest = &cp
	}

	if res.Verdict != InstantiaVerdictSurvived {
		out.Passed = false
		out.Dissent = true
		return out, nil, mcpCalls, inconclusiveReason, nil
	}

	derivedBytes, err := json.Marshal(res)
	if err != nil {
		return out, nil, mcpCalls, "", fmt.Errorf("marshal Instantia result: %w", err)
	}
	out.Passed = true
	out.Dissent = false
	out.ResultSHA256 = sha256Hex(derivedBytes)
	out.ResultBase64 = base64.StdEncoding.EncodeToString(derivedBytes)
	out.ResultJSON = json.RawMessage(bytes.Clone(derivedBytes))
	return out, derivedBytes, mcpCalls, "", nil
}

func finishInstantiaTurn(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash, action string, out InstantiaWitnessResult, inconclusiveReason string, verifyErr error, mcpCalls int, submitReview, park bool, note string) (exthelper.TurnResponse, error) {
	if verifyErr != nil {
		out.Passed, out.Dissent, out.ResultSHA256, out.ResultBase64, out.ResultJSON, out.Error = false, true, "", "", nil, verifyErr.Error()
	} else if out.Verdict != InstantiaVerdictSurvived {
		out.Passed, out.Dissent, out.ResultSHA256, out.ResultBase64, out.ResultJSON = false, true, "", "", nil
		switch {
		case out.Verdict == InstantiaVerdictConfirmed && out.Smallest != nil:
			out.Error = fmt.Sprintf("Instantia gate blocked completion (%s: smallest input=%q expected=%q actual=%q)",
				out.Verdict, out.Smallest.Input, out.Smallest.Expected, out.Smallest.Actual)
		case inconclusiveReason != "":
			out.Error = fmt.Sprintf("Instantia gate blocked completion (%s: %s)", out.Verdict, inconclusiveReason)
		default:
			out.Error = fmt.Sprintf("Instantia gate blocked completion (%s)", out.Verdict)
		}
	}
	out.Assessment = formatInstantiaAssessment(action, taskName, out, inconclusiveReason, note)

	if submitReview {
		if err := ctx.Err(); err != nil {
			return exthelper.TurnResponse{Action: "review_failed", Summary: "context cancelled before nex_witness_review", Data: out, MCPCalls: mcpCalls}, err
		}
		if err := postWitnessReview(ctx, client, swarmID, taskName, out.Dissent, out.Assessment, park, reportHash); err != nil {
			return exthelper.TurnResponse{Action: "review_failed", Summary: "instantia verification ran but nex_witness_review failed", Data: out, MCPCalls: mcpCalls + 1}, err
		}
		mcpCalls++
		out.ReviewSubmitted = true
		verdict := "approve"
		if out.Dissent {
			verdict = "dissent"
		}
		return exthelper.TurnResponse{
			Action: verdict, Data: out, MCPCalls: mcpCalls,
			Summary: fmt.Sprintf("instantia-witness %s on %s (action=%s, verdict=%s, review_submitted=true)", verdict, firstNonEmpty(taskName, "<local>"), action, firstNonEmpty(out.Verdict, "error")),
		}, nil
	}

	if !out.Passed {
		retErr := verifyErr
		if retErr == nil {
			retErr = errors.New(out.Error)
		}
		return exthelper.TurnResponse{
			Action: "reject", Data: out, MCPCalls: mcpCalls,
			Summary: fmt.Sprintf("instantia %s rejected: %s", action, out.Error),
		}, retErr
	}
	return exthelper.TurnResponse{
		Action: action, Data: out, MCPCalls: mcpCalls,
		Summary: fmt.Sprintf("instantia %s verified (verdict=%s claim=%.12s result=%.12s cases=%d)", action, out.Verdict, out.ClaimSHA256, out.ResultSHA256, out.Cases),
	}, nil
}

// handleArtifactChecks satisfies Nectere's managed executable witness contract
// (extcheck/cli.go and deliverExecutableReview). Like concordia-aggregation-verifier,
// managed checks allow only artifact_check (inline or digest-verified MCP reads)
// and reject arbitrary commands and ambient filesystem reads fail-closed.
func (e *InstantiaWitnessEngine) handleArtifactChecks(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash string, payload InstantiaWitnessPayload, reqPark bool) (exthelper.TurnResponse, error) {
	submitReview := derefOr(payload.SubmitReview, client != nil && taskName != "")
	if submitReview && (client == nil || taskName == "" || reportHash == "") {
		return exthelper.TurnResponse{Action: "error", Summary: "sidecar client, task_name, and expected_report_hash required for nex_witness_review"}, errors.New("instantia-witness: sidecar client, task_name, and expected_report_hash are required to submit nex_witness_review")
	}
	results := make([]GateCheckResult, 0, len(payload.Checks))
	passedAllRequired, passedCount, failedCount, mcpCalls := true, 0, 0, 0
	for idx, chk := range payload.Checks {
		res, calls := runInstantiaArtifactCheck(ctx, client, swarmID, taskName, firstNonEmpty(chk.Name, fmt.Sprintf("check_%d", idx+1)), chk)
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
	assessment := formatInstantiaGateAssessment(taskName, passedCount, len(results), results, payload.ChallengeNote)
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
		Summary: fmt.Sprintf("instantia-witness %s on %s (%d/%d checks passed, review_submitted=%v)", action, firstNonEmpty(taskName, "<local>"), passedCount, len(results), out.ReviewSubmitted),
	}, nil
}

func runInstantiaArtifactCheck(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, name string, chk GateCheckSpec) (res GateCheckResult, mcpCalls int) {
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
			res.Detail = fmt.Sprintf("unsupported check kind %q (instantia-refutation-witness allows artifact_check only)", chk.Kind)
		} else {
			res.Detail = "filesystem path reads are not permitted by instantia-refutation-witness"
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

func loadInstantiaPayloadBytes(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName string, raw json.RawMessage, b64, slot, defaultSlot, label string, required bool) ([]byte, bool, int, error) {
	hasRaw := len(bytes.TrimSpace(raw)) > 0
	hasB64 := strings.TrimSpace(b64) != ""
	if hasRaw && hasB64 {
		return nil, false, 0, fmt.Errorf("instantia-witness: specify only one of %s or %s_base64", label, label)
	}
	if hasRaw {
		return bytes.Clone(raw), true, 0, nil
	}
	if hasB64 {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
		if err != nil {
			return nil, false, 0, fmt.Errorf("instantia-witness: invalid %s_base64: %w", label, err)
		}
		if len(decoded) == 0 {
			return nil, false, 0, fmt.Errorf("instantia-witness: missing %s", label)
		}
		return decoded, true, 0, nil
	}
	if client != nil && taskName != "" {
		data, calls, err := readVerifiedMCPArtifact(ctx, client, swarmID, taskName, firstNonEmpty(slot, defaultSlot))
		if err != nil {
			return nil, false, calls, err
		}
		return data, true, calls, nil
	}
	if required {
		return nil, false, 0, fmt.Errorf("instantia-witness: missing %s", label)
	}
	return nil, false, 0, nil
}

func formatInstantiaAssessment(action, taskName string, out InstantiaWitnessResult, inconclusiveReason, note string) string {
	var b strings.Builder
	verdict := "APPROVE"
	if out.Dissent {
		verdict = "DISSENT"
	}
	fmt.Fprintf(&b, "%s (%s/%s) for %s:", verdict, instantiaAgentName, action, firstNonEmpty(taskName, "target"))
	switch {
	case !out.Dissent:
		fmt.Fprintf(&b, " verified verdict=%s claim_sha256=%s candidate_sha256=%s cases=%d proof_sha256=%s result_sha256=%s.",
			out.Verdict, out.ClaimSHA256, out.CandidateSHA256, out.Cases, out.ProofSHA256, out.ResultSHA256)
	case out.Verdict == InstantiaVerdictConfirmed && out.Smallest != nil:
		fmt.Fprintf(&b, " verdict=%s claim_sha256=%s candidate_sha256=%s failures=%d/%d smallest_finding={input=%q expected=%q actual=%q}.",
			out.Verdict, out.ClaimSHA256, out.CandidateSHA256, out.Failures, out.Cases,
			out.Smallest.Input, out.Smallest.Expected, out.Smallest.Actual)
	case out.Verdict == InstantiaVerdictInconclusive:
		fmt.Fprintf(&b, " verdict=%s claim_sha256=%s candidate_sha256=%s reason=%s.",
			out.Verdict, out.ClaimSHA256, out.CandidateSHA256, firstNonEmpty(inconclusiveReason, out.Error))
	default:
		fmt.Fprintf(&b, " verification failed: %s", out.Error)
	}
	if n := strings.TrimSpace(note); n != "" {
		b.WriteString(" " + n)
	}
	return truncateString(b.String(), 4000)
}

func formatInstantiaGateAssessment(taskName string, passed, total int, results []GateCheckResult, note string) string {
	var b strings.Builder
	verdict := "APPROVE"
	if slices.ContainsFunc(results, func(r GateCheckResult) bool { return r.Required && !r.Passed }) {
		verdict = "DISSENT"
	}
	fmt.Fprintf(&b, "%s (%s): %d/%d checks passed for %s.", verdict, instantiaAgentName, passed, total, firstNonEmpty(taskName, "target"))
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
