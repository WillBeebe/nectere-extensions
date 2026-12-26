package engine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/WillBeebe/nectere-extensions/cmd/nectere-speculum-witness/engine/internal/speculumw5/conspectus"
	"github.com/WillBeebe/nectere-extensions/cmd/nectere-speculum-witness/engine/internal/speculumw5/filespolicy"
	"github.com/WillBeebe/nectere-extensions/cmd/nectere-speculum-witness/engine/internal/speculumw5/formapolicy"
	"github.com/WillBeebe/nectere-extensions/cmd/nectere-speculum-witness/engine/internal/speculumw5/speculumcore"
	"github.com/WillBeebe/nectere/sdk/exthelper"
)

func TestSpeculumW5BoundaryGuardsAndTryAdapters(t *testing.T) {
	// 1. Oversized strings NEVER collapse to empty == true across prepBoundedStr -> Fari Try*.
	big := strings.Repeat("a", 5000)
	bStr, empty, tooLong, utf8OK := prepBoundedStr(big, 128)
	if empty || !tooLong || !utf8OK {
		t.Fatalf("prepBoundedStr(%d) = (%q, empty=%v, tooLong=%v, utf8OK=%v)", len(big), bStr, empty, tooLong, utf8OK)
	}
	okHex, err := filespolicy.TryIsLowerHex64(bStr, empty, tooLong, utf8OK)
	if err != nil || okHex {
		t.Fatalf("TryIsLowerHex64 oversized must return false cleanly: okHex=%v err=%v", okHex, err)
	}
	actRes, err := filespolicy.TryPeekActionNormalize(bStr, tooLong, utf8OK)
	if err != nil || actRes.Ok {
		t.Fatalf("TryPeekActionNormalize oversized must fail closed: res=%+v err=%v", actRes, err)
	}
	badUTF := string([]byte{0xff, 0xfe, 0xfd})
	_, emptyB, tooLongB, utf8B := prepBoundedStr(badUTF, 128)
	if emptyB || tooLongB || utf8B {
		t.Fatalf("prepBoundedStr invalid UTF-8 flags unexpected: empty=%v tooLong=%v utf8=%v", emptyB, tooLongB, utf8B)
	}

	// 2. Cap vs Cap+1 boundary on FormaRecipe and JSON depth/spans/checks/reason codes.
	h := strings.Repeat("a", 64)
	validRecipe := FormaRecipe{
		Schema: FormaRecipeSchema, SourceSHA256: h, GoVersion: "go1.26.0",
		GOOS: "linux", GOARCH: "amd64", GOAMD64: "v1", CGOEnabled: false,
		BuildFlags: []string{"-trimpath", "-buildvcs=false", "-ldflags=-buildid="},
	}
	rawCanonical, digest, err := validRecipe.Marshal()
	if err != nil || len(digest) != 64 {
		t.Fatalf("valid FormaRecipe.Marshal failed: err=%v digest=%q", err, digest)
	}
	if _, _, err := VerifyFormaRecipe(append(bytes.Clone(rawCanonical), make([]byte, MaxFormaRecipeBytes)...), digest, h); err == nil {
		t.Fatalf("oversized >64KiB forma recipe must fail closed")
	}
	preCap, err := formapolicy.TryVerifyFormaRecipePre(MaxFormaRecipeBytes, true)
	if err != nil || !preCap.Ok {
		t.Fatalf("64KiB exact forma cap must pass: res=%+v err=%v", preCap, err)
	}
	preCapPlus1, err := formapolicy.TryVerifyFormaRecipePre(MaxFormaRecipeBytes+1, true)
	if err != nil || preCapPlus1.Ok || preCapPlus1.Kind != "too_large" {
		t.Fatalf("64KiB+1 forma cap+1 must reject: res=%+v err=%v", preCapPlus1, err)
	}

	// 3. Conspectus 4096 file cap / 256 span cap / negative span / chunked >64KiB byte ranges.
	badSpans := make([]conspectus.ByteSpan, 256)
	for i := range badSpans {
		badSpans[i] = conspectus.ByteSpan{Offset: int64(i * 2), Length: 1}
	}
	spOK, err := conspectus.TryValidateSpans(badSpans, false, 1000)
	if err != nil || !spOK.Ok {
		t.Fatalf("256 spans exact cap failed: res=%+v err=%v", spOK, err)
	}
	spOver, err := conspectus.TryValidateSpans(badSpans, true, 1000)
	if err != nil || spOver.Ok {
		t.Fatalf("257 spans cap+1 must reject: res=%+v err=%v", spOver, err)
	}
	spNeg, err := conspectus.TryValidateSpans([]conspectus.ByteSpan{{Offset: -1, Length: 1}}, false, 100)
	if err != nil || spNeg.Ok {
		t.Fatalf("negative span offset must reject: res=%+v err=%v", spNeg, err)
	}

	// Chunked >64KiB ComputeChangedByteRanges accuracy.
	bigBefore := bytes.Repeat([]byte("A"), 150*1024)
	bigAfter := bytes.Clone(bigBefore)
	bigAfter[70000] = 'B'
	bigAfter[140000] = 'C'
	spans := ComputeChangedByteRanges(bigBefore, bigAfter)
	if len(spans) != 1 || spans[0].Offset != 70000 || spans[0].Length != 70001 {
		t.Fatalf("ComputeChangedByteRanges >64KiB got %+v, want Offset=70000 Length=70001", spans)
	}
	if ComputeChangedByteRanges(bigBefore, bytes.Clone(bigBefore)) != nil {
		t.Fatalf("identical >64KiB slices must return nil")
	}

	// 4. Conspectus 4097 files cap+1 rejection & Sign/Verify round-trip.
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 42
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	entries := make([]ConspectusFileEntry, 4097)
	for i := range entries {
		entries[i] = ConspectusFileEntry{Path: strings.Repeat("a", 1) + "/" + hex.EncodeToString([]byte{byte(i >> 8), byte(i)}) + ".txt", SHA256: conspectusEmptySHA256, Size: 0}
	}
	if err := conspectusValidateCheckpointStructure(&ConspectusCheckpoint{
		Schema: ConspectusCheckpointSchema, Phase: "pre", LeaseGeneration: 1, GrantDigest: h,
		Sequence: 1, PrevHead: ConspectusGenesisHead, Files: entries,
	}); err == nil {
		t.Fatalf("4097 files (cap+1) must fail structure validation")
	}
	cp := ConspectusCheckpoint{
		Schema: ConspectusCheckpointSchema, Phase: "pre", LeaseGeneration: 1, GrantDigest: h,
		Sequence: 1, PrevHead: ConspectusGenesisHead, Files: []ConspectusFileEntry{},
	}
	if err := cp.Sign(priv); err != nil {
		t.Fatalf("cp.Sign failed: %v", err)
	}
	if _, err := cp.Verify(pub); err != nil {
		t.Fatalf("cp.Verify failed: %v", err)
	}

	// 5. Speculumcore checks tally & validate_policy + artifact_check routing.
	eng := NewSpeculumWitnessEngine()
	resp, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustMarshalTestJSON(t, SpeculumWitnessPayload{
			Checks: []ArtifactCheckSpec{{
				Name: "inline", Kind: "artifact_check", InlineContent: "hello\nworld\n",
				MinBytes: 5, MaxLines: 2, MustContain: []string{"hello"}, MustNotContain: []string{"bad"},
			}},
		}),
	})
	if err != nil || resp.Action != "approve" {
		t.Fatalf("inline artifact_check failed: action=%s err=%v", resp.Action, err)
	}
	codesRes, err := speculumcore.TryDedupReasonCodes([]string{"a", "b", "a", "", "c"}, false)
	if err != nil || !codesRes.Ok || len(codesRes.Val) != 3 {
		t.Fatalf("TryDedupReasonCodes unexpected: res=%+v err=%v", codesRes, err)
	}
}

func TestSpeculumW5ReworkRegressions(t *testing.T) {
	// 1. 1025 inline ArtifactCheckSpec items must tally cleanly without F5-BOUND trap or 1024 cap.
	eng := NewSpeculumWitnessEngine()
	checks := make([]ArtifactCheckSpec, 1025)
	for i := range checks {
		checks[i] = ArtifactCheckSpec{
			Name:          "inline",
			Kind:          "artifact_check",
			InlineContent: "ok",
		}
	}
	resp, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustMarshalTestJSON(t, SpeculumWitnessPayload{Checks: checks}),
	})
	if err != nil || resp.Action != "approve" {
		t.Fatalf("1025 passing checks failed: action=%s err=%v", resp.Action, err)
	}
	out, ok := resp.Data.(ArtifactWitnessResult)
	if !ok || out.ChecksTotal != 1025 || out.ChecksPassed != 1025 || out.ChecksFailed != 0 || out.Dissent {
		t.Fatalf("unexpected 1025-check result: %+v", resp.Data)
	}

	checks[1024].MustContain = []string{"missing"}
	respFail, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustMarshalTestJSON(t, SpeculumWitnessPayload{Checks: checks}),
	})
	if err != nil || respFail.Action != "dissent" {
		t.Fatalf("1025 checks with 1 required failure failed: action=%s err=%v", respFail.Action, err)
	}
	outFail, ok := respFail.Data.(ArtifactWitnessResult)
	if !ok || outFail.ChecksTotal != 1025 || outFail.ChecksPassed != 1024 || outFail.ChecksFailed != 1 || !outFail.Dissent {
		t.Fatalf("unexpected 1025-check failure result: %+v", respFail.Data)
	}

	zeroResp, err := runArtifactChecksTurn(context.Background(), nil, "", "", "", nil, nil, nil, "", false, AgentName, "speculum-witness")
	if err != nil || zeroResp.Action != "approve" {
		t.Fatalf("0 checks tally failed: action=%s err=%v", zeroResp.Action, err)
	}

	// 2. Oversized go_version (>1024 bytes) must still reject surrounding/all whitespace.
	h := strings.Repeat("a", 64)
	wsRecipe := FormaRecipe{
		Schema: FormaRecipeSchema, SourceSHA256: h, GoVersion: strings.Repeat(" ", 1025),
		GOOS: "linux", GOARCH: "amd64", GOAMD64: "v1", CGOEnabled: false,
		BuildFlags: []string{"-trimpath", "-buildvcs=false", "-ldflags=-buildid="},
	}
	if err := wsRecipe.Validate(); err == nil {
		t.Fatalf("1025-space go_version must fail Validate()")
	}
	rawWS, err := json.Marshal(wsRecipe)
	if err != nil {
		t.Fatalf("json.Marshal(wsRecipe): %v", err)
	}
	rawWS = append(rawWS, '\n')
	if _, _, err := VerifyFormaRecipe(rawWS, sha256Hex(rawWS), h); err == nil {
		t.Fatalf("1025-space go_version must fail VerifyFormaRecipe()")
	}
	leadWSRecipe := wsRecipe
	leadWSRecipe.GoVersion = " " + strings.Repeat("a", 1025)
	if err := leadWSRecipe.Validate(); err == nil {
		t.Fatalf("oversized go_version with leading whitespace must fail Validate()")
	}
	longTrimmedRecipe := wsRecipe
	longTrimmedRecipe.GoVersion = strings.Repeat("a", 1025)
	if rawLong, longDigest, err := longTrimmedRecipe.Marshal(); err != nil {
		t.Fatalf("oversized trimmed go_version must succeed: %v", err)
	} else if _, _, err := VerifyFormaRecipe(rawLong, longDigest, h); err != nil {
		t.Fatalf("oversized trimmed go_version VerifyFormaRecipe failed: %v", err)
	}

	// 3. conspectusDiffAndCheckScope must preserve postF.DirtyPreexist for added, unchanged, and modified files.
	h1 := strings.Repeat("1", 64)
	h2 := strings.Repeat("2", 64)
	pre := &ConspectusCheckpoint{
		Files: []ConspectusFileEntry{
			{Path: "owned/unchanged.txt", SHA256: h1, Size: 10},
			{Path: "other/modified.txt", SHA256: h1, Size: 10},
		},
	}
	post := &ConspectusCheckpoint{
		Files: []ConspectusFileEntry{
			{Path: "other/added.txt", SHA256: h2, Size: 12, DirtyPreexist: true},
			{Path: "owned/unchanged.txt", SHA256: h1, Size: 10, DirtyPreexist: true},
			{Path: "other/modified.txt", SHA256: h2, Size: 12, DirtyPreexist: true},
		},
	}
	var diffOut ConspectusVerifyResult
	if err := conspectusDiffAndCheckScope(pre, post, []string{"owned"}, nil, &diffOut); err != nil {
		t.Fatalf("conspectusDiffAndCheckScope failed: %v", err)
	}
	if len(diffOut.UntouchedPeerPaths) != 1 || diffOut.UntouchedPeerPaths[0] != "owned/unchanged.txt" {
		t.Fatalf("expected postF.DirtyPreexist on unchanged file in UntouchedPeerPaths, got %v", diffOut.UntouchedPeerPaths)
	}
	if len(diffOut.Diffs) != 2 {
		t.Fatalf("expected 2 diffs, got %d: %+v", len(diffOut.Diffs), diffOut.Diffs)
	}
	for _, d := range diffOut.Diffs {
		if !d.DirtyPreexist {
			t.Fatalf("expected DirtyPreexist=true on %+v", d)
		}
	}
	if len(diffOut.Violations) != 2 ||
		!strings.HasSuffix(diffOut.Violations[0], " (pre-existing dirty peer file)") ||
		!strings.HasSuffix(diffOut.Violations[1], " (pre-existing dirty peer file)") {
		t.Fatalf("expected pre-existing dirty peer file suffix in violations, got %v", diffOut.Violations)
	}
}

func mustMarshalTestJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}
