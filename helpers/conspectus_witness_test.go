package helpers

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/WillBeebe/nectere/sdk/exthelper"
)

type conspectusFixture struct {
	wsDir       string
	priv        ed25519.PrivateKey
	pub         ed25519.PublicKey
	pubHex      string
	pubB64      string
	grant       ConspectusGrant
	grantDigest string
	pre         ConspectusCheckpoint
	post        ConspectusCheckpoint
	bundleBytes []byte
	bundleSHA   string
	preContents map[string][]byte
}

func makeConspectusKey(seedByte byte) (ed25519.PrivateKey, ed25519.PublicKey, string) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = seedByte
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return priv, pub, hex.EncodeToString(pub)
}

func writeWorkspaceTestFile(t *testing.T, root, rel, body string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	check(t, os.MkdirAll(filepath.Dir(full), 0o700) == nil, "mkdir %s", rel)
	check(t, os.WriteFile(full, []byte(body), 0o600) == nil, "write %s", rel)
}

func makeConspectusFixture(t *testing.T) conspectusFixture {
	t.Helper()
	wsDir := t.TempDir()
	writeWorkspaceTestFile(t, wsDir, "owned/app.go", "package app\nconst v = \"old\"\n")
	writeWorkspaceTestFile(t, wsDir, "owned/obsolete.txt", "remove me\n")
	writeWorkspaceTestFile(t, wsDir, "owned/readonly.txt", "locked nested read path\n")
	writeWorkspaceTestFile(t, wsDir, "docs/spec.md", "# spec v1\n")
	writeWorkspaceTestFile(t, wsDir, "peer/wip.go", "package peer // dirty peer file\n")
	writeWorkspaceTestFile(t, wsDir, "go.mod", "module example.com/test\n")

	priv, pub, pubHex := makeConspectusKey(7)
	grant := ConspectusGrant{
		SwarmID:         "swm-consp",
		TaskName:        "w1_conspectus_witness",
		TaskID:          "task-001",
		ProtocolID:      "proto-abc",
		WorkerID:        "worker-pub-1",
		LeaseGeneration: 1,
		OwnedPaths:      []string{"owned"},
		ReadPaths:       []string{"docs/spec.md", "owned/readonly.txt"},
		ReservationID:   "res-42",
		FenceToken:      9,
	}
	grantDigest := must[string](t)(ConspectusGrantDigest(grant))

	preFiles, preContents, err := CaptureWorkspaceFiles(wsDir, nil, nil)
	check(t, err == nil, "capture pre: %v", err)
	for i := range preFiles {
		if preFiles[i].Path == "peer/wip.go" {
			preFiles[i].DirtyPreexist = true
		}
	}
	pre := ConspectusCheckpoint{
		Schema:          ConspectusCheckpointSchema,
		Phase:           "pre",
		Session:         "sess-0001",
		SwarmID:         grant.SwarmID,
		TaskName:        grant.TaskName,
		TaskID:          grant.TaskID,
		ProtocolID:      grant.ProtocolID,
		WorkerID:        grant.WorkerID,
		LeaseGeneration: grant.LeaseGeneration,
		GrantDigest:     grantDigest,
		ReservationID:   grant.ReservationID,
		FenceToken:      grant.FenceToken,
		Sequence:        1,
		PrevHead:        ConspectusGenesisHead,
		ObservedAt:      "2026-12-19T02:00:00Z",
		Files:           preFiles,
	}
	check(t, pre.Sign(priv) == nil, "sign pre")

	// Valid worker mutations strictly inside owned_paths (never touching read_paths or dirty peer files).
	writeWorkspaceTestFile(t, wsDir, "owned/app.go", "package app\nconst v = \"NEW\"\n")
	writeWorkspaceTestFile(t, wsDir, "owned/sub/new.txt", "created output")
	check(t, os.Remove(filepath.Join(wsDir, "owned", "obsolete.txt")) == nil, "remove obsolete")

	postFiles, _, err := CaptureWorkspaceFiles(wsDir, nil, preContents)
	check(t, err == nil, "capture post: %v", err)
	for i := range postFiles {
		if postFiles[i].Path == "peer/wip.go" {
			postFiles[i].DirtyPreexist = true
		}
	}
	post := ConspectusCheckpoint{
		Schema:          ConspectusCheckpointSchema,
		Phase:           "post",
		Session:         grant.SwarmID[:0] + "sess-0001",
		SwarmID:         grant.SwarmID,
		TaskName:        grant.TaskName,
		TaskID:          grant.TaskID,
		ProtocolID:      grant.ProtocolID,
		WorkerID:        grant.WorkerID,
		LeaseGeneration: grant.LeaseGeneration,
		GrantDigest:     grantDigest,
		ReservationID:   grant.ReservationID,
		FenceToken:      grant.FenceToken,
		Sequence:        2,
		PrevHead:        must[string](t)(pre.Digest()),
		ObservedAt:      "2026-12-19T02:01:00Z",
		Files:           postFiles,
	}
	check(t, post.Sign(priv) == nil, "sign post")

	bundleBytes := must[[]byte](t)(json.Marshal(ConspectusBundle{
		Schema: ConspectusBundleSchema,
		Pre:    pre,
		Post:   post,
	}))
	return conspectusFixture{
		wsDir:       wsDir,
		priv:        priv,
		pub:         pub,
		pubHex:      pubHex,
		pubB64:      base64.StdEncoding.EncodeToString(pub),
		grant:       grant,
		grantDigest: grantDigest,
		pre:         pre,
		post:        post,
		bundleBytes: bundleBytes,
		bundleSHA:   sha256Hex(bundleBytes),
		preContents: preContents,
	}
}

func (fx conspectusFixture) baseParams() ConspectusVerifyParams {
	owned := slices.Clone(fx.grant.OwnedPaths)
	return ConspectusVerifyParams{
		ObserverPubKey:          fx.pubHex,
		ExpectedHistoryHead:     fx.post.HistoryHead,
		ExpectedPrevHead:        ConspectusGenesisHead,
		ExpectedLeaseGeneration: fx.grant.LeaseGeneration,
		ExpectedGrantDigest:     fx.grantDigest,
		Grant:                   &fx.grant,
		OwnedPaths:              &owned,
		ReadPaths:               slices.Clone(fx.grant.ReadPaths),
		ExpectedSession:         fx.pre.Session,
		ExpectedSwarmID:         fx.grant.SwarmID,
		ExpectedTaskName:        fx.grant.TaskName,
		ExpectedTaskID:          fx.grant.TaskID,
		ExpectedProtocolID:      fx.grant.ProtocolID,
		ExpectedWorkerID:        fx.grant.WorkerID,
		ExpectedReservationID:   fx.grant.ReservationID,
		ExpectedFenceToken:      fx.grant.FenceToken,
	}
}

func TestConspectus_SignedCheckpointsDiffAndDirtyPeerTolerance(t *testing.T) {
	fx := makeConspectusFixture(t)
	eng := NewConspectusWitnessEngine()
	check(t, eng.Name() == "conspectus-checkpoint-witness", "engine name = %q", eng.Name())
	check(t, slices.Contains(eng.Capabilities(), "verify_checkpoint") && slices.Contains(eng.Capabilities(), "artifact_check"), "caps = %v", eng.Capabilities())

	// 1. Exact changed byte-range computation across all edit shapes.
	for _, tc := range []struct {
		name      string
		before    string
		after     string
		wantOff   int64
		wantLen   int64
		wantEmpty bool
	}{
		{"identical", "same", "same", 0, 0, true},
		{"in_place", "package app\nconst v = \"old\"\n", "package app\nconst v = \"NEW\"\n", 23, 3, false},
		{"middle_insert", "abc", "aXYZbc", 1, 3, false},
		{"middle_delete", "aXYZbc", "abc", 1, 3, false},
		{"truncate_tail", "hello world", "hello", 5, 6, false},
		{"append_tail", "hello", "hello world", 5, 6, false},
		{"two_edits_span", "a1b2c", "aXbYc", 1, 3, false},
		{"empty_to_bytes", "", "abc", 0, 3, false},
		{"bytes_to_empty", "abc", "", 0, 3, false},
	} {
		spans := ComputeChangedByteRanges([]byte(tc.before), []byte(tc.after))
		if tc.wantEmpty {
			check(t, len(spans) == 0, "%s: expected nil spans, got %+v", tc.name, spans)
		} else {
			check(t, len(spans) == 1 && spans[0].Offset == tc.wantOff && spans[0].Length == tc.wantLen, "%s: got %+v want (%d,+%d)", tc.name, spans, tc.wantOff, tc.wantLen)
		}
	}

	// 2. Grant digest order invariance and trailing-slash normalization.
	reorderedGrant := fx.grant
	reorderedGrant.OwnedPaths = []string{"owned/"}
	reorderedGrant.ReadPaths = []string{"owned/readonly.txt", "docs/spec.md", "docs/spec.md"}
	check(t, must[string](t)(ConspectusGrantDigest(reorderedGrant)) == fx.grantDigest, "grant digest not order/slash-invariant")

	// 3. Offline verification approves exact added/modified/deleted + exact spans + untouched dirty peer tolerance.
	params := fx.baseParams()
	params.WorkspaceRoot = fx.wsDir
	params.VerifyWorkspaceDisk = true
	res, err := VerifyConspectusCheckpoints(&fx.pre, &fx.post, params)
	check(t, err == nil && res.Passed && !res.Dissent, "verify valid: res=%+v err=%v", res, err)
	check(t, slices.Equal(res.AddedPaths, []string{"owned/sub/new.txt"}), "added = %v", res.AddedPaths)
	check(t, slices.Equal(res.ModifiedPaths, []string{"owned/app.go"}), "modified = %v", res.ModifiedPaths)
	check(t, slices.Equal(res.DeletedPaths, []string{"owned/obsolete.txt"}), "deleted = %v", res.DeletedPaths)
	check(t, res.UntouchedFilesCount == 4, "untouched = %d want 4", res.UntouchedFilesCount)
	check(t, slices.Equal(res.UntouchedPeerPaths, []string{"docs/spec.md", "go.mod", "owned/readonly.txt", "peer/wip.go"}), "untouched peers = %v", res.UntouchedPeerPaths)

	// Verify exact byte-range span on owned/app.go ("old" -> "NEW" at offset 23, len 3).
	var appDiff *ConspectusFileDiff
	for i := range res.Diffs {
		if res.Diffs[i].Path == "owned/app.go" {
			appDiff = &res.Diffs[i]
		}
	}
	check(t, appDiff != nil && appDiff.SpansObserved && len(appDiff.ChangedSpans) == 1 &&
		appDiff.ChangedSpans[0] == (ConspectusByteRange{Offset: 23, Length: 3}), "app.go diff = %+v", appDiff)

	// Base64 pinned observer key also verifies cleanly.
	b64Params := fx.baseParams()
	b64Params.ObserverPubKey = fx.pubB64
	b64Res, err := VerifyConspectusCheckpoints(&fx.pre, &fx.post, b64Params)
	check(t, err == nil && b64Res.Passed && b64Res.ObserverPubKey == fx.pubHex, "base64 observer key failed: %+v err=%v", b64Res, err)

	// 4. HandleTurn supports inspect & verify over inline pair, bundle JSON, and bundle_base64 deterministically.
	owned := slices.Clone(fx.grant.OwnedPaths)
	for _, tc := range []struct {
		name    string
		payload ConspectusWitnessPayload
		wantAct string
	}{
		{"inspect_pair", ConspectusWitnessPayload{
			Action: "inspect", ObserverPubKey: fx.pubHex, ExpectedHistoryHead: fx.post.HistoryHead,
			ExpectedLeaseGeneration: 1, ExpectedGrantDigest: fx.grantDigest,
			OwnedPaths: &owned, ReadPaths: fx.grant.ReadPaths,
			PreCheckpoint: mustJSON(t, fx.pre), PostCheckpoint: mustJSON(t, fx.post),
		}, "inspect"},
		{"verify_bundle_json", ConspectusWitnessPayload{
			Action: "verify", ObserverPubKey: fx.pubHex, ExpectedHistoryHead: fx.post.HistoryHead,
			ExpectedLeaseGeneration: 1, ExpectedGrantDigest: fx.grantDigest,
			Grant: &fx.grant, Bundle: json.RawMessage(fx.bundleBytes), ExpectedBundleSHA256: fx.bundleSHA,
		}, "verify"},
		{"verify_bundle_b64", ConspectusWitnessPayload{
			Action: "verify", ObserverPubKey: fx.pubB64, ExpectedHistoryHead: fx.post.HistoryHead,
			ExpectedLeaseGeneration: 1, ExpectedGrantDigest: fx.grantDigest,
			OwnedPaths: &owned, ReadPaths: fx.grant.ReadPaths,
			BundleBase64: base64.StdEncoding.EncodeToString(fx.bundleBytes),
		}, "verify"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{Payload: mustJSON(t, tc.payload)})
			got := resp.Data.(ConspectusVerifyResult)
			check(t, resp.Action == tc.wantAct && got.Passed && !got.Dissent && got.HistoryHead == fx.post.HistoryHead, "%s: resp=%+v", tc.name, resp)
		})
	}

	// 5. Read-only lease (owned_paths: []) approves when dirty peer files remain untouched, dissents on any edit.
	t.Run("read_only_lease", func(t *testing.T) {
		roOwned := []string{}
		roGrant := ConspectusGrant{LeaseGeneration: 3, OwnedPaths: roOwned, ReadPaths: []string{"docs/spec.md"}}
		roDigest := must[string](t)(ConspectusGrantDigest(roGrant))
		roPre := ConspectusCheckpoint{
			Schema: ConspectusCheckpointSchema, Phase: "pre", LeaseGeneration: 3, GrantDigest: roDigest,
			Sequence: 1, PrevHead: ConspectusGenesisHead,
			Files: []ConspectusFileEntry{
				{Path: "docs/spec.md", SHA256: sha256Hex([]byte("spec")), Size: 4},
				{Path: "peer/dirty.go", SHA256: sha256Hex([]byte("dirty")), Size: 5, DirtyPreexist: true},
			},
		}
		check(t, roPre.Sign(fx.priv) == nil, "sign roPre")
		roPost := roPre
		roPost.Phase, roPost.Sequence, roPost.PrevHead = "post", 2, must[string](t)(roPre.Digest())
		check(t, roPost.Sign(fx.priv) == nil, "sign roPost")

		roRes, err := VerifyConspectusCheckpoints(&roPre, &roPost, ConspectusVerifyParams{
			ObserverPubKey: fx.pubHex, ExpectedHistoryHead: roPost.HistoryHead,
			ExpectedLeaseGeneration: 3, ExpectedGrantDigest: roDigest, OwnedPaths: &roOwned, ReadPaths: []string{"docs/spec.md"},
		})
		check(t, err == nil && roRes.Passed && roRes.UntouchedFilesCount == 2, "read-only unchanged failed: %+v err=%v", roRes, err)

		// Now mutate one file under read-only lease -> fail closed.
		roPostMut := roPre
		roPostMut.Phase, roPostMut.Sequence, roPostMut.PrevHead = "post", 2, must[string](t)(roPre.Digest())
		roPostMut.Files = append(slices.Clone(roPre.Files), ConspectusFileEntry{Path: "new.txt", SHA256: sha256Hex([]byte("x")), Size: 1})
		check(t, roPostMut.Sign(fx.priv) == nil, "sign roPostMut")
		mutRes, err := VerifyConspectusCheckpoints(&roPre, &roPostMut, ConspectusVerifyParams{
			ObserverPubKey: fx.pubHex, ExpectedHistoryHead: roPostMut.HistoryHead,
			ExpectedLeaseGeneration: 3, ExpectedGrantDigest: roDigest, OwnedPaths: &roOwned,
		})
		check(t, err != nil && !mutRes.Passed && mutRes.Dissent && len(mutRes.Violations) == 1, "read-only mutation accepted: %+v", mutRes)
	})
}

func TestConspectus_FailClosedNegativeFixtures(t *testing.T) {
	fx := makeConspectusFixture(t)
	eng := NewConspectusWitnessEngine()
	attackerPriv, _, attackerPubHex := makeConspectusKey(99)

	// Helper to re-sign a mutated post checkpoint chained to fx.pre and return matching params.
	resignPost := func(mut func(*ConspectusCheckpoint)) (ConspectusCheckpoint, ConspectusVerifyParams) {
		p := fx.post
		p.Files = slices.Clone(fx.post.Files)
		mut(&p)
		check(t, p.Sign(fx.priv) == nil, "resign post")
		params := fx.baseParams()
		params.ExpectedHistoryHead = p.HistoryHead
		return p, params
	}

	// 1. Missing pre / post checkpoints.
	_, err := VerifyConspectusCheckpoints(nil, &fx.post, fx.baseParams())
	check(t, err != nil && strings.Contains(err.Error(), "missing pre"), "nil pre err=%v", err)
	_, err = VerifyConspectusCheckpoints(&fx.pre, nil, fx.baseParams())
	check(t, err != nil && strings.Contains(err.Error(), "missing post"), "nil post err=%v", err)

	// 2. Cryptographic & key pinning failures.
	t.Run("crypto_and_key_pinning", func(t *testing.T) {
		// Wrong pinned observer key.
		pWrongKey := fx.baseParams()
		pWrongKey.ObserverPubKey = attackerPubHex
		_, err := VerifyConspectusCheckpoints(&fx.pre, &fx.post, pWrongKey)
		check(t, err != nil, "accepted wrong observer key")

		// Attacker self-signs both pre and post with attacker key while verifier pins fx.pubHex.
		attPre := fx.pre
		check(t, attPre.Sign(attackerPriv) == nil, "attacker sign pre")
		attPost := fx.post
		attPost.PrevHead = must[string](t)(attPre.Digest())
		check(t, attPost.Sign(attackerPriv) == nil, "attacker sign post")
		pAtt := fx.baseParams()
		pAtt.ExpectedHistoryHead = attPost.HistoryHead
		_, err = VerifyConspectusCheckpoints(&attPre, &attPost, pAtt)
		check(t, err != nil, "accepted attacker-signed checkpoints")

		// Tampered post field after signing (without re-signing).
		tampered := fx.post
		tampered.Files = slices.Clone(fx.post.Files)
		tampered.Files[0].Size++
		_, err = VerifyConspectusCheckpoints(&fx.pre, &tampered, fx.baseParams())
		check(t, err != nil, "accepted tampered post checkpoint")

		// Tampered history_head after signing.
		badHead := fx.post
		badHead.HistoryHead = strings.Repeat("a", 64)
		pBadHead := fx.baseParams()
		pBadHead.ExpectedHistoryHead = badHead.HistoryHead
		_, err = VerifyConspectusCheckpoints(&fx.pre, &badHead, pBadHead)
		check(t, err != nil && strings.Contains(err.Error(), "history_head mismatch"), "tampered history_head err=%v", err)

		// Missing history_head.
		noHead := fx.post
		noHead.HistoryHead = ""
		_, err = VerifyConspectusCheckpoints(&fx.pre, &noHead, fx.baseParams())
		check(t, err != nil, "accepted empty history_head")
	})

	// 3. Stale history head, broken history chain, phase replay, sequence rollback.
	t.Run("history_chain_and_stale_head", func(t *testing.T) {
		// Stale history head (pinned to pre instead of post).
		staleParams := fx.baseParams()
		staleParams.ExpectedHistoryHead = fx.pre.HistoryHead
		_, err := VerifyConspectusCheckpoints(&fx.pre, &fx.post, staleParams)
		check(t, err != nil && strings.Contains(err.Error(), "stale or mismatched history_head"), "stale head err=%v", err)

		// Truncated / broken chain (post.PrevHead != pre.Digest).
		brokenPost, brokenParams := resignPost(func(p *ConspectusCheckpoint) { p.PrevHead = ConspectusGenesisHead })
		_, err = VerifyConspectusCheckpoints(&fx.pre, &brokenPost, brokenParams)
		check(t, err != nil && strings.Contains(err.Error(), "broken history chain"), "broken chain err=%v", err)

		// Wrong pre.PrevHead pin.
		wrongPrev := fx.baseParams()
		wrongPrev.ExpectedPrevHead = strings.Repeat("f", 64)
		_, err = VerifyConspectusCheckpoints(&fx.pre, &fx.post, wrongPrev)
		check(t, err != nil && strings.Contains(err.Error(), "prev_head mismatch"), "wrong pre prev_head err=%v", err)

		// Replay pre as post.
		replayParams := fx.baseParams()
		replayParams.ExpectedHistoryHead = fx.pre.HistoryHead
		_, err = VerifyConspectusCheckpoints(&fx.pre, &fx.pre, replayParams)
		check(t, err != nil, "accepted pre replayed as post")

		// Non-monotonic sequence (post.Sequence == pre.Sequence).
		sameSeqPost, sameSeqParams := resignPost(func(p *ConspectusCheckpoint) { p.Sequence = fx.pre.Sequence })
		_, err = VerifyConspectusCheckpoints(&fx.pre, &sameSeqPost, sameSeqParams)
		check(t, err != nil && strings.Contains(err.Error(), "sequence"), "same sequence err=%v", err)
	})

	// 4. Substituted GrantDigest, wrong LeaseGeneration, metadata mismatch.
	t.Run("grant_generation_and_binding_substitution", func(t *testing.T) {
		// Substituted GrantDigest (wider grant signed into checkpoints vs pinned grant).
		widerGrant := fx.grant
		widerGrant.OwnedPaths = []string{"owned", "go.mod"}
		widerDigest := must[string](t)(ConspectusGrantDigest(widerGrant))
		subPre := fx.pre
		subPre.GrantDigest = widerDigest
		check(t, subPre.Sign(fx.priv) == nil, "sign subPre")
		subPost := fx.post
		subPost.GrantDigest = widerDigest
		subPost.PrevHead = must[string](t)(subPre.Digest())
		check(t, subPost.Sign(fx.priv) == nil, "sign subPost")
		subParams := fx.baseParams()
		subParams.ExpectedHistoryHead = subPost.HistoryHead
		_, err := VerifyConspectusCheckpoints(&subPre, &subPost, subParams)
		check(t, err != nil && strings.Contains(err.Error(), "grant_digest"), "substituted grant err=%v", err)

		// Wrong LeaseGeneration (checkpoints at gen 2 when pinned gen 1).
		gen2Grant := fx.grant
		gen2Grant.LeaseGeneration = 2
		gen2Digest := must[string](t)(ConspectusGrantDigest(gen2Grant))
		genPre := fx.pre
		genPre.LeaseGeneration, genPre.GrantDigest = 2, gen2Digest
		check(t, genPre.Sign(fx.priv) == nil, "sign genPre")
		genPost := fx.post
		genPost.LeaseGeneration, genPost.GrantDigest, genPost.PrevHead = 2, gen2Digest, must[string](t)(genPre.Digest())
		check(t, genPost.Sign(fx.priv) == nil, "sign genPost")
		genParams := fx.baseParams()
		genParams.ExpectedHistoryHead = genPost.HistoryHead
		_, err = VerifyConspectusCheckpoints(&genPre, &genPost, genParams)
		check(t, err != nil && strings.Contains(err.Error(), "lease_generation"), "wrong gen err=%v", err)

		// Metadata mismatch between pre and post (session switched).
		badSessPost, badSessParams := resignPost(func(p *ConspectusCheckpoint) { p.Session = "sess-other" })
		_, err = VerifyConspectusCheckpoints(&fx.pre, &badSessPost, badSessParams)
		check(t, err != nil && strings.Contains(err.Error(), "metadata bindings differ"), "session mismatch err=%v", err)

		// Cross-swarm replay rejection via ContextSwarmID even without ExpectedSwarmID.
		crossParams := fx.baseParams()
		crossParams.Grant = nil
		crossParams.ExpectedSwarmID = ""
		crossParams.ContextSwarmID = "swm-different"
		_, err = VerifyConspectusCheckpoints(&fx.pre, &fx.post, crossParams)
		check(t, err != nil && strings.Contains(err.Error(), "swarm_id mismatch"), "cross-swarm replay err=%v", err)
	})

	// 5. Scope enforcement: out-of-scope add/modify/delete, dirty peer mutation, read_paths mutation, prefix confusion.
	t.Run("scope_violations", func(t *testing.T) {
		// Out-of-scope modify (go.mod).
		modGoMod, p1 := resignPost(func(p *ConspectusCheckpoint) {
			for i := range p.Files {
				if p.Files[i].Path == "go.mod" {
					data := []byte("module hijacked\n")
					p.Files[i].SHA256, p.Files[i].Size, p.Files[i].ChangedSpans = sha256Hex(data), int64(len(data)), []ConspectusByteRange{{Offset: 7, Length: 8}}
				}
			}
		})
		res1, err := VerifyConspectusCheckpoints(&fx.pre, &modGoMod, p1)
		check(t, err != nil && res1.Dissent && slices.ContainsFunc(res1.Violations, func(s string) bool { return strings.Contains(s, "out_of_scope_modify: go.mod") }), "go.mod modify: %+v", res1)

		// Pre-existing dirty peer file mutated (peer/wip.go).
		modPeer, p2 := resignPost(func(p *ConspectusCheckpoint) {
			for i := range p.Files {
				if p.Files[i].Path == "peer/wip.go" {
					data := []byte("package peer // clobbered\n")
					p.Files[i].SHA256, p.Files[i].Size = sha256Hex(data), int64(len(data))
				}
			}
		})
		res2, err := VerifyConspectusCheckpoints(&fx.pre, &modPeer, p2)
		check(t, err != nil && res2.Dissent && slices.ContainsFunc(res2.Violations, func(s string) bool {
			return strings.Contains(s, "out_of_scope_modify: peer/wip.go") && strings.Contains(s, "dirty peer")
		}), "dirty peer modify: %+v", res2)

		// Out-of-scope add with prefix confusion (owned-evil/x.go must NOT match owned_paths=["owned"]).
		prefixAdd, p3 := resignPost(func(p *ConspectusCheckpoint) {
			data := []byte("evil")
			p.Files = append(p.Files, ConspectusFileEntry{Path: "owned-evil/x.go", SHA256: sha256Hex(data), Size: int64(len(data))})
		})
		res3, err := VerifyConspectusCheckpoints(&fx.pre, &prefixAdd, p3)
		check(t, err != nil && res3.Dissent && slices.ContainsFunc(res3.Violations, func(s string) bool { return strings.Contains(s, "out_of_scope_add: owned-evil/x.go") }), "prefix confusion: %+v", res3)

		// Out-of-scope delete (go.mod removed).
		delGoMod, p4 := resignPost(func(p *ConspectusCheckpoint) {
			p.Files = slices.DeleteFunc(p.Files, func(f ConspectusFileEntry) bool { return f.Path == "go.mod" })
		})
		res4, err := VerifyConspectusCheckpoints(&fx.pre, &delGoMod, p4)
		check(t, err != nil && res4.Dissent && slices.ContainsFunc(res4.Violations, func(s string) bool { return strings.Contains(s, "out_of_scope_delete: go.mod") }), "go.mod delete: %+v", res4)

		// Nested read_paths file inside owned directory mutated (owned/readonly.txt).
		modNestedRead, p5 := resignPost(func(p *ConspectusCheckpoint) {
			for i := range p.Files {
				if p.Files[i].Path == "owned/readonly.txt" {
					data := []byte("overwritten readonly\n")
					p.Files[i].SHA256, p.Files[i].Size = sha256Hex(data), int64(len(data))
				}
			}
		})
		res5, err := VerifyConspectusCheckpoints(&fx.pre, &modNestedRead, p5)
		check(t, err != nil && res5.Dissent && slices.ContainsFunc(res5.Violations, func(s string) bool { return strings.Contains(s, "read_path_mutated: modified owned/readonly.txt") }), "nested read_path modify: %+v", res5)

		// Top-level read_paths file deleted (docs/spec.md).
		delRead, p6 := resignPost(func(p *ConspectusCheckpoint) {
			p.Files = slices.DeleteFunc(p.Files, func(f ConspectusFileEntry) bool { return f.Path == "docs/spec.md" })
		})
		res6, err := VerifyConspectusCheckpoints(&fx.pre, &delRead, p6)
		check(t, err != nil && res6.Dissent && slices.ContainsFunc(res6.Violations, func(s string) bool { return strings.Contains(s, "read_path_mutated: deleted docs/spec.md") }), "read_path delete: %+v", res6)

		// Omitted owned_paths without grant fails closed.
		nilOwnedParams := fx.baseParams()
		nilOwnedParams.Grant = nil
		nilOwnedParams.OwnedPaths = nil
		_, err = VerifyConspectusCheckpoints(&fx.pre, &fx.post, nilOwnedParams)
		check(t, err != nil && strings.Contains(err.Error(), "owned_paths is required"), "nil owned_paths err=%v", err)
	})

	// 6. Path traversal, symlink entries, non-regular modes, and invalid spans.
	t.Run("path_traversal_symlinks_and_spans", func(t *testing.T) {
		for _, badPath := range []string{"", ".", "..", "../etc/passwd", "owned/../go.mod", "/abs/path", "./owned/a.go", "owned//a.go", `owned\a.go`, "C:owned/a.go", "owned/a\x00.go", "owned/\u202ea.go"} {
			c := fx.post
			c.Files = []ConspectusFileEntry{{Path: badPath, SHA256: sha256Hex([]byte("x")), Size: 1}}
			check(t, c.Sign(fx.priv) != nil, "accepted unsafe checkpoint path %q", badPath)
			badGrant := fx.grant
			badGrant.OwnedPaths = []string{badPath}
			_, gerr := ConspectusGrantDigest(badGrant)
			check(t, gerr != nil, "accepted unsafe grant path %q", badPath)
		}

		// Symlink entry flag and symlink/FIFO mode bits fail closed even at Sign and Verify.
		symFlag := fx.post
		symFlag.Files = []ConspectusFileEntry{{Path: "owned/link", SHA256: sha256Hex([]byte("x")), Size: 1, IsSymlink: true}}
		check(t, symFlag.Sign(fx.priv) != nil, "accepted IsSymlink=true")

		symMode := fx.post
		symMode.Files = []ConspectusFileEntry{{Path: "owned/link", SHA256: sha256Hex([]byte("x")), Size: 1, Mode: uint32(os.ModeSymlink | 0o777)}}
		check(t, symMode.Sign(fx.priv) != nil, "accepted ModeSymlink")

		fifoMode := fx.post
		fifoMode.Files = []ConspectusFileEntry{{Path: "owned/pipe", SHA256: conspectusEmptySHA256, Size: 0, Mode: uint32(os.ModeNamedPipe | 0o600)}}
		check(t, fifoMode.Sign(fx.priv) != nil, "accepted ModeNamedPipe")

		// Non-empty changed_spans on unchanged file fails closed.
		spuriousSpans, pSpur := resignPost(func(p *ConspectusCheckpoint) {
			for i := range p.Files {
				if p.Files[i].Path == "go.mod" {
					p.Files[i].ChangedSpans = []ConspectusByteRange{{Offset: 0, Length: 2}}
				}
			}
		})
		_, err := VerifyConspectusCheckpoints(&fx.pre, &spuriousSpans, pSpur)
		check(t, err != nil && strings.Contains(err.Error(), "non-empty changed_spans on unchanged file"), "spurious spans err=%v", err)

		// Out-of-bounds changed_span on modified file fails closed.
		oobSpans, pOOB := resignPost(func(p *ConspectusCheckpoint) {
			for i := range p.Files {
				if p.Files[i].Path == "owned/app.go" {
					p.Files[i].ChangedSpans = []ConspectusByteRange{{Offset: 0, Length: p.Files[i].Size + 50}}
				}
			}
		})
		_, err = VerifyConspectusCheckpoints(&fx.pre, &oobSpans, pOOB)
		check(t, err != nil && strings.Contains(err.Error(), "exceeds file bound"), "oob spans err=%v", err)

		// Overlapping spans fail closed.
		ovl := fx.post
		ovl.Files = []ConspectusFileEntry{{
			Path: "owned/app.go", SHA256: sha256Hex([]byte("abcdef")), Size: 6,
			ChangedSpans: []ConspectusByteRange{{Offset: 0, Length: 4}, {Offset: 2, Length: 3}},
		}}
		check(t, ovl.Sign(fx.priv) != nil, "accepted overlapping spans")

		// Zero-size file with non-empty hash fails closed.
		badZero := fx.post
		badZero.Files = []ConspectusFileEntry{{Path: "owned/z", SHA256: sha256Hex([]byte("not-empty")), Size: 0}}
		check(t, badZero.Sign(fx.priv) != nil, "accepted zero-size non-empty hash")
	})

	// 7. Live workspace symlink/escape & post-checkpoint disk drift rejection (os.OpenRoot+O_NOFOLLOW+SameFile).
	t.Run("live_workspace_symlink_and_disk_hardening", func(t *testing.T) {
		outside := filepath.Join(t.TempDir(), "secret.txt")
		check(t, os.WriteFile(outside, []byte("secret"), 0o600) == nil, "write outside")

		// External symlink rejected by CaptureWorkspaceFiles.
		wsExt := t.TempDir()
		writeWorkspaceTestFile(t, wsExt, "owned/ok.txt", "ok")
		check(t, os.Symlink(outside, filepath.Join(wsExt, "owned", "escape.txt")) == nil, "symlink ext")
		_, _, err := CaptureWorkspaceFiles(wsExt, nil, nil)
		check(t, err != nil && strings.Contains(err.Error(), "symlink rejected"), "external symlink capture err=%v", err)

		// Internal relative symlink aliasing a read_path rejected by CaptureWorkspaceFiles (both walk and explicit target).
		wsInt := t.TempDir()
		writeWorkspaceTestFile(t, wsInt, "docs/spec.md", "secret spec")
		check(t, os.MkdirAll(filepath.Join(wsInt, "owned"), 0o700) == nil, "mkdir owned")
		check(t, os.Symlink("../docs/spec.md", filepath.Join(wsInt, "owned", "alias.md")) == nil, "symlink int")
		_, _, err = CaptureWorkspaceFiles(wsInt, nil, nil)
		check(t, err != nil && strings.Contains(err.Error(), "symlink rejected"), "internal symlink walk err=%v", err)
		_, _, err = CaptureWorkspaceFiles(wsInt, []string{"owned/alias.md"}, nil)
		check(t, err != nil && strings.Contains(err.Error(), "symlink rejected"), "internal symlink targeted err=%v", err)

		// Symlink directory rejected.
		wsDirLink := t.TempDir()
		writeWorkspaceTestFile(t, wsDirLink, "docs/spec.md", "secret")
		check(t, os.Symlink("docs", filepath.Join(wsDirLink, "owned")) == nil, "dir symlink")
		_, _, err = CaptureWorkspaceFiles(wsDirLink, []string{"owned/spec.md"}, nil)
		check(t, err != nil && strings.Contains(err.Error(), "symlink"), "symlink dir err=%v", err)

		// Post-checkpoint disk drift rejected when VerifyWorkspaceDisk=true.
		fxDrift := makeConspectusFixture(t)
		writeWorkspaceTestFile(t, fxDrift.wsDir, "owned/app.go", "drifted after post checkpoint")
		pDrift := fxDrift.baseParams()
		pDrift.WorkspaceRoot, pDrift.VerifyWorkspaceDisk = fxDrift.wsDir, true
		_, err = VerifyConspectusCheckpoints(&fxDrift.pre, &fxDrift.post, pDrift)
		check(t, err != nil && strings.Contains(err.Error(), "drifted from signed post checkpoint"), "disk drift err=%v", err)

		// Symlink substituted on disk after post checkpoint rejected by VerifyWorkspaceDisk=true.
		fxSym := makeConspectusFixture(t)
		check(t, os.Remove(filepath.Join(fxSym.wsDir, "owned", "app.go")) == nil, "rm app.go")
		check(t, os.Symlink("../docs/spec.md", filepath.Join(fxSym.wsDir, "owned", "app.go")) == nil, "symlink swap")
		pSym := fxSym.baseParams()
		pSym.WorkspaceRoot, pSym.VerifyWorkspaceDisk = fxSym.wsDir, true
		_, err = VerifyConspectusCheckpoints(&fxSym.pre, &fxSym.post, pSym)
		check(t, err != nil && strings.Contains(err.Error(), "symlink rejected"), "disk symlink swap err=%v", err)

		// Deleted file still present on disk rejected by VerifyWorkspaceDisk=true.
		fxResurrect := makeConspectusFixture(t)
		writeWorkspaceTestFile(t, fxResurrect.wsDir, "owned/obsolete.txt", "came back")
		pResurrect := fxResurrect.baseParams()
		pResurrect.WorkspaceRoot, pResurrect.VerifyWorkspaceDisk = fxResurrect.wsDir, true
		_, err = VerifyConspectusCheckpoints(&fxResurrect.pre, &fxResurrect.post, pResurrect)
		check(t, err != nil && strings.Contains(err.Error(), "still exists on disk"), "resurrected file err=%v", err)
	})

	// 8. Strict JSON & envelope fail-closed checks.
	t.Run("strict_json_and_envelope", func(t *testing.T) {
		submitTrue := true
		owned := slices.Clone(fx.grant.OwnedPaths)
		preJSON := string(mustJSON(t, fx.pre))
		postJSON := string(mustJSON(t, fx.post))
		for name, rawPayload := range map[string]json.RawMessage{
			"empty_object":       json.RawMessage(`{}`),
			"malformed":          json.RawMessage(`{"action":`),
			"unknown_action":     json.RawMessage(`{"action":"bogus"}`),
			"unknown_key":        json.RawMessage(`{"action":"inspect","bogus":1}`),
			"duplicate_key":      json.RawMessage(`{"action":"verify","action":"inspect"}`),
			"uppercase_key":      json.RawMessage(`{"Action":"verify"}`),
			"trailing_json":      json.RawMessage(`{"action":"verify"} {}`),
			"invalid_utf8":       json.RawMessage(append([]byte{0xff, 0xfe}, []byte(`{"action":"verify"}`)...)),
			"excess_nesting":     json.RawMessage(strings.Repeat(`{"a":`, 66) + `1` + strings.Repeat(`}`, 66)),
			"action_and_checks":  json.RawMessage(`{"action":"verify","checks":[{"kind":"artifact_check","inline_content":"ok"}]}`),
			"inspect_w_review":   mustJSON(t, ConspectusWitnessPayload{Action: "inspect", SubmitReview: &submitTrue, ObserverPubKey: fx.pubHex, ExpectedHistoryHead: fx.post.HistoryHead, ExpectedLeaseGeneration: 1, ExpectedGrantDigest: fx.grantDigest, OwnedPaths: &owned, PreCheckpoint: json.RawMessage(preJSON), PostCheckpoint: json.RawMessage(postJSON)}),
			"missing_report_pin": mustJSON(t, ConspectusWitnessPayload{Action: "verify", SubmitReview: &submitTrue, TaskName: "t1", ObserverPubKey: fx.pubHex, ExpectedHistoryHead: fx.post.HistoryHead, ExpectedLeaseGeneration: 1, ExpectedGrantDigest: fx.grantDigest, OwnedPaths: &owned, Bundle: json.RawMessage(fx.bundleBytes)}),
			"ambiguous_sources":  mustJSON(t, ConspectusWitnessPayload{Action: "verify", ObserverPubKey: fx.pubHex, ExpectedHistoryHead: fx.post.HistoryHead, ExpectedLeaseGeneration: 1, ExpectedGrantDigest: fx.grantDigest, OwnedPaths: &owned, Bundle: json.RawMessage(fx.bundleBytes), PreCheckpoint: json.RawMessage(preJSON), PostCheckpoint: json.RawMessage(postJSON)}),
			"missing_post":       mustJSON(t, ConspectusWitnessPayload{Action: "verify", ObserverPubKey: fx.pubHex, ExpectedHistoryHead: fx.post.HistoryHead, ExpectedLeaseGeneration: 1, ExpectedGrantDigest: fx.grantDigest, OwnedPaths: &owned, PreCheckpoint: json.RawMessage(preJSON)}),
			"missing_pre":        mustJSON(t, ConspectusWitnessPayload{Action: "verify", ObserverPubKey: fx.pubHex, ExpectedHistoryHead: fx.post.HistoryHead, ExpectedLeaseGeneration: 1, ExpectedGrantDigest: fx.grantDigest, OwnedPaths: &owned, PostCheckpoint: json.RawMessage(postJSON)}),
			"null_in_bundle":     mustJSON(t, ConspectusWitnessPayload{Action: "verify", ObserverPubKey: fx.pubHex, ExpectedHistoryHead: fx.post.HistoryHead, ExpectedLeaseGeneration: 1, ExpectedGrantDigest: fx.grantDigest, OwnedPaths: &owned, BundleBase64: base64.StdEncoding.EncodeToString([]byte(`{"schema":"conspectus/bundle/v1","pre":null,"post":` + postJSON + `}`))}),
			"bundle_sha_bad":     mustJSON(t, ConspectusWitnessPayload{Action: "verify", ObserverPubKey: fx.pubHex, ExpectedHistoryHead: fx.post.HistoryHead, ExpectedLeaseGeneration: 1, ExpectedGrantDigest: fx.grantDigest, OwnedPaths: &owned, Bundle: json.RawMessage(fx.bundleBytes), ExpectedBundleSHA256: strings.Repeat("0", 64)}),
		} {
			t.Run(name, func(t *testing.T) {
				_, err := eng.HandleTurn(context.Background(), &mockSidecarClient{}, exthelper.ExecAuthEnvelope{SwarmID: fx.grant.SwarmID}, exthelper.TurnRequest{
					SwarmID: fx.grant.SwarmID, TaskName: fx.grant.TaskName, Payload: rawPayload,
				})
				check(t, err != nil, "envelope case %s unexpectedly succeeded", name)
			})
		}
	})
}

func TestConspectus_WitnessReviewFlowAndInterruption(t *testing.T) {
	fx := makeConspectusFixture(t)
	eng := NewConspectusWitnessEngine()
	const reportHash = "report-hash-conspectus-gen1"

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

	// Build an out-of-scope mutation bundle signed by the real observer.
	oosPost := fx.post
	oosPost.Files = slices.Clone(fx.post.Files)
	for i := range oosPost.Files {
		if oosPost.Files[i].Path == "go.mod" {
			data := []byte("module mutated\n")
			oosPost.Files[i].SHA256, oosPost.Files[i].Size = sha256Hex(data), int64(len(data))
		}
	}
	check(t, oosPost.Sign(fx.priv) == nil, "sign oosPost")
	oosBundle := must[[]byte](t)(json.Marshal(ConspectusBundle{Schema: ConspectusBundleSchema, Pre: fx.pre, Post: oosPost}))

	// 1. MCP bundle verify flow: approve valid, dissent out-of-scope, dissent stale head, dissent truncated artifact, dissent bad digest.
	for _, tc := range []struct {
		name           string
		bundle         []byte
		expectedHead   string
		artifactDigest string
		truncated      bool
		wantAction     string
		wantDissent    bool
	}{
		{"valid_approve", fx.bundleBytes, fx.post.HistoryHead, "", false, "approve", false},
		{"out_of_scope_dissent", oosBundle, oosPost.HistoryHead, "", false, "dissent", true},
		{"stale_head_dissent", fx.bundleBytes, fx.pre.HistoryHead, "", false, "dissent", true},
		{"truncated_artifact_dissent", fx.bundleBytes, fx.post.HistoryHead, "", true, "dissent", true},
		{"bad_digest_artifact_dissent", fx.bundleBytes, fx.post.HistoryHead, strings.Repeat("a", 64), false, "dissent", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli := &mockSidecarClient{
				mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
					switch tool {
					case "nex_artifact_read":
						check(t, args["slot"] == ConspectusEvidenceSlot, "slot = %v", args["slot"])
						return makeArtifactResp(tc.bundle, tc.artifactDigest, tc.truncated), nil
					case "nex_witness_review":
						check(t, args["swarm_id"] == fx.grant.SwarmID && args["task_name"] == fx.grant.TaskName, "review target = %+v", args)
						check(t, args["expected_report_hash"] == reportHash, "expected_report_hash = %v", args["expected_report_hash"])
						check(t, args["dissent"] == tc.wantDissent, "dissent = %v want %v", args["dissent"], tc.wantDissent)
						check(t, args["park"] == true, "park flag not forwarded")
						return &exthelper.MCPCallResult{}, nil
					default:
						t.Fatalf("unexpected tool %q", tool)
						return nil, nil
					}
				},
			}
			resp := mustTurn(t, eng, cli, exthelper.ExecAuthEnvelope{SwarmID: fx.grant.SwarmID}, exthelper.TurnRequest{
				TaskName: fx.grant.TaskName, Park: true,
				Payload: mustJSON(t, ConspectusWitnessPayload{
					Action:                  "verify",
					ExpectedReportHash:      reportHash,
					ObserverPubKey:          fx.pubHex,
					ExpectedHistoryHead:     tc.expectedHead,
					ExpectedLeaseGeneration: fx.grant.LeaseGeneration,
					ExpectedGrantDigest:     fx.grantDigest,
					Grant:                   &fx.grant,
				}),
			})
			res := resp.Data.(ConspectusVerifyResult)
			check(t, resp.Action == tc.wantAction && resp.MCPCalls == 2 && res.ReviewSubmitted && res.Dissent == tc.wantDissent, "%s: resp=%+v res=%+v", tc.name, resp, res)
		})
	}

	// 2. Dual-slot MCP read (pre_slot + post_slot) approves cleanly and dissents if post_slot is missing.
	t.Run("dual_slot_mcp_read", func(t *testing.T) {
		preRaw := mustJSON(t, fx.pre)
		postRaw := mustJSON(t, fx.post)
		for _, missingPost := range []bool{false, true} {
			cli := &mockSidecarClient{
				mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
					switch tool {
					case "nex_artifact_read":
						switch args["slot"] {
						case "pre_ckpt":
							return makeArtifactResp(preRaw, "", false), nil
						case "post_ckpt":
							if missingPost {
								return nil, errors.New("slot not found")
							}
							return makeArtifactResp(postRaw, "", false), nil
						}
						t.Fatalf("unexpected slot %v", args["slot"])
						return nil, nil
					case "nex_witness_review":
						check(t, args["expected_report_hash"] == reportHash && args["dissent"] == missingPost, "review args = %+v", args)
						return &exthelper.MCPCallResult{}, nil
					default:
						t.Fatalf("unexpected tool %q", tool)
						return nil, nil
					}
				},
			}
			resp := mustTurn(t, eng, cli, exthelper.ExecAuthEnvelope{SwarmID: fx.grant.SwarmID}, exthelper.TurnRequest{
				TaskName: fx.grant.TaskName,
				Payload: mustJSON(t, ConspectusWitnessPayload{
					Action:                  "verify",
					ExpectedReportHash:      reportHash,
					ObserverPubKey:          fx.pubHex,
					ExpectedHistoryHead:     fx.post.HistoryHead,
					ExpectedLeaseGeneration: 1,
					ExpectedGrantDigest:     fx.grantDigest,
					Grant:                   &fx.grant,
					PreSlot:                 "pre_ckpt",
					PostSlot:                "post_ckpt",
				}),
			})
			res := resp.Data.(ConspectusVerifyResult)
			check(t, res.ReviewSubmitted && res.Dissent == missingPost && resp.MCPCalls == 3, "missingPost=%v resp=%+v", missingPost, resp)
		}
	})

	// 3. Interruption on each side of the nex_witness_review visibility boundary + consistent retry recovery.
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
				return makeArtifactResp(fx.bundleBytes, "", false), nil
			},
		}
		resp, err := eng.HandleTurn(cancelledCtx, preCancelCli, exthelper.ExecAuthEnvelope{SwarmID: fx.grant.SwarmID}, exthelper.TurnRequest{
			TaskName: fx.grant.TaskName,
			Payload: mustJSON(t, ConspectusWitnessPayload{
				Action: "verify", ExpectedReportHash: reportHash,
				ObserverPubKey: fx.pubHex, ExpectedHistoryHead: fx.post.HistoryHead,
				ExpectedLeaseGeneration: 1, ExpectedGrantDigest: fx.grantDigest,
				Grant: &fx.grant, Bundle: json.RawMessage(fx.bundleBytes),
			}),
		})
		check(t, errors.Is(err, context.Canceled) && resp.Action == "review_failed" && reviewCalls == 0, "pre-cancel: resp=%+v err=%v", resp, err)
		check(t, !resp.Data.(ConspectusVerifyResult).ReviewSubmitted, "pre-cancel must leave ReviewSubmitted=false")

		// Failure during nex_witness_review RPC leaves ReviewSubmitted=false; retry commits identically.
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
		turnReq := exthelper.TurnRequest{
			TaskName: fx.grant.TaskName,
			Payload: mustJSON(t, ConspectusWitnessPayload{
				Action: "verify", ExpectedReportHash: reportHash,
				ObserverPubKey: fx.pubHex, ExpectedHistoryHead: fx.post.HistoryHead,
				ExpectedLeaseGeneration: 1, ExpectedGrantDigest: fx.grantDigest,
				Grant: &fx.grant, Bundle: json.RawMessage(fx.bundleBytes),
			}),
		}
		failResp, err := eng.HandleTurn(context.Background(), flakyCli, exthelper.ExecAuthEnvelope{SwarmID: fx.grant.SwarmID}, turnReq)
		check(t, err != nil && failResp.Action == "review_failed" && !failResp.Data.(ConspectusVerifyResult).ReviewSubmitted, "first attempt: resp=%+v err=%v", failResp, err)

		okResp := mustTurn(t, eng, flakyCli, exthelper.ExecAuthEnvelope{SwarmID: fx.grant.SwarmID}, turnReq)
		okRes := okResp.Data.(ConspectusVerifyResult)
		check(t, okResp.Action == "approve" && okRes.ReviewSubmitted && okRes.HistoryHead == fx.post.HistoryHead, "retry: resp=%+v", okResp)
		check(t, len(assessments) == 2 && assessments[0] == assessments[1], "retry assessment drifted: %q vs %q", assessments[0], assessments[1])
	})

	// 4. Managed artifact_check contract (extcheck/cli.go & deliverExecutableReview) + narrow capability checks.
	t.Run("managed_artifact_checks_and_narrow_capabilities", func(t *testing.T) {
		submitFalse := false
		probeResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: json.RawMessage(`{"checks":[{"kind":"artifact_check","inline_content":"ok","must_contain":["ok"]}],"submit_review":false}`),
		})
		check(t, probeResp.Action == "approve" && probeResp.Data.(GateWitnessResult).Passed, "extcheck probe failed: %+v", probeResp)

		narrowResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, ConspectusWitnessPayload{
				SubmitReview: &submitFalse,
				Checks: []GateCheckSpec{
					{Name: "cmd", Kind: "command", Argv: []string{"echo", "nope"}},
					{Name: "file", Kind: "file_exists", Path: "go.mod"},
					{Name: "json", Kind: "json_valid", InlineContent: `{"ok":true}`},
					{Name: "art_path", Kind: "artifact_check", Path: "go.mod"},
				},
			}),
		})
		narrowRes := narrowResp.Data.(GateWitnessResult)
		check(t, narrowResp.Action == "dissent" && !narrowRes.Passed && narrowRes.ChecksFailed == 4, "narrow capabilities not enforced: %+v", narrowRes)

		const sample = "managed-conspectus-artifact"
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
				Payload: mustJSON(t, ConspectusWitnessPayload{
					ExpectedReportHash: reportHash,
					Checks:             []GateCheckSpec{{Name: "digest", Kind: "artifact_check", Slot: "output", ExpectedSHA256: wantDigest}},
				}),
			})
			gr := r.Data.(GateWitnessResult)
			check(t, gr.ReviewSubmitted && gr.Dissent == mismatch, "managed check mismatch=%v: %+v", mismatch, gr)
		}
	})
}

func TestConspectusCLI_FlagsOneshotAndNDJSON(t *testing.T) {
	fx := makeConspectusFixture(t)
	eng := NewConspectusWitnessEngine()

	var out, errBuf bytes.Buffer
	code := exthelper.RunCLI("nectere-conspectus-witness", eng, []string{"--version"}, strings.NewReader(""), &out, &errBuf)
	check(t, code == 0 && strings.HasPrefix(out.String(), "nectere-conspectus-witness ") && len(strings.Fields(out.String())) == 2, "--version: code=%d out=%q", code, out.String())

	out.Reset()
	errBuf.Reset()
	code = exthelper.RunCLI("nectere-conspectus-witness", eng, []string{"--unsupported-nectere-flag"}, strings.NewReader(""), &out, &errBuf)
	check(t, code == 2, "unknown flag exit = %d want 2", code)

	// --oneshot malformed JSON -> exit 1 with ok=false, zero_llm_tokens=true.
	out.Reset()
	errBuf.Reset()
	code = exthelper.RunCLI("nectere-conspectus-witness", eng, []string{"--oneshot"}, strings.NewReader("{"), &out, &errBuf)
	check(t, code == 1, "--oneshot bad frame exit = %d want 1", code)
	var badMsg exthelper.OutgoingMessage
	check(t, json.Unmarshal(out.Bytes(), &badMsg) == nil && !badMsg.OK && badMsg.ZeroLLMTokens && badMsg.Agent == "conspectus-checkpoint-witness", "bad frame reply: %+v", badMsg)

	// --oneshot stale head -> exit 1.
	out.Reset()
	errBuf.Reset()
	staleTurn := must[[]byte](t)(json.Marshal(exthelper.IncomingMessage{
		ID: "stale", Type: "turn",
		Payload: mustJSON(t, ConspectusWitnessPayload{
			Action: "verify", ObserverPubKey: fx.pubHex, ExpectedHistoryHead: fx.pre.HistoryHead,
			ExpectedLeaseGeneration: 1, ExpectedGrantDigest: fx.grantDigest, Grant: &fx.grant, Bundle: json.RawMessage(fx.bundleBytes),
		}),
	}))
	code = exthelper.RunCLI("nectere-conspectus-witness", eng, []string{"--oneshot"}, bytes.NewReader(staleTurn), &out, &errBuf)
	check(t, code == 1, "--oneshot stale head exit = %d want 1", code)

	// --oneshot valid verify -> exit 0.
	out.Reset()
	errBuf.Reset()
	goodTurn := must[[]byte](t)(json.Marshal(exthelper.IncomingMessage{
		ID: "v1", Type: "turn",
		Payload: mustJSON(t, ConspectusWitnessPayload{
			Action: "verify", ObserverPubKey: fx.pubHex, ExpectedHistoryHead: fx.post.HistoryHead,
			ExpectedLeaseGeneration: 1, ExpectedGrantDigest: fx.grantDigest, Grant: &fx.grant, Bundle: json.RawMessage(fx.bundleBytes),
		}),
	}))
	code = exthelper.RunCLI("nectere-conspectus-witness", eng, []string{"--oneshot"}, bytes.NewReader(goodTurn), &out, &errBuf)
	check(t, code == 0, "--oneshot valid exit = %d out=%s err=%s", code, out.String(), errBuf.String())
	var okEnv struct {
		OK            bool                   `json:"ok"`
		Agent         string                 `json:"agent"`
		ZeroLLMTokens bool                   `json:"zero_llm_tokens"`
		Data          ConspectusVerifyResult `json:"data"`
	}
	check(t, json.Unmarshal(out.Bytes(), &okEnv) == nil && okEnv.OK && okEnv.ZeroLLMTokens && okEnv.Agent == "conspectus-checkpoint-witness", "oneshot env: %+v", okEnv)
	check(t, okEnv.Data.Passed && okEnv.Data.HistoryHead == fx.post.HistoryHead && len(okEnv.Data.Diffs) == 3, "oneshot data: %+v", okEnv.Data)

	// Compile and run the consolidated cmd/nectere-speculum-witness binary handling
	// Conspectus checkpoint verification (verify_checkpoint / inspect_checkpoint) over NDJSON stdio.
	binPath := filepath.Join(t.TempDir(), "nectere-speculum-witness")
	buildCmd := exec.Command("go", "build", "-o", binPath, "../cmd/nectere-speculum-witness")
	if bOut, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/nectere-speculum-witness: %v\n%s", err, bOut)
	}

	var stream bytes.Buffer
	stream.WriteString("{\n")
	enc := json.NewEncoder(&stream)
	for _, msg := range []exthelper.IncomingMessage{
		{ID: "p1", Type: "ping"},
		{ID: "u1", Type: "unknown"},
		{ID: "a1", Type: "turn", Payload: json.RawMessage(`{"checks":[{"kind":"artifact_check","inline_content":"ok","must_contain":["ok"]}],"submit_review":false}`)},
		{ID: "i1", Type: "turn", Payload: mustJSON(t, ConspectusWitnessPayload{
			Action: "inspect_checkpoint", ObserverPubKey: fx.pubHex, ExpectedHistoryHead: fx.post.HistoryHead,
			ExpectedLeaseGeneration: 1, ExpectedGrantDigest: fx.grantDigest, Grant: &fx.grant, Bundle: json.RawMessage(fx.bundleBytes),
		})},
		{ID: "v1", Type: "turn", Payload: mustJSON(t, ConspectusWitnessPayload{
			Action: "verify_checkpoint", ObserverPubKey: fx.pubHex, ExpectedHistoryHead: fx.post.HistoryHead,
			ExpectedLeaseGeneration: 1, ExpectedGrantDigest: fx.grantDigest, Grant: &fx.grant, Bundle: json.RawMessage(fx.bundleBytes),
		})},
		{ID: "s1", Type: "shutdown"},
	} {
		check(t, enc.Encode(msg) == nil, "encode stream msg")
	}
	runCmd := exec.Command(binPath)
	runCmd.Stdin = &stream
	stdout, err := runCmd.Output()
	check(t, err == nil, "run nectere-speculum-witness checkpoint NDJSON: %v", err)

	scan := bufio.NewScanner(bytes.NewReader(stdout))
	wantFrames := []struct {
		id, typ string
		ok      bool
	}{
		{"", "error", false},
		{"p1", "pong", true},
		{"u1", "error", false},
		{"a1", "turn_result", true},
		{"i1", "turn_result", true},
		{"v1", "turn_result", true},
		{"s1", "shutdown_ack", true},
	}
	for i, w := range wantFrames {
		check(t, scan.Scan(), "missing stdout frame %d", i)
		var got exthelper.OutgoingMessage
		check(t, json.Unmarshal(scan.Bytes(), &got) == nil, "parse frame %d", i)
		check(t, got.ID == w.id && got.Type == w.typ && got.OK == w.ok && got.ZeroLLMTokens && got.Agent == "speculum-repro-witness", "frame %d: got=%+v want=%+v", i, got, w)
		if w.typ == "pong" {
			check(t, got.ProtocolVersion == exthelper.ProtocolVersion, "pong protocol version = %d", got.ProtocolVersion)
		}
	}
	check(t, !scan.Scan() && scan.Err() == nil, "unexpected trailing NDJSON output")

	// Also verify SpeculumWitnessEngine directly handles verify_checkpoint + inspect_checkpoint fail-closed guards.
	specEng := NewSpeculumWitnessEngine()
	check(t, slices.Contains(specEng.Capabilities(), "verify_checkpoint") && slices.Contains(specEng.Capabilities(), "inspect_checkpoint"), "speculum caps = %v", specEng.Capabilities())
	submitTrue := true
	_, err = specEng.HandleTurn(context.Background(), &mockSidecarClient{}, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		TaskName: fx.grant.TaskName,
		Payload: mustJSON(t, ConspectusWitnessPayload{
			Action: "inspect_checkpoint", SubmitReview: &submitTrue,
			ObserverPubKey: fx.pubHex, ExpectedHistoryHead: fx.post.HistoryHead,
			ExpectedLeaseGeneration: 1, ExpectedGrantDigest: fx.grantDigest, Grant: &fx.grant, Bundle: json.RawMessage(fx.bundleBytes),
		}),
	})
	check(t, err != nil, "inspect_checkpoint with submit_review=true must fail closed")
}
