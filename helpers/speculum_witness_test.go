package helpers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nectere/sdk/exthelper"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/tessera"
	"github.com/WillBeebe/speculum/witness"
)

type speculumFixture struct {
	wsDir           string
	now             time.Time
	ownerID         nex.Identity
	witnessID       nex.Identity
	thirdID         nex.Identity
	ownerPub        nex.Public
	witnessPub      nex.Public
	thirdPub        nex.Public
	pair            tessera.Pair
	pairWire        []byte
	pairPin         string
	sourceSHA       string
	recipe          FormaRecipe
	recipeWire      []byte
	recipeDigest    string
	request         nex.SignedPacket
	job             *witness.Job
	ownerFile       string
	witnessFile     string
	ownerAtt        speculum.AttestationEnvelope
	witnessAtt      speculum.AttestationEnvelope
	divergentFile   string
	divergentAtt    speculum.AttestationEnvelope
	evidenceJSON    []byte
	unavailEvJSON   []byte
	divergentEvJSON []byte
}

func makeSpeculumFixture(t *testing.T) speculumFixture {
	t.Helper()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ownerID := must[nex.Identity](t)(nex.NewIdentity())
	witnessID := must[nex.Identity](t)(nex.NewIdentity())
	thirdID := must[nex.Identity](t)(nex.NewIdentity())
	ownerPub := must[nex.Public](t)(ownerID.Public())
	witnessPub := must[nex.Public](t)(witnessID.Public())
	thirdPub := must[nex.Public](t)(thirdID.Public())

	pair := must[tessera.Pair](t)(tessera.NewPair(ownerPub, ownerPub.ID(), witnessPub, witnessPub.ID()))
	pairWire, pairPin, err := pair.Marshal()
	check(t, err == nil, "pair.Marshal: %v", err)

	sourceBytes := []byte("package main\nfunc main() {}\n")
	sourceSHA := sha256Hex(sourceBytes)
	recipe := FormaRecipe{
		Schema:       SpeculumFormaRecipeSchema,
		SourceSHA256: sourceSHA,
		GoVersion:    "go1.26.0",
		GOOS:         "linux",
		GOARCH:       "amd64",
		GOAMD64:      "v1",
		CGOEnabled:   false,
		BuildFlags:   []string{"-trimpath", "-buildvcs=false", "-ldflags=-buildid="},
	}
	recipeWire, recipeDigest, err := recipe.Marshal()
	check(t, err == nil, "recipe.Marshal: %v", err)

	inputs := witness.Inputs{Source: sourceSHA, Recipe: recipeDigest}
	reqPkt := must[nex.SignedPacket](t)(witness.Issue(witness.Pair(pair), inputs, ownerID, now))
	job := must[*witness.Job](t)(witness.Open(witness.Pair(pair), inputs, reqPkt, now))

	wsDir := t.TempDir()
	ownerPath := filepath.Join(wsDir, "owner.bin")
	witnessPath := filepath.Join(wsDir, "witness.bin")
	divergentPath := filepath.Join(wsDir, "witness-divergent.bin")

	baseContent := []byte("deterministic-artifact-payload-v1")
	divContent := bytes.Clone(baseContent)
	divContent[13] ^= 0xff // first differing byte at offset 13

	check(t, os.WriteFile(ownerPath, baseContent, 0o600) == nil, "write owner.bin")
	check(t, os.WriteFile(witnessPath, baseContent, 0o600) == nil, "write witness.bin")
	check(t, os.WriteFile(divergentPath, divContent, 0o600) == nil, "write witness-divergent.bin")

	ownerAtt := must[speculum.AttestationEnvelope](t)(job.Respond(witness.Owner, ownerID, ownerPath, now.Add(time.Minute)))
	witnessAtt := must[speculum.AttestationEnvelope](t)(job.Respond(witness.Witness, witnessID, witnessPath, now.Add(2*time.Minute)))
	divergentAtt := must[speculum.AttestationEnvelope](t)(job.Respond(witness.Witness, witnessID, divergentPath, now.Add(2*time.Minute)))

	evJSON := must[[]byte](t)(json.Marshal(SpeculumReproductionEvidence{Owner: &ownerAtt, Witness: &witnessAtt}))
	unavailJSON := must[[]byte](t)(json.Marshal(SpeculumReproductionEvidence{Owner: &ownerAtt}))
	divEvJSON := must[[]byte](t)(json.Marshal(SpeculumReproductionEvidence{Owner: &ownerAtt, Witness: &divergentAtt}))

	return speculumFixture{
		wsDir:           wsDir,
		now:             now,
		ownerID:         ownerID,
		witnessID:       witnessID,
		thirdID:         thirdID,
		ownerPub:        ownerPub,
		witnessPub:      witnessPub,
		thirdPub:        thirdPub,
		pair:            pair,
		pairWire:        pairWire,
		pairPin:         pairPin,
		sourceSHA:       sourceSHA,
		recipe:          recipe,
		recipeWire:      recipeWire,
		recipeDigest:    recipeDigest,
		request:         reqPkt,
		job:             job,
		ownerFile:       "owner.bin",
		witnessFile:     "witness.bin",
		ownerAtt:        ownerAtt,
		witnessAtt:      witnessAtt,
		divergentFile:   "witness-divergent.bin",
		divergentAtt:    divergentAtt,
		evidenceJSON:    evJSON,
		unavailEvJSON:   unavailJSON,
		divergentEvJSON: divEvJSON,
	}
}

func TestSpeculumWitness_NoOSExecImport(t *testing.T) {
	// 1. Verify via `go list -deps` that cmd/nectere-speculum-witness has ZERO os/exec,
	//    ZERO speculum/forma, and ZERO legacy catena-kit imports anywhere in its
	//    transitive dependency graph, and DOES import speculum, tessera, and witness.
	cmd := exec.Command("go", "list", "-deps", "../cmd/nectere-speculum-witness")
	out, err := cmd.CombinedOutput()
	check(t, err == nil, "go list -deps failed: %v\n%s", err, out)

	deps := strings.Fields(string(out))
	check(t, !slices.Contains(deps, "os/exec"), "cmd/nectere-speculum-witness must NOT import os/exec (found in go list -deps)")
	check(t, !slices.Contains(deps, "github.com/WillBeebe/speculum/forma"), "cmd/nectere-speculum-witness must NOT import speculum/forma (which pulls in os/exec)")
	for _, dep := range deps {
		check(t, !strings.HasPrefix(dep, "github.com/WillBeebe/catena-kit/"), "cmd/nectere-speculum-witness must NOT import legacy catena-kit package %q", dep)
	}
	check(t, slices.Contains(deps, "github.com/WillBeebe/speculum"), "missing github.com/WillBeebe/speculum dep")
	check(t, slices.Contains(deps, "github.com/WillBeebe/speculum/tessera"), "missing github.com/WillBeebe/speculum/tessera dep")
	check(t, slices.Contains(deps, "github.com/WillBeebe/speculum/witness"), "missing github.com/WillBeebe/speculum/witness dep")

	// 2. AST-verify every production source file for speculum-repro-witness never imports os/exec or forma.
	fset := token.NewFileSet()
	checkFile := func(path string) {
		t.Helper()
		f, perr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		check(t, perr == nil, "parse %s: %v", path, perr)
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			check(t, p != "os/exec", "%s imports forbidden os/exec", path)
			check(t, p != "github.com/WillBeebe/speculum/forma", "%s imports forbidden speculum/forma", path)
			check(t, !strings.HasPrefix(p, "github.com/WillBeebe/catena-kit/"), "%s imports legacy catena-kit %q", path, p)
		}
	}
	checkFile("speculum_witness.go")
	checkFile("conspectus_witness.go")
	err = filepath.WalkDir("../cmd/nectere-speculum-witness", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
			checkFile(path)
		}
		return nil
	})
	check(t, err == nil, "walk cmd/nectere-speculum-witness: %v", err)
}

func TestSpeculumWitness_ReproducedAndSignedMismatch(t *testing.T) {
	fx := makeSpeculumFixture(t)
	evalNow := fx.now.Add(10 * time.Minute)
	eng := NewSpeculumWitnessEngineWithClock(func() time.Time { return evalNow })
	check(t, eng.Name() == "speculum-repro-witness", "engine name = %q", eng.Name())

	auth := exthelper.ExecAuthEnvelope{SwarmID: "swm-spec", WorkspaceRoot: fx.wsDir}

	// 1. validate_policy succeeds with pinned pair wire, owner/witness IDs, canonical Forma recipe, and Testis request.
	valResp := mustTurn(t, eng, nil, auth, exthelper.TurnRequest{
		Payload: mustJSON(t, SpeculumWitnessPayload{
			Action:         "validate_policy",
			PairWire:       string(fx.pairWire),
			PairSHA256:     fx.pairPin,
			OwnerID:        fx.ownerPub.ID(),
			WitnessID:      fx.witnessPub.ID(),
			SourceRevision: fx.sourceSHA,
			RecipeDigest:   fx.recipeDigest,
			FormaRecipe:    string(fx.recipeWire),
			Request:        &fx.request,
		}),
	})
	valRes := valResp.Data.(SpeculumVerifyResult)
	check(t, valResp.Action == "validate_policy" && valRes.Passed && !valRes.Dissent && valRes.Verdict == SpeculumVerdictPolicyValid, "validate_policy: %+v", valRes)
	check(t, valRes.PairSHA256 == fx.pairPin && valRes.RequestID == fx.job.ID() && valRes.RecipeDigest == fx.recipeDigest, "validate_policy pins: %+v", valRes)

	// 2. verify_reproduction on identical independent builds -> reproduced / approve.
	repResp := mustTurn(t, eng, nil, auth, exthelper.TurnRequest{
		Payload: mustJSON(t, SpeculumWitnessPayload{
			Action:              "verify_reproduction",
			PairWire:            string(fx.pairWire),
			PairSHA256:          fx.pairPin,
			OwnerID:             fx.ownerPub.ID(),
			WitnessID:           fx.witnessPub.ID(),
			SourceRevision:      fx.sourceSHA,
			RecipeDigest:        fx.recipeDigest,
			FormaRecipe:         string(fx.recipeWire),
			Request:             &fx.request,
			OwnerAttestation:    &fx.ownerAtt,
			WitnessAttestation:  &fx.witnessAtt,
			OwnerArtifactPath:   fx.ownerFile,
			WitnessArtifactPath: fx.witnessFile,
		}),
	})
	repRes := repResp.Data.(SpeculumVerifyResult)
	check(t, repResp.Action == "approve" && repRes.Passed && !repRes.Dissent, "reproduced: resp=%+v res=%+v", repResp, repRes)
	check(t, repRes.Verdict == string(speculum.VerdictReproduced) && repRes.Status == string(speculum.StatusOK), "verdict/status: %+v", repRes)
	check(t, repRes.DistinctSigners && repRes.SourceRevisionMatch && repRes.RecipeDigestMatch && repRes.ArtifactDigestMatch && repRes.FilesCompared, "flags: %+v", repRes)
	check(t, repRes.OwnerSHA256 == repRes.WitnessSHA256 && repRes.FirstDiffOffset == nil && repRes.RequestID == fx.job.ID(), "digests: %+v", repRes)

	// 3. Confined file paths for pair_path, forma_recipe_path, and attestation paths also verify cleanly.
	check(t, os.WriteFile(filepath.Join(fx.wsDir, "pair.json"), fx.pairWire, 0o600) == nil, "write pair.json")
	check(t, os.WriteFile(filepath.Join(fx.wsDir, "recipe.json"), fx.recipeWire, 0o600) == nil, "write recipe.json")
	check(t, os.WriteFile(filepath.Join(fx.wsDir, "owner.att.json"), mustJSON(t, fx.ownerAtt), 0o600) == nil, "write owner.att.json")
	check(t, os.WriteFile(filepath.Join(fx.wsDir, "witness.att.json"), mustJSON(t, fx.witnessAtt), 0o600) == nil, "write witness.att.json")
	fileResp := mustTurn(t, eng, nil, auth, exthelper.TurnRequest{
		Payload: mustJSON(t, SpeculumWitnessPayload{
			Action:                 "verify",
			PairPath:               "pair.json",
			PairSHA256:             fx.pairPin,
			FormaRecipePath:        "recipe.json",
			RecipeDigest:           fx.recipeDigest,
			Request:                &fx.request,
			OwnerAttestationPath:   "owner.att.json",
			WitnessAttestationPath: "witness.att.json",
			OwnerArtifactPath:      fx.ownerFile,
			WitnessArtifactPath:    fx.witnessFile,
		}),
	})
	check(t, fileResp.Action == "approve" && fileResp.Data.(SpeculumVerifyResult).Verdict == string(speculum.VerdictReproduced), "file-loaded verify: %+v", fileResp)

	// 4. signed_mismatch with exact first_diff_offset == 13 -> dissent.
	mmResp, mmErr := eng.HandleTurn(context.Background(), nil, auth, exthelper.TurnRequest{
		Payload: mustJSON(t, SpeculumWitnessPayload{
			Action:              "verify_reproduction",
			PairWire:            string(fx.pairWire),
			PairSHA256:          fx.pairPin,
			SourceRevision:      fx.sourceSHA,
			RecipeDigest:        fx.recipeDigest,
			Request:             &fx.request,
			Evidence:            json.RawMessage(fx.divergentEvJSON),
			OwnerArtifactPath:   fx.ownerFile,
			WitnessArtifactPath: fx.divergentFile,
		}),
	})
	check(t, mmErr != nil && mmResp.Action == "dissent", "signed_mismatch resp=%+v err=%v", mmResp, mmErr)
	mmRes := mmResp.Data.(SpeculumVerifyResult)
	check(t, mmRes.Verdict == string(speculum.VerdictSignedMismatch) && mmRes.Status == string(speculum.StatusAttention) && !mmRes.Passed && mmRes.Dissent, "signed_mismatch res=%+v", mmRes)
	check(t, mmRes.FirstDiffOffset != nil && *mmRes.FirstDiffOffset == 13, "first_diff_offset = %v want 13", mmRes.FirstDiffOffset)
	check(t, mmRes.SignedMismatch != nil && mmRes.SignedMismatch.FirstDiffOffset != nil && *mmRes.SignedMismatch.FirstDiffOffset == 13, "SignedMismatch = %+v", mmRes.SignedMismatch)
	check(t, strings.Contains(mmRes.Assessment, "first_diff_offset=13"), "assessment missing offset: %s", mmRes.Assessment)

	// 5. Large-file streaming mismatch across >64KiB chunk boundary (diff at offset 70000) + length-diff mismatch.
	t.Run("streaming_chunk_boundary_and_length_diff", func(t *testing.T) {
		bigA := bytes.Repeat([]byte("A"), 75000)
		bigB := bytes.Clone(bigA)
		bigB[70000] = 'B'
		pA, pB := filepath.Join(fx.wsDir, "big-a.bin"), filepath.Join(fx.wsDir, "big-b.bin")
		check(t, os.WriteFile(pA, bigA, 0o600) == nil && os.WriteFile(pB, bigB, 0o600) == nil, "write big files")
		attA := must[speculum.AttestationEnvelope](t)(fx.job.Respond(witness.Owner, fx.ownerID, pA, fx.now.Add(time.Minute)))
		attB := must[speculum.AttestationEnvelope](t)(fx.job.Respond(witness.Witness, fx.witnessID, pB, fx.now.Add(time.Minute)))
		resp, err := eng.HandleTurn(context.Background(), nil, auth, exthelper.TurnRequest{
			Payload: mustJSON(t, SpeculumWitnessPayload{
				Action: "verify", PairWire: string(fx.pairWire), PairSHA256: fx.pairPin,
				SourceRevision: fx.sourceSHA, RecipeDigest: fx.recipeDigest, Request: &fx.request,
				OwnerAttestation: &attA, WitnessAttestation: &attB,
				OwnerArtifactPath: "big-a.bin", WitnessArtifactPath: "big-b.bin",
			}),
		})
		res := resp.Data.(SpeculumVerifyResult)
		check(t, err != nil && res.Verdict == string(speculum.VerdictSignedMismatch) && res.FirstDiffOffset != nil && *res.FirstDiffOffset == 70000, "chunk boundary: res=%+v err=%v", res, err)

		// Length-only diff (prefix identical): diff at offset 6.
		sA, sB := filepath.Join(fx.wsDir, "short-a.bin"), filepath.Join(fx.wsDir, "short-b.bin")
		check(t, os.WriteFile(sA, []byte("prefix"), 0o600) == nil && os.WriteFile(sB, []byte("prefix-extra"), 0o600) == nil, "write prefix files")
		saA := must[speculum.AttestationEnvelope](t)(fx.job.Respond(witness.Owner, fx.ownerID, sA, fx.now.Add(time.Minute)))
		saB := must[speculum.AttestationEnvelope](t)(fx.job.Respond(witness.Witness, fx.witnessID, sB, fx.now.Add(time.Minute)))
		resp2, err2 := eng.HandleTurn(context.Background(), nil, auth, exthelper.TurnRequest{
			Payload: mustJSON(t, SpeculumWitnessPayload{
				Action: "verify", PairWire: string(fx.pairWire), PairSHA256: fx.pairPin,
				SourceRevision: fx.sourceSHA, RecipeDigest: fx.recipeDigest, Request: &fx.request,
				OwnerAttestation: &saA, WitnessAttestation: &saB,
				OwnerArtifactPath: "short-a.bin", WitnessArtifactPath: "short-b.bin",
			}),
		})
		res2 := resp2.Data.(SpeculumVerifyResult)
		check(t, err2 != nil && res2.Verdict == string(speculum.VerdictSignedMismatch) && res2.FirstDiffOffset != nil && *res2.FirstDiffOffset == 6, "length diff: res=%+v err=%v", res2, err2)
	})

	// 6. Direct Speculum mode (no Testis request, arbitrary git source revision + empty 0-byte artifact).
	t.Run("direct_speculum_mode_no_challenge", func(t *testing.T) {
		eA, eB := filepath.Join(fx.wsDir, "empty-a.bin"), filepath.Join(fx.wsDir, "empty-b.bin")
		check(t, os.WriteFile(eA, nil, 0o600) == nil && os.WriteFile(eB, nil, 0o600) == nil, "write empty artifacts")
		const gitRev = "git:0123456789abcdef"
		attA := must[speculum.AttestationEnvelope](t)(speculum.AttestFile(speculum.AttestOptions{
			Identity: fx.ownerID, ArtifactPath: eA, SourceRevision: gitRev, RecipeDigest: fx.recipeDigest, BuilderLabel: "builder-a", Now: fx.now,
		}))
		attB := must[speculum.AttestationEnvelope](t)(speculum.AttestFile(speculum.AttestOptions{
			Identity: fx.witnessID, ArtifactPath: eB, SourceRevision: gitRev, RecipeDigest: fx.recipeDigest, BuilderLabel: "builder-b", Now: fx.now,
		}))
		resp := mustTurn(t, eng, nil, auth, exthelper.TurnRequest{
			Payload: mustJSON(t, SpeculumWitnessPayload{
				Action: "compare", Pair: &fx.pair, PairSHA256: fx.pairPin,
				SourceRevision: gitRev, RecipeDigest: fx.recipeDigest,
				OwnerAttestation: &attA, WitnessAttestation: &attB,
				OwnerArtifactPath: "empty-a.bin", WitnessArtifactPath: "empty-b.bin",
			}),
		})
		res := resp.Data.(SpeculumVerifyResult)
		check(t, resp.Action == "approve" && res.Verdict == string(speculum.VerdictReproduced) && res.FilesCompared && res.OwnerSize == 0, "direct mode: %+v", res)
	})
}

func TestSpeculumWitness_FailClosedNegativeFixtures(t *testing.T) {
	fx := makeSpeculumFixture(t)
	evalNow := fx.now.Add(10 * time.Minute)
	eng := NewSpeculumWitnessEngineWithClock(func() time.Time { return evalNow })
	auth := exthelper.ExecAuthEnvelope{SwarmID: "swm-neg", WorkspaceRoot: fx.wsDir}

	assertDissent := func(t *testing.T, payload SpeculumWitnessPayload, wantVerdict, wantCode string) SpeculumVerifyResult {
		t.Helper()
		resp, err := eng.HandleTurn(context.Background(), nil, auth, exthelper.TurnRequest{Payload: mustJSON(t, payload)})
		check(t, err != nil && resp.Action == "dissent", "expected dissent: resp=%+v err=%v", resp, err)
		res := resp.Data.(SpeculumVerifyResult)
		check(t, !res.Passed && res.Dissent && res.Verdict == wantVerdict, "verdict=%q want %q res=%+v", res.Verdict, wantVerdict, res)
		if wantCode != "" {
			check(t, slices.Contains(res.ReasonCodes, wantCode), "reason_codes=%v missing %q (issues=%+v)", res.ReasonCodes, wantCode, res.Issues)
		}
		return res
	}

	base := func() SpeculumWitnessPayload {
		return SpeculumWitnessPayload{
			Action:              "verify_reproduction",
			PairWire:            string(fx.pairWire),
			PairSHA256:          fx.pairPin,
			OwnerID:             fx.ownerPub.ID(),
			WitnessID:           fx.witnessPub.ID(),
			SourceRevision:      fx.sourceSHA,
			RecipeDigest:        fx.recipeDigest,
			FormaRecipe:         string(fx.recipeWire),
			Request:             &fx.request,
			OwnerAttestation:    &fx.ownerAtt,
			WitnessAttestation:  &fx.witnessAtt,
			OwnerArtifactPath:   fx.ownerFile,
			WitnessArtifactPath: fx.witnessFile,
		}
	}

	// 1. same_signer: identical identity AND rotated X25519 with SAME Ed25519 signing key!
	t.Run("same_signer_identical_and_rotated_x25519", func(t *testing.T) {
		samePair := tessera.Pair{Schema: tessera.Schema, Owner: fx.ownerPub, Witness: fx.ownerPub}
		sameWire := append(must[[]byte](t)(json.Marshal(samePair)), '\n')
		samePin := sha256Hex(sameWire)

		p1 := base()
		p1.PairWire, p1.PairSHA256, p1.WitnessID, p1.Request = string(sameWire), samePin, fx.ownerPub.ID(), nil
		assertDissent(t, p1, string(speculum.VerdictUnverifiable), string(speculum.ReasonSameSigner))

		// Rotated X25519 encryption key with the exact same Ed25519 signing key -> distinct Public.ID()!
		rotatedWitness := nex.Public{Signing: slices.Clone(fx.ownerPub.Signing), Encryption: slices.Clone(fx.witnessPub.Encryption)}
		check(t, rotatedWitness.ID() != fx.ownerPub.ID(), "rotated X25519 must change Public.ID()")
		rotPair := tessera.Pair{Schema: tessera.Schema, Owner: fx.ownerPub, Witness: rotatedWitness}
		rotWire := append(must[[]byte](t)(json.Marshal(rotPair)), '\n')
		rotPin := sha256Hex(rotWire)

		// Via PairWire + matching SHA-256.
		p2 := base()
		p2.PairWire, p2.PairSHA256, p2.WitnessID, p2.Request = string(rotWire), rotPin, rotatedWitness.ID(), nil
		assertDissent(t, p2, string(speculum.VerdictUnverifiable), string(speculum.ReasonSameSigner))

		// Via inline Pair struct + matching SHA-256.
		p3 := base()
		p3.PairWire, p3.Pair, p3.PairSHA256, p3.WitnessID, p3.Request = "", &rotPair, rotPin, rotatedWitness.ID(), nil
		assertDissent(t, p3, string(speculum.VerdictUnverifiable), string(speculum.ReasonSameSigner))

		// Shared X25519 encryption key with distinct Ed25519 signing key must also fail closed.
		sharedEncWitness := nex.Public{Signing: slices.Clone(fx.witnessPub.Signing), Encryption: slices.Clone(fx.ownerPub.Encryption)}
		encPair := tessera.Pair{Schema: tessera.Schema, Owner: fx.ownerPub, Witness: sharedEncWitness}
		encWire := append(must[[]byte](t)(json.Marshal(encPair)), '\n')
		p4 := base()
		p4.PairWire, p4.PairSHA256, p4.WitnessID, p4.Request = string(encWire), sha256Hex(encWire), sharedEncWitness.ID(), nil
		assertDissent(t, p4, string(speculum.VerdictUnverifiable), string(speculum.ReasonInvalidKey))
	})

	// 2. Pair fingerprint mismatch, swapped roles, noncanonical wire, wrong owner_id/witness_id.
	t.Run("pair_pin_and_role_integrity", func(t *testing.T) {
		p := base()
		p.PairSHA256 = strings.Repeat("0", 64)
		assertDissent(t, p, string(speculum.VerdictUnverifiable), SpeculumReasonPairFingerprintMismatch)

		swapped := must[tessera.Pair](t)(tessera.NewPair(fx.witnessPub, fx.witnessPub.ID(), fx.ownerPub, fx.ownerPub.ID()))
		swappedWire, _, err := swapped.Marshal()
		check(t, err == nil, "marshal swapped: %v", err)
		p2 := base()
		p2.PairWire = string(swappedWire) // keep original pin!
		assertDissent(t, p2, string(speculum.VerdictUnverifiable), SpeculumReasonPairFingerprintMismatch)

		// Missing trailing LF in pair_wire (noncanonical).
		noLF := bytes.TrimSpace(fx.pairWire)
		p3 := base()
		p3.PairWire, p3.PairSHA256 = string(noLF), sha256Hex(noLF)
		assertDissent(t, p3, string(speculum.VerdictUnverifiable), string(speculum.ReasonInvalidJSON))

		// Wrong owner_id pin.
		p4 := base()
		p4.OwnerID = fx.thirdPub.ID()
		assertDissent(t, p4, string(speculum.VerdictUnverifiable), SpeculumReasonIdentityPinMismatch)

		// Wrong witness_id pin.
		p5 := base()
		p5.WitnessID = fx.thirdPub.ID()
		assertDissent(t, p5, string(speculum.VerdictUnverifiable), SpeculumReasonIdentityPinMismatch)
	})

	// 3. Wrong source revision, wrong recipe digest, and invalid Forma recipe.
	t.Run("wrong_revision_recipe_and_forma", func(t *testing.T) {
		p := base()
		p.SourceRevision = strings.Repeat("9", 64)
		p.FormaRecipe = ""
		p.Request = nil
		assertDissent(t, p, string(speculum.VerdictUnverifiable), string(speculum.ReasonExpectedSourceMismatch))

		p2 := base()
		p2.RecipeDigest = strings.Repeat("8", 64)
		p2.FormaRecipe = ""
		p2.Request = nil
		assertDissent(t, p2, string(speculum.VerdictUnverifiable), string(speculum.ReasonExpectedRecipeMismatch))

		// Forma recipe with cgo_enabled=true rejected.
		badCGO := fx.recipe
		badCGO.CGOEnabled = true
		badCGOWire := append(must[[]byte](t)(json.Marshal(badCGO)), '\n')
		p3 := base()
		p3.FormaRecipe, p3.RecipeDigest, p3.Request = string(badCGOWire), sha256Hex(badCGOWire), nil
		assertDissent(t, p3, string(speculum.VerdictUnverifiable), SpeculumReasonFormaRecipeInvalid)

		// Forma recipe without trailing LF (noncanonical) rejected.
		noLFRecipe := bytes.TrimSpace(fx.recipeWire)
		p4 := base()
		p4.FormaRecipe, p4.RecipeDigest = string(noLFRecipe), sha256Hex(noLFRecipe)
		assertDissent(t, p4, string(speculum.VerdictUnverifiable), SpeculumReasonFormaRecipeInvalid)

		// Forma recipe digest mismatch against pinned recipe_digest.
		p5 := base()
		p5.RecipeDigest = strings.Repeat("7", 64)
		assertDissent(t, p5, string(speculum.VerdictUnverifiable), string(speculum.ReasonExpectedRecipeMismatch))

		// Forma recipe source_sha256 disagrees with pinned source_revision.
		p6 := base()
		p6.SourceRevision = strings.Repeat("6", 64)
		assertDissent(t, p6, string(speculum.VerdictUnverifiable), string(speculum.ReasonExpectedSourceMismatch))
	})

	// 4. >24h expired challenge, exact 24h boundary, pre-issuance challenge, and replayed reply.
	t.Run("challenge_expiry_and_replay", func(t *testing.T) {
		// Exact 24h boundary (now == issued + 24h).
		p1 := base()
		p1.NowUTC = fx.now.Add(witness.Lifetime).Format(time.RFC3339Nano)
		assertDissent(t, p1, string(speculum.VerdictUnverifiable), SpeculumReasonChallengeExpired)

		// >24h expired (issued + 24h + 1s).
		p2 := base()
		p2.NowUTC = fx.now.Add(witness.Lifetime + time.Second).Format(time.RFC3339Nano)
		assertDissent(t, p2, string(speculum.VerdictUnverifiable), SpeculumReasonChallengeExpired)

		// Pre-issuance (now < issued).
		p3 := base()
		p3.NowUTC = fx.now.Add(-time.Second).Format(time.RFC3339Nano)
		assertDissent(t, p3, string(speculum.VerdictUnverifiable), SpeculumReasonChallengeExpired)

		// Replayed owner/witness replies against a fresh challenge nonce.
		freshReq := must[nex.SignedPacket](t)(witness.Issue(witness.Pair(fx.pair), witness.Inputs{Source: fx.sourceSHA, Recipe: fx.recipeDigest}, fx.ownerID, fx.now))
		p4 := base()
		p4.Request = &freshReq
		assertDissent(t, p4, string(speculum.VerdictUnverifiable), SpeculumReasonChallengeInvalid)

		// Tampered challenge packet signature.
		badReq := fx.request
		badReq.Signature = slices.Clone(fx.request.Signature)
		badReq.Signature[0] ^= 0x01
		p5 := base()
		p5.Request = &badReq
		assertDissent(t, p5, string(speculum.VerdictUnverifiable), SpeculumReasonChallengeInvalid)
	})

	// 5. Tampered attestation and invalid Ed25519 signatures.
	t.Run("tampered_attestation_and_bad_signature", func(t *testing.T) {
		// Mutated payload field without re-signing -> tampered_attestation.
		tamperedPayload := fx.witnessAtt
		tamperedPayload.Payload.ArtifactSHA256 = strings.Repeat("a", 64)
		p1 := base()
		p1.WitnessAttestation = &tamperedPayload
		assertDissent(t, p1, string(speculum.VerdictUnverifiable), string(speculum.ReasonTamperedAttestation))

		// Mutated signed proof payload bytes -> tampered_attestation.
		tamperedBytes := fx.witnessAtt
		tamperedBytes.Proof.PayloadBytes = bytes.Clone(fx.witnessAtt.Proof.PayloadBytes)
		tamperedBytes.Proof.PayloadBytes[2] ^= 0x01
		p2 := base()
		p2.WitnessAttestation = &tamperedBytes
		assertDissent(t, p2, string(speculum.VerdictUnverifiable), string(speculum.ReasonTamperedAttestation))

		// Flipped Ed25519 signature bit -> signature_invalid.
		badSig := fx.witnessAtt
		badSig.Proof.Signature = slices.Clone(fx.witnessAtt.Proof.Signature)
		badSig.Proof.Signature[0] ^= 0x80
		p3 := base()
		p3.WitnessAttestation = &badSig
		assertDissent(t, p3, string(speculum.VerdictUnverifiable), string(speculum.ReasonSignatureInvalid))

		// Wrong signer (owner attestation supplied as witness) -> signature_invalid.
		p4 := base()
		p4.WitnessAttestation = &fx.ownerAtt
		assertDissent(t, p4, string(speculum.VerdictUnverifiable), string(speculum.ReasonSignatureInvalid))

		// Signed by unpinned third key -> signature_invalid.
		rogueAtt := must[speculum.AttestationEnvelope](t)(speculum.AttestFile(speculum.AttestOptions{
			Identity: fx.thirdID, ArtifactPath: filepath.Join(fx.wsDir, fx.witnessFile),
			ArtifactName: "output", SourceRevision: fx.sourceSHA, RecipeDigest: fx.recipeDigest,
			RecipeNote: "testis/v1/" + fx.job.ID(), BuilderLabel: witness.Witness, Now: fx.now.Add(time.Minute),
		}))
		p5 := base()
		p5.WitnessAttestation = &rogueAtt
		assertDissent(t, p5, string(speculum.VerdictUnverifiable), string(speculum.ReasonSignatureInvalid))
	})

	// 6. Local artifact mismatch, missing file, same file / hard link, path escape, symlinks.
	t.Run("local_file_mismatch_aliasing_and_confinement", func(t *testing.T) {
		// Local file mismatch (modified after attestation).
		altered := filepath.Join(fx.wsDir, "altered-witness.bin")
		check(t, os.WriteFile(altered, []byte("tampered-after-signing"), 0o600) == nil, "write altered")
		p1 := base()
		p1.WitnessArtifactPath = "altered-witness.bin"
		assertDissent(t, p1, string(speculum.VerdictUnverifiable), string(speculum.ReasonArtifactFileMismatch))

		// Missing local file.
		p2 := base()
		p2.WitnessArtifactPath = "does-not-exist.bin"
		assertDissent(t, p2, string(speculum.VerdictUnverifiable), string(speculum.ReasonArtifactFileMissing))

		// Same file supplied twice -> same_artifact_file.
		p3 := base()
		p3.WitnessArtifactPath = fx.ownerFile
		assertDissent(t, p3, string(speculum.VerdictUnverifiable), SpeculumReasonSameArtifactFile)

		// Hard link aliasing owner and witness -> same_artifact_file!
		hardLink := filepath.Join(fx.wsDir, "owner-hardlink.bin")
		check(t, os.Link(filepath.Join(fx.wsDir, fx.ownerFile), hardLink) == nil, "hard link")
		p4 := base()
		p4.WitnessArtifactPath = "owner-hardlink.bin"
		assertDissent(t, p4, string(speculum.VerdictUnverifiable), SpeculumReasonSameArtifactFile)

		// Path traversal escaping workspace root -> path_escape.
		p5 := base()
		p5.WitnessArtifactPath = "../../etc/passwd"
		assertDissent(t, p5, string(speculum.VerdictUnverifiable), SpeculumReasonPathEscape)

		// Absolute path outside workspace root -> path_escape.
		outsideFile := filepath.Join(t.TempDir(), "outside.bin")
		check(t, os.WriteFile(outsideFile, []byte("deterministic-artifact-payload-v1"), 0o600) == nil, "write outside")
		p6 := base()
		p6.WitnessArtifactPath = outsideFile
		assertDissent(t, p6, string(speculum.VerdictUnverifiable), SpeculumReasonPathEscape)

		// Escaping symlink -> symlink_rejected.
		escLink := filepath.Join(fx.wsDir, "escape-link.bin")
		check(t, os.Symlink(outsideFile, escLink) == nil, "symlink outside")
		p7 := base()
		p7.WitnessArtifactPath = "escape-link.bin"
		assertDissent(t, p7, string(speculum.VerdictUnverifiable), SpeculumReasonSymlinkRejected)

		// Intra-workspace file symlink -> symlink_rejected.
		intraLink := filepath.Join(fx.wsDir, "intra-link.bin")
		check(t, os.Symlink(filepath.Join(fx.wsDir, fx.witnessFile), intraLink) == nil, "symlink inside")
		p8 := base()
		p8.WitnessArtifactPath = "intra-link.bin"
		assertDissent(t, p8, string(speculum.VerdictUnverifiable), SpeculumReasonSymlinkRejected)

		// Symlinked intermediate directory inside workspace -> symlink_rejected.
		realSub := filepath.Join(fx.wsDir, "real-sub")
		check(t, os.Mkdir(realSub, 0o700) == nil, "mkdir real-sub")
		check(t, os.WriteFile(filepath.Join(realSub, "art.bin"), []byte("deterministic-artifact-payload-v1"), 0o600) == nil, "write sub art")
		check(t, os.Symlink(realSub, filepath.Join(fx.wsDir, "sym-sub")) == nil, "symlink dir")
		p9 := base()
		p9.WitnessArtifactPath = filepath.Join("sym-sub", "art.bin")
		assertDissent(t, p9, string(speculum.VerdictUnverifiable), SpeculumReasonSymlinkRejected)

		// Directory passed instead of regular file -> unverifiable.
		p10 := base()
		p10.WitnessArtifactPath = "real-sub"
		assertDissent(t, p10, string(speculum.VerdictUnverifiable), string(speculum.ReasonInvalidInput))

		// work_dir attempting to escape workspace_root fails closed at envelope level.
		p11 := base()
		p11.WorkDir = filepath.Dir(fx.wsDir)
		respEsc, errEsc := eng.HandleTurn(context.Background(), nil, auth, exthelper.TurnRequest{Payload: mustJSON(t, p11)})
		check(t, errEsc != nil && respEsc.Action == "fail_closed", "work_dir escape accepted: resp=%+v err=%v", respEsc, errEsc)
	})

	// 7. unavailable verdict when witness reply is absent (and guard when owner file is invalid!).
	t.Run("unavailable_and_owner_guard", func(t *testing.T) {
		p := base()
		p.WitnessAttestation = nil
		p.WitnessArtifactPath = ""
		res := assertDissent(t, p, SpeculumVerdictUnavailable, SpeculumReasonWitnessUnavailable)
		check(t, res.OwnerSHA256 == fx.ownerAtt.Payload.ArtifactSHA256 && res.WitnessSHA256 == "", "unavailable res: %+v", res)

		// Same via Evidence bundle with omitted witness.
		pEv := base()
		pEv.OwnerAttestation, pEv.WitnessAttestation, pEv.WitnessArtifactPath = nil, nil, ""
		pEv.Evidence = json.RawMessage(fx.unavailEvJSON)
		assertDissent(t, pEv, SpeculumVerdictUnavailable, SpeculumReasonWitnessUnavailable)

		// Guard: if owner file does NOT match owner attestation while witness is absent -> MUST be unverifiable, NOT unavailable!
		badOwner := filepath.Join(fx.wsDir, "bad-owner.bin")
		check(t, os.WriteFile(badOwner, []byte("wrong-owner-bytes"), 0o600) == nil, "write bad-owner")
		pBad := base()
		pBad.WitnessAttestation, pBad.WitnessArtifactPath = nil, ""
		pBad.OwnerArtifactPath = "bad-owner.bin"
		assertDissent(t, pBad, string(speculum.VerdictUnverifiable), string(speculum.ReasonArtifactFileMismatch))
	})

	// 8. Strict JSON & envelope fail-closed checks.
	t.Run("strict_json_and_envelope_guards", func(t *testing.T) {
		submitTrue := true
		deepNest := json.RawMessage(strings.Repeat(`{"a":`, 66) + `1` + strings.Repeat(`}`, 66))
		for name, raw := range map[string]json.RawMessage{
			"empty_payload":      nil,
			"empty_object":       json.RawMessage(`{}`),
			"unknown_action":     json.RawMessage(`{"action":"bogus"}`),
			"unknown_field":      json.RawMessage(`{"action":"validate_policy","extra":1}`),
			"duplicate_key":      json.RawMessage(`{"action":"verify","action":"validate_policy"}`),
			"uppercase_key":      json.RawMessage(`{"Action":"validate_policy"}`),
			"trailing_json":      json.RawMessage(`{"action":"validate_policy"} {}`),
			"invalid_utf8":       json.RawMessage([]byte{0xff, 0xfe, '{', '}'}),
			"excess_nesting":     deepNest,
			"action_and_checks":  json.RawMessage(`{"action":"verify","checks":[{"kind":"artifact_check","inline_content":"ok"}]}`),
			"invalid_now_utc":    json.RawMessage(`{"action":"validate_policy","now_utc":"not-a-timestamp"}`),
			"validate_w_review":  mustJSON(t, SpeculumWitnessPayload{Action: "validate_policy", PairWire: string(fx.pairWire), PairSHA256: fx.pairPin, SourceRevision: fx.sourceSHA, RecipeDigest: fx.recipeDigest, SubmitReview: &submitTrue}),
			"missing_report_pin": mustJSON(t, SpeculumWitnessPayload{Action: "verify", PairWire: string(fx.pairWire), PairSHA256: fx.pairPin, SourceRevision: fx.sourceSHA, RecipeDigest: fx.recipeDigest, SubmitReview: &submitTrue, TaskName: "t1"}),
		} {
			t.Run(name, func(t *testing.T) {
				_, err := eng.HandleTurn(context.Background(), &mockSidecarClient{}, auth, exthelper.TurnRequest{SwarmID: "swm-neg", TaskName: "t1", Payload: raw})
				check(t, err != nil, "envelope case %s unexpectedly succeeded", name)
			})
		}
	})
}

func TestSpeculumWitness_WitnessReviewFlowAndInterruption(t *testing.T) {
	fx := makeSpeculumFixture(t)
	evalNow := fx.now.Add(10 * time.Minute)
	eng := NewSpeculumWitnessEngineWithClock(func() time.Time { return evalNow })
	auth := exthelper.ExecAuthEnvelope{SwarmID: "swm-rev", WorkspaceRoot: fx.wsDir}
	const reportHash = "report-hash-speculum-gen1"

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

	// 1. Full witness review submission across reproduced, signed_mismatch, unavailable, and unverifiable (MCP evidence + truncated/bad-digest).
	for _, tc := range []struct {
		name           string
		evidenceBytes  []byte
		evDigest       string
		evTruncated    bool
		witnessFile    string
		nowOverride    string
		wantAction     string
		wantVerdict    string
		wantDissent    bool
		wantOffsetText string
	}{
		{"reproduced_approve", fx.evidenceJSON, "", false, fx.witnessFile, "", "approve", string(speculum.VerdictReproduced), false, ""},
		{"signed_mismatch_dissent", fx.divergentEvJSON, "", false, fx.divergentFile, "", "dissent", string(speculum.VerdictSignedMismatch), true, "first_diff_offset=13"},
		{"unavailable_dissent", fx.unavailEvJSON, "", false, "", "", "dissent", SpeculumVerdictUnavailable, true, ""},
		{"expired_24h_dissent", fx.evidenceJSON, "", false, fx.witnessFile, fx.now.Add(witness.Lifetime + time.Minute).Format(time.RFC3339Nano), "dissent", string(speculum.VerdictUnverifiable), true, ""},
		{"truncated_mcp_evidence_dissent", fx.evidenceJSON, "", true, fx.witnessFile, "", "dissent", string(speculum.VerdictUnverifiable), true, ""},
		{"bad_digest_mcp_evidence_dissent", fx.evidenceJSON, strings.Repeat("b", 64), false, fx.witnessFile, "", "dissent", string(speculum.VerdictUnverifiable), true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotAssessment string
			cli := &mockSidecarClient{
				mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
					switch tool {
					case "nex_artifact_read":
						check(t, args["slot"] == SpeculumEvidenceSlot, "unexpected slot: %v", args["slot"])
						return makeArtifactResp(tc.evidenceBytes, tc.evDigest, tc.evTruncated), nil
					case "nex_witness_review":
						check(t, args["swarm_id"] == "swm-rev" && args["task_name"] == "repro-task", "unexpected target: %+v", args)
						check(t, args["expected_report_hash"] == reportHash, "expected_report_hash = %v want %s", args["expected_report_hash"], reportHash)
						check(t, args["dissent"] == tc.wantDissent, "dissent = %v want %v", args["dissent"], tc.wantDissent)
						check(t, args["park"] == true, "park flag missing: %+v", args)
						gotAssessment, _ = args["assessment"].(string)
						return &exthelper.MCPCallResult{}, nil
					default:
						t.Fatalf("unexpected MCP tool %q", tool)
						return nil, nil
					}
				},
			}
			resp := mustTurn(t, eng, cli, auth, exthelper.TurnRequest{
				TaskName: "repro-task",
				Park:     true,
				Payload: mustJSON(t, SpeculumWitnessPayload{
					Action:              "verify_reproduction",
					ExpectedReportHash:  reportHash,
					NowUTC:              tc.nowOverride,
					PairWire:            string(fx.pairWire),
					PairSHA256:          fx.pairPin,
					SourceRevision:      fx.sourceSHA,
					RecipeDigest:        fx.recipeDigest,
					FormaRecipe:         string(fx.recipeWire),
					Request:             &fx.request,
					OwnerArtifactPath:   fx.ownerFile,
					WitnessArtifactPath: tc.witnessFile,
				}),
			})
			res := resp.Data.(SpeculumVerifyResult)
			check(t, resp.Action == tc.wantAction && res.ReviewSubmitted && res.Verdict == tc.wantVerdict && res.Dissent == tc.wantDissent, "%s: resp=%+v res=%+v", tc.name, resp, res)
			if tc.wantOffsetText != "" {
				check(t, strings.Contains(gotAssessment, tc.wantOffsetText), "assessment missing %q: %s", tc.wantOffsetText, gotAssessment)
			}
		})
	}

	// 2. Interruption on each side of the nex_witness_review state boundary + consistent retry recovery.
	t.Run("interruption_before_and_during_review", func(t *testing.T) {
		cancelledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		reviewCalls := 0
		preCancelCli := &mockSidecarClient{
			mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
				if tool == "nex_witness_review" {
					reviewCalls++
					t.Fatal("nex_witness_review must not run on pre-cancelled context")
				}
				return &exthelper.MCPCallResult{}, nil
			},
		}
		turnReq := exthelper.TurnRequest{
			TaskName: "repro-retry",
			Payload: mustJSON(t, SpeculumWitnessPayload{
				Action:              "verify_reproduction",
				ExpectedReportHash:  reportHash,
				PairWire:            string(fx.pairWire),
				PairSHA256:          fx.pairPin,
				SourceRevision:      fx.sourceSHA,
				RecipeDigest:        fx.recipeDigest,
				Request:             &fx.request,
				OwnerAttestation:    &fx.ownerAtt,
				WitnessAttestation:  &fx.witnessAtt,
				OwnerArtifactPath:   fx.ownerFile,
				WitnessArtifactPath: fx.witnessFile,
			}),
		}
		preResp, preErr := eng.HandleTurn(cancelledCtx, preCancelCli, auth, turnReq)
		check(t, errors.Is(preErr, context.Canceled) && preResp.Action == "review_failed" && reviewCalls == 0, "pre-cancel: resp=%+v err=%v calls=%d", preResp, preErr, reviewCalls)
		check(t, !preResp.Data.(SpeculumVerifyResult).ReviewSubmitted, "pre-cancel must leave ReviewSubmitted=false")

		// Failure during nex_witness_review RPC leaves ReviewSubmitted=false; retry submits identical assessment.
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
		failResp, failErr := eng.HandleTurn(context.Background(), flakyCli, auth, turnReq)
		check(t, failErr != nil && failResp.Action == "review_failed" && !failResp.Data.(SpeculumVerifyResult).ReviewSubmitted, "first attempt: resp=%+v err=%v", failResp, failErr)

		okResp := mustTurn(t, eng, flakyCli, auth, turnReq)
		okRes := okResp.Data.(SpeculumVerifyResult)
		check(t, okResp.Action == "approve" && okRes.ReviewSubmitted && okRes.Verdict == string(speculum.VerdictReproduced), "retry: resp=%+v res=%+v", okResp, okRes)
		check(t, len(assessments) == 2 && assessments[0] == assessments[1], "retry assessment drifted: %q vs %q", assessments[0], assessments[1])
	})

	// 3. Managed executable witness checks (extcheck/cli.go + deliverExecutableReview) + narrow capabilities.
	t.Run("managed_artifact_checks_and_narrow_capabilities", func(t *testing.T) {
		submitFalse := false
		probeResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: json.RawMessage(`{"checks":[{"kind":"artifact_check","inline_content":"ok","must_contain":["ok"]}],"submit_review":false}`),
		})
		check(t, probeResp.Action == "approve" && probeResp.Data.(SpeculumArtifactWitness).Passed, "extcheck CLI probe failed: %+v", probeResp)

		// command, file_exists, json_valid, and artifact_check with filesystem path are ALL rejected fail-closed!
		narrowResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, SpeculumWitnessPayload{
				SubmitReview: &submitFalse,
				Checks: []SpeculumCheckSpec{
					{Name: "cmd", Kind: "command", Argv: []string{"echo", "nope"}},
					{Name: "file", Kind: "file_exists", Path: "go.mod"},
					{Name: "json", Kind: "json_valid", InlineContent: `{"ok":true}`},
					{Name: "art_path", Kind: "artifact_check", Path: "go.mod"},
				},
			}),
		})
		narrowRes := narrowResp.Data.(SpeculumArtifactWitness)
		check(t, narrowResp.Action == "dissent" && !narrowRes.Passed && narrowRes.ChecksFailed == 4, "narrow capabilities not enforced: %+v", narrowRes)

		// Managed MCP artifact_check match & mismatch submit expected_report_hash-bound review.
		const sample = "managed-speculum-artifact"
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
				Payload: mustJSON(t, SpeculumWitnessPayload{
					ExpectedReportHash: reportHash,
					Checks:             []SpeculumCheckSpec{{Name: "digest", Kind: "artifact_check", Slot: "output", ExpectedSHA256: wantDigest}},
				}),
			})
			gr := r.Data.(SpeculumArtifactWitness)
			check(t, gr.ReviewSubmitted && gr.Dissent == mismatch && r.MCPCalls == 2, "managed check mismatch=%v: %+v", mismatch, gr)
		}
	})
}

func TestSpeculumCLI_FlagsOneshotAndNDJSON(t *testing.T) {
	fx := makeSpeculumFixture(t)
	evalNow := fx.now.Add(10 * time.Minute)
	eng := NewSpeculumWitnessEngineWithClock(func() time.Time { return evalNow })

	// 1. Exercise exthelper.RunCLI for --version, unknown flag, --oneshot bad JSON / dissent / approve.
	var out, errBuf bytes.Buffer
	code := exthelper.RunCLI("nectere-speculum-witness", eng, []string{"--version"}, strings.NewReader(""), &out, &errBuf)
	check(t, code == 0 && strings.HasPrefix(out.String(), "nectere-speculum-witness ") && len(strings.Fields(out.String())) == 2, "--version: code=%d out=%q err=%q", code, out.String(), errBuf.String())

	out.Reset()
	errBuf.Reset()
	code = exthelper.RunCLI("nectere-speculum-witness", eng, []string{"--unsupported-nectere-flag"}, strings.NewReader(""), &out, &errBuf)
	check(t, code == 2, "unknown flag exit = %d want 2", code)

	out.Reset()
	errBuf.Reset()
	code = exthelper.RunCLI("nectere-speculum-witness", eng, []string{"--oneshot"}, strings.NewReader("{"), &out, &errBuf)
	check(t, code == 1, "--oneshot bad JSON exit = %d want 1", code)
	var badMsg exthelper.OutgoingMessage
	check(t, json.Unmarshal(out.Bytes(), &badMsg) == nil && !badMsg.OK && badMsg.ZeroLLMTokens && badMsg.Agent == "speculum-repro-witness", "bad frame: %+v", badMsg)

	// --oneshot signed_mismatch -> exit 1 with action="dissent" and first_diff_offset=13.
	out.Reset()
	errBuf.Reset()
	mmTurn := must[[]byte](t)(json.Marshal(exthelper.IncomingMessage{
		ID: "mm-1", Type: "turn", WorkspaceRoot: fx.wsDir,
		Payload: mustJSON(t, SpeculumWitnessPayload{
			Action: "verify_reproduction", PairBase64: base64.StdEncoding.EncodeToString(fx.pairWire), PairSHA256: fx.pairPin,
			SourceRevision: fx.sourceSHA, RecipeDigest: fx.recipeDigest, Request: &fx.request,
			OwnerAttestation: &fx.ownerAtt, WitnessAttestation: &fx.divergentAtt,
			OwnerArtifactPath: fx.ownerFile, WitnessArtifactPath: fx.divergentFile,
		}),
	}))
	code = exthelper.RunCLI("nectere-speculum-witness", eng, []string{"--oneshot"}, bytes.NewReader(mmTurn), &out, &errBuf)
	check(t, code == 1, "--oneshot signed_mismatch exit = %d want 1", code)
	var mmEnv struct {
		OK            bool                 `json:"ok"`
		Action        string               `json:"action"`
		Agent         string               `json:"agent"`
		ZeroLLMTokens bool                 `json:"zero_llm_tokens"`
		Data          SpeculumVerifyResult `json:"data"`
	}
	check(t, json.Unmarshal(out.Bytes(), &mmEnv) == nil && !mmEnv.OK && mmEnv.Action == "dissent" && mmEnv.ZeroLLMTokens && mmEnv.Agent == "speculum-repro-witness", "mm env: %+v", mmEnv)
	check(t, mmEnv.Data.Verdict == string(speculum.VerdictSignedMismatch) && mmEnv.Data.FirstDiffOffset != nil && *mmEnv.Data.FirstDiffOffset == 13, "mm data: %+v", mmEnv.Data)

	// --oneshot valid reproduced -> exit 0.
	out.Reset()
	errBuf.Reset()
	okTurn := must[[]byte](t)(json.Marshal(exthelper.IncomingMessage{
		ID: "ok-1", Type: "turn", WorkspaceRoot: fx.wsDir,
		Payload: mustJSON(t, SpeculumWitnessPayload{
			Action: "verify_reproduction", PairWire: string(fx.pairWire), PairSHA256: fx.pairPin,
			SourceRevision: fx.sourceSHA, RecipeDigest: fx.recipeDigest, FormaRecipe: string(fx.recipeWire),
			Request: &fx.request, OwnerAttestation: &fx.ownerAtt, WitnessAttestation: &fx.witnessAtt,
			OwnerArtifactPath: fx.ownerFile, WitnessArtifactPath: fx.witnessFile,
		}),
	}))
	code = exthelper.RunCLI("nectere-speculum-witness", eng, []string{"--oneshot"}, bytes.NewReader(okTurn), &out, &errBuf)
	check(t, code == 0, "--oneshot valid exit = %d out=%s err=%s", code, out.String(), errBuf.String())

	// 2. Compile and run the real cmd/nectere-speculum-witness binary over NDJSON stdio (matching extcheck/cli.go).
	binPath := filepath.Join(t.TempDir(), "nectere-speculum-witness")
	buildCmd := exec.Command("go", "build", "-o", binPath, "../cmd/nectere-speculum-witness")
	if bOut, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/nectere-speculum-witness: %v\n%s", err, bOut)
	}

	const secretTok = "nectere-secret-exec-token-must-not-echo"
	validEnv := exthelper.ExecAuthEnvelope{
		SwarmID:       "swm-cli",
		MemberName:    "speculum-witness",
		PublicID:      fx.witnessPub.ID(),
		Role:          "verifier",
		SidecarURL:    "http://127.0.0.1:1",
		ExecToken:     secretTok,
		WorkspaceRoot: fx.wsDir,
	}
	var stream bytes.Buffer
	stream.WriteString("{\n")
	enc := json.NewEncoder(&stream)
	for _, msg := range []exthelper.IncomingMessage{
		{ID: "p", Type: "ping"},
		{ID: "bad", Type: "init", ExecAuth: &exthelper.ExecAuthEnvelope{}},
		{ID: "i", Type: "init", ExecAuth: &validEnv},
		{ID: "r", Type: "refresh_token", ExecToken: secretTok},
		{ID: "u", Type: "unknown"},
		{ID: "t1", Type: "turn", Payload: json.RawMessage(`{"checks":[{"kind":"artifact_check","inline_content":"ok","must_contain":["ok"]}],"submit_review":false}`)},
		{ID: "t2", Type: "turn", Payload: mustJSON(t, SpeculumWitnessPayload{
			Action: "verify_reproduction", NowUTC: evalNow.Format(time.RFC3339Nano),
			PairWire: string(fx.pairWire), PairSHA256: fx.pairPin,
			SourceRevision: fx.sourceSHA, RecipeDigest: fx.recipeDigest, FormaRecipe: string(fx.recipeWire),
			Request: &fx.request, OwnerAttestation: &fx.ownerAtt, WitnessAttestation: &fx.witnessAtt,
			OwnerArtifactPath: fx.ownerFile, WitnessArtifactPath: fx.witnessFile,
		})},
		{ID: "s", Type: "shutdown"},
	} {
		check(t, enc.Encode(msg) == nil, "encode stream msg")
	}

	runCmd := exec.Command(binPath)
	runCmd.Stdin = &stream
	stdout, err := runCmd.Output()
	check(t, err == nil, "run nectere-speculum-witness NDJSON: %v", err)
	check(t, !bytes.Contains(stdout, []byte(secretTok)), "helper echoed ExecToken on stdout")

	scan := bufio.NewScanner(bytes.NewReader(stdout))
	wantFrames := []struct {
		id, typ string
		ok      bool
	}{
		{"", "error", false},
		{"p", "pong", true},
		{"bad", "init_ack", false},
		{"i", "init_ack", true},
		{"r", "refresh_token_ack", true},
		{"u", "error", false},
		{"t1", "turn_result", true},
		{"t2", "turn_result", true},
		{"s", "shutdown_ack", true},
	}
	for i, w := range wantFrames {
		check(t, scan.Scan(), "missing stdout frame %d", i)
		var got exthelper.OutgoingMessage
		check(t, json.Unmarshal(scan.Bytes(), &got) == nil, "parse frame %d", i)
		check(t, got.ID == w.id && got.Type == w.typ && got.OK == w.ok && got.ZeroLLMTokens && got.Agent == "speculum-repro-witness", "frame %d: got=%+v want=%+v", i, got, w)
		if w.typ == "pong" || (w.typ == "init_ack" && w.ok) {
			check(t, got.ProtocolVersion == exthelper.ProtocolVersion, "frame %d protocol version = %d", i, got.ProtocolVersion)
		}
	}
	check(t, !scan.Scan() && scan.Err() == nil, "unexpected trailing NDJSON output")
}
