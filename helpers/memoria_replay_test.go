package helpers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/WillBeebe/nectere/sdk/exthelper"
)

// Exact reference digests produced by catena/memoria/{memory.cjs,handoff/reader.cjs}.
const (
	pinnedMemoriaSchema     = "tell-abc-v1-eaf8b3fb40684c9f6c4bd9aa15f3c431c1500c30dce6e5c6a5483dd3afb5388f"
	pinnedMemoriaV1         = "93bdfaf0c2804991db46d75a40033b8be08375d7afe94e219147cc81fdffb29f"
	pinnedMemoriaR1SHA      = "3bd9b7ea5ad83ec19bd3e99b985b0865d2a75d47dbf5907f5e65a5d75d4b4343"
	pinnedMemoriaV2         = "443f39f46f77845825094b0c669d6ff860080830d6c2aba3f85717443c6cd752"
	pinnedMemoriaR2SHA      = "6b3de2910777bff7a6adc8cb7596bee71547fb3323070a7e583532491a62b1e5"
	pinnedMemoriaVoteSource = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	pinnedMemoriaVoteDigest = "4a4853318368442491b314e68278be078035097b0b7eceb22d4255a4168d47ae"
)

type memoriaPoolFixture struct {
	root   string
	group  string
	v1     string
	s1     []byte
	r1     []byte
	v2     string
	s2     []byte
	r2     []byte
	pktsV1 []MemoriaWriterPacket
	pktsV2 []MemoriaWriterPacket
}

func makeMemoriaPacket(group, id string, a, b, outcome int) MemoriaWriterPacket {
	bank := NewMemoriaCollectiveBank()
	for range MemoriaObsPerWriter {
		if !bank.Learn(a, b, outcome) {
			panic("learn failed")
		}
	}
	bank.Freeze()
	cells := bank.Cells()
	return MemoriaWriterPacket{
		Schema: MemoriaCollectiveSchema,
		Group:  group,
		ID:     id,
		Counts: slices.Clone(cells[:]),
	}
}

func makeMemoriaPoolFixture(t *testing.T) memoriaPoolFixture {
	t.Helper()
	root := t.TempDir()
	group := "test"
	gDir := filepath.Join(root, group)
	check(t, os.MkdirAll(gDir, 0o700) == nil, "mkdir group dir")

	pktsV1 := []MemoriaWriterPacket{
		makeMemoriaPacket(group, "alice", 0, 1, 1),
		makeMemoriaPacket(group, "bob", 0, 1, 1),
	}
	b1 := NewMemoriaCollectiveBank()
	for _, p := range pktsV1 {
		check(t, b1.Apply(p.Counts, 1) == nil, "apply v1 %s", p.ID)
	}
	r1 := must[[]byte](t)(json.Marshal([]string{"alice", "bob"}))
	s1 := must[[]byte](t)(MemoriaMarshalPoolSnapshot(MemoriaCollectiveSchema, group, nil, b1.Contributors(), b1.Cells(), sha256Hex(r1)))
	v1 := sha256Hex(s1)

	pktsV2 := []MemoriaWriterPacket{
		makeMemoriaPacket(group, "c", 0, 1, 0),
		makeMemoriaPacket(group, "d", 0, 1, 0),
		makeMemoriaPacket(group, "e", 0, 1, 0),
	}
	for _, p := range pktsV2 {
		check(t, b1.Apply(p.Counts, 1) == nil, "apply v2 %s", p.ID)
	}
	r2 := must[[]byte](t)(json.Marshal([]string{"alice", "bob", "c", "d", "e"}))
	v1Copy := v1
	s2 := must[[]byte](t)(MemoriaMarshalPoolSnapshot(MemoriaCollectiveSchema, group, &v1Copy, b1.Contributors(), b1.Cells(), sha256Hex(r2)))
	v2 := sha256Hex(s2)

	writeFile := func(name string, data []byte) {
		t.Helper()
		check(t, os.WriteFile(filepath.Join(gDir, name), data, 0o600) == nil, "write %s", name)
	}
	writeFile(v1+".ids", r1)
	writeFile(v1+".json", s1)
	writeFile(v2+".ids", r2)
	writeFile(v2+".json", s2)
	writeFile("current", []byte(v2))

	return memoriaPoolFixture{
		root: root, group: group,
		v1: v1, s1: s1, r1: r1,
		v2: v2, s2: s2, r2: r2,
		pktsV1: pktsV1, pktsV2: pktsV2,
	}
}

func makeMemoriaVoteFixture(t *testing.T) (*MemoriaVoteBank, []byte, string) {
	t.Helper()
	bank := NewMemoriaVoteBank()
	check(t, bank.Add(0, 0, 3), "add cell 0 A=3")
	check(t, bank.Add(0, 1, 1), "add cell 0 B=1")
	bank.Freeze()
	raw := must[[]byte](t)(MemoriaMarshalVoteSnapshot(bank, pinnedMemoriaVoteSource))
	return bank, raw, sha256Hex(raw)
}

func TestMemoriaMath_CatenaOracleParity(t *testing.T) {
	check(t, MemoriaCollectiveSchema == pinnedMemoriaSchema, "schema = %s want %s", MemoriaCollectiveSchema, pinnedMemoriaSchema)

	// 1. Collective 27-cell bank parity with shared.fari & test.cjs.
	fx := makeMemoriaPoolFixture(t)
	check(t, fx.v1 == pinnedMemoriaV1, "v1 = %s want %s", fx.v1, pinnedMemoriaV1)
	check(t, sha256Hex(fx.r1) == pinnedMemoriaR1SHA, "r1sha = %s want %s", sha256Hex(fx.r1), pinnedMemoriaR1SHA)
	check(t, fx.v2 == pinnedMemoriaV2, "v2 = %s want %s", fx.v2, pinnedMemoriaV2)
	check(t, sha256Hex(fx.r2) == pinnedMemoriaR2SHA, "r2sha = %s want %s", sha256Hex(fx.r2), pinnedMemoriaR2SHA)

	g := NewMemoriaCollectiveBank()
	check(t, g.Learn(0, 2, 1), "learn first sample")
	check(t, !g.Merge(1), "merge must fail after learn")
	for range 11 {
		check(t, g.Learn(0, 2, 1), "learn remaining 11 samples")
	}
	check(t, !g.Learn(0, 2, 1), "13th sample must fail")
	g.Freeze()
	check(t, !g.Learn(0, 2, 1) && !g.Stage(0, 1), "frozen bank must reject learn/stage")

	// Query probability parity: 24 B observations on AB -> (24+1)/(24+3) = 25/27.
	b := NewMemoriaCollectiveBank()
	for _, p := range fx.pktsV1 {
		check(t, b.Apply(p.Counts, 1) == nil, "apply %s", p.ID)
	}
	b.Freeze()
	qAB := must[MemoriaCollectiveQuery](t)(b.Query(0, 1))
	check(t, qAB.Counts == [3]int64{0, 24, 0} && qAB.Unique && qAB.Prediction == "B", "qAB = %+v", qAB)
	check(t, math.Abs(qAB.Probabilities[1]-25.0/27.0) < 1e-15, "prob[1] = %v", qAB.Probabilities[1])
	qAA := must[MemoriaCollectiveQuery](t)(b.Query(0, 0))
	check(t, !qAA.Unique && qAA.Prediction == "" && qAA.Pick == 0 && qAA.Places == -1, "empty context qAA = %+v", qAA)

	// 2. Precision policy parity with precision/policy.fari, format.cjs, and test.cjs big.Int oracle.
	p0 := must[[3]string](t)(MemoriaFormatPercentages([3]int64{1, 7, 0}, 0))
	check(t, p0 == [3]string{"13", "88", "0"}, "p0 = %v", p0)
	p5 := must[[3]string](t)(MemoriaFormatPercentages([3]int64{1, 2, 0}, 5))
	check(t, p5 == [3]string{"33.33333", "66.66667", "0.00000"}, "p5 = %v", p5)
	check(t, MemoriaPrecisionPlaces(1, 1, 0) == -1, "tie [1,1,0] must abstain (-1)")
	check(t, MemoriaPrecisionPlaces(0, 0, 0) == -1, "zero [0,0,0] must abstain (-1)")
	check(t, MemoriaPrecisionPlaces(-1, 2, 3) == -1, "negative count must abstain (-1)")
	check(t, MemoriaPrecisionPlaces(12000000, 0, 1) == -1, "overflow >12M must abstain (-1)")

	// Exact decimal ladder d=0..5 from catena/memoria/test.cjs:75-78.
	for d := 0; d <= 5; d++ {
		delta := int64(1)
		for range 5 - d {
			delta *= 10
		}
		got := MemoriaPrecisionPlaces(4000000, 4000000+delta, 2000000-delta)
		check(t, got == d, "ladder d=%d got %d", d, got)
	}

	// Independent big.Int arithmetic oracle across max bank size & near ties (test.cjs:80-92).
	for _, n := range []int64{1, 8, 32, 4999, 10000000, 11999999, 12000000} {
		bn := big.NewInt(n)
		twoN := new(big.Int).Mul(big.NewInt(2), bn)
		for k := int64(0); k <= 100; k++ {
			top := (n * k) / 100
			rem := n - top
			row := [3]int64{top, rem / 2, (rem + 1) / 2}
			wantFirst := -1
			for d := 0; d <= 5; d++ {
				scale := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(d)), nil)
				var want [3]int64
				for j, x := range row {
					num := new(big.Int).Mul(big.NewInt(200), big.NewInt(x))
					num.Mul(num, scale)
					num.Add(num, bn)
					want[j] = new(big.Int).Quo(num, twoN).Int64()
					gotRate := must[int64](t)(MemoriaPrecisionRate(x, n, d))
					check(t, gotRate == want[j], "rate(n=%d,k=%d,d=%d,j=%d)=%d want %d", n, k, d, j, gotRate, want[j])
				}
				maxW := max(want[0], max(want[1], want[2]))
				cntMax := 0
				for _, w := range want {
					if w == maxW {
						cntMax++
					}
				}
				if wantFirst < 0 && cntMax == 1 {
					wantFirst = d
				}
			}
			gotPlaces := MemoriaPrecisionPlaces(row[0], row[1], row[2])
			check(t, gotPlaces == wantFirst, "places(n=%d,row=%v)=%d want %d", n, row, gotPlaces, wantFirst)
		}
	}

	// 3. Vote bank & T=8 posterior parity with handoff/votes.fari, reader.cjs, and handoff/test.cjs.
	check(t, must[int](t)(MemoriaVoteAddress(0, "AA")) == 0, "address(0,AA)")
	check(t, must[int](t)(MemoriaVoteAddress(31, "BBCC")) == 287, "address(31,BBCC)")

	vb := NewMemoriaVoteBank()
	check(t, vb.Add(0, 0, 3) && vb.Add(0, 1, 1), "add valid votes")
	for _, bad := range [][3]int64{{-1, 0, 5}, {288, 1, 1}, {0, 3, 2}, {0, 0, -1}, {0, 0, 1000000}} {
		check(t, !vb.Add(int(bad[0]), int(bad[1]), bad[2]), "expected Add(%v) to fail", bad)
	}
	vb.Freeze()
	check(t, !vb.Add(0, 2, 1), "frozen vote bank must reject Add")

	_, voteBytes, voteDig := makeMemoriaVoteFixture(t)
	check(t, voteDig == pinnedMemoriaVoteDigest, "vote snapshot digest = %s want %s", voteDig, pinnedMemoriaVoteDigest)

	parsedBank, info, err := MemoriaParseVoteSnapshot(voteBytes, pinnedMemoriaVoteDigest, pinnedMemoriaVoteSource)
	check(t, err == nil && info.SHA256 == pinnedMemoriaVoteDigest && info.Source == pinnedMemoriaVoteSource, "parse vote snapshot: %+v err=%v", info, err)

	logits := [3]float64{0, math.Log(3), 0}
	rT1 := must[MemoriaHandoffRead](t)(parsedBank.Read(0, "CCAA", logits, 1))
	check(t, rT1.Prediction == "B", "T=1 prediction = %q want B", rT1.Prediction)
	for i, want := range [3]float64{4.0 / 11.0, 6.0 / 11.0, 1.0 / 11.0} {
		check(t, math.Abs(rT1.Probabilities[i]-want) < 1e-12, "T=1 prob[%d]=%v want %v", i, rT1.Probabilities[i], want)
	}
	// Logit shift invariance (+1000).
	rShift := must[MemoriaHandoffRead](t)(parsedBank.Read(0, "AA", [3]float64{1000, math.Log(3) + 1000, 1000}, 1))
	for i := range 3 {
		check(t, math.Abs(rShift.Probabilities[i]-rT1.Probabilities[i]) < 1e-12, "shift invariance mismatch at %d", i)
	}
	// Empty paired room 1 at T=1 -> [0.2, 0.6, 0.2].
	rRoom1 := must[MemoriaHandoffRead](t)(parsedBank.Read(1, "AA", logits, 1))
	for i, want := range [3]float64{0.2, 0.6, 0.2} {
		check(t, math.Abs(rRoom1.Probabilities[i]-want) < 1e-12, "room1 prob[%d]=%v want %v", i, rRoom1.Probabilities[i], want)
	}
	// Frozen T=8 validation temperature flips winner to teacher plurality A, matching Catena JS oracle.
	rT8 := must[MemoriaHandoffRead](t)(parsedBank.Read(0, "AA", logits, MemoriaFrozenStudentTemp))
	check(t, rT8.Prediction == "A", "T=8 prediction = %q want A", rT8.Prediction)
	for i, want := range [3]float64{0.5483654651940352, 0.31454316850745595, 0.1370913662985088} {
		check(t, math.Abs(rT8.Probabilities[i]-want) < 1e-12, "T=8 prob[%d]=%v want %v", i, rT8.Probabilities[i], want)
	}
	// Extreme & invalid handoff reads.
	check(t, must[MemoriaHandoffRead](t)(parsedBank.Read(0, "AA", [3]float64{0, 0, 0}, 1)).Prediction == "A", "zero logits -> A")
	check(t, must[MemoriaHandoffRead](t)(parsedBank.Read(0, "AA", [3]float64{0, 0, 5000}, 1)).Prediction == "C", "large C logit -> C")
	_, err = parsedBank.Read(0, "AA", logits, 0)
	check(t, err != nil, "T=0 must fail")
	_, err = parsedBank.Read(32, "AB", logits, 8)
	check(t, err != nil, "room=32 must fail")
	_, err = parsedBank.Read(1, "X", logits, 8)
	check(t, err != nil, "history=X must fail")
	_, err = parsedBank.Read(0, "BB", [3]float64{math.NaN(), 1, 0}, 8)
	check(t, err != nil, "NaN logit must fail")
	_, _, err = MemoriaParseVoteSnapshot(voteBytes, strings.Repeat("0", 64), "")
	check(t, err != nil, "wrong vote snapshot digest must fail")
	_, _, err = MemoriaParseVoteSnapshot([]byte("{}"), sha256Hex([]byte("{}")), "")
	check(t, err != nil, "empty object vote snapshot must fail")
}

func TestMemoriaVerifyPool_PositiveAndNegativeFixtures(t *testing.T) {
	fx := makeMemoriaPoolFixture(t)
	eng := NewMemoriaReplayEngine()
	check(t, eng.Name() == "memoria-vote-replay", "agent name = %q", eng.Name())

	// 1. Positive FS verify_pool with chain verification, CAS previous check, and context query.
	resp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: fx.root}, exthelper.TurnRequest{
		Payload: mustJSON(t, MemoriaReplayPayload{
			Action:              "verify_pool",
			PoolRoot:            fx.root,
			Group:               fx.group,
			ExpectedVersion:     fx.v2,
			ExpectedPrevious:    MemoriaNullableString{Present: true, Value: fx.v1},
			ExpectedRegistrySHA: pinnedMemoriaR2SHA,
			VerifyChain:         true,
			History:             "CABAAB",
		}),
	})
	res := resp.Data.(MemoriaReplayResult)
	check(t, resp.Action == "verify_pool" && res.Passed && !res.Dissent && res.Pool != nil, "verify_pool v2: %+v", res)
	check(t, res.Pool.Version == fx.v2 && res.Pool.Writers == 5 && res.Pool.ChainDepth == 2, "pool v2 details: %+v", res.Pool)
	check(t, res.Pool.Query != nil && res.Pool.Query.Prediction == "A" && res.Pool.Query.Counts == [3]int64{36, 24, 0}, "pool v2 query: %+v", res.Pool.Query)

	// 2. Positive replay of v2 packets on top of v1 produces exact pinnedMemoriaV2 & pinnedMemoriaR2SHA!
	replayResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: fx.root}, exthelper.TurnRequest{
		Payload: mustJSON(t, MemoriaReplayPayload{
			Action:       "verify_pool",
			PoolRoot:     fx.root,
			Group:        fx.group,
			Version:      fx.v1,
			ExpectedBase: MemoriaNullableString{Present: true, Value: fx.v1},
			Packets:      fx.pktsV2,
		}),
	})
	replayRes := replayResp.Data.(MemoriaReplayResult)
	check(t, replayRes.Passed && replayRes.Pool.ReplayedVersion == pinnedMemoriaV2 && replayRes.Pool.ReplayedRegistrySHA == pinnedMemoriaR2SHA && replayRes.Pool.ReplayedWriters == 5,
		"replay v1->v2 parity failed: %+v", replayRes.Pool)

	// 3. Positive initial replay from null CAS base produces exact pinnedMemoriaV1!
	emptyRoot := t.TempDir()
	initResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, MemoriaReplayPayload{
			Action:       "verify_pool",
			PoolRoot:     emptyRoot,
			Group:        fx.group,
			ExpectedBase: MemoriaNullableString{Present: true, IsNull: true},
			Packets:      fx.pktsV1,
		}),
	})
	initRes := initResp.Data.(MemoriaReplayResult)
	check(t, initRes.Passed && initRes.Pool.ReplayedVersion == pinnedMemoriaV1 && initRes.Pool.ReplayedRegistrySHA == pinnedMemoriaR1SHA, "initial replay: %+v", initRes.Pool)

	// 4. Positive inline verify_pool (v1 with explicit null expected_previous).
	inlineResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, MemoriaReplayPayload{
			Action:           "verify_pool",
			Group:            fx.group,
			Version:          fx.v1,
			ExpectedPrevious: MemoriaNullableString{Present: true, IsNull: true},
			SnapshotBase64:   base64.StdEncoding.EncodeToString(fx.s1),
			RegistryBase64:   base64.StdEncoding.EncodeToString(fx.r1),
		}),
	})
	check(t, inlineResp.Data.(MemoriaReplayResult).Passed, "inline v1 verify failed: %+v", inlineResp)

	// 5. Negative fixtures (every required failure mode fails closed!).
	t.Run("sha256_mismatch", func(t *testing.T) {
		badFx := makeMemoriaPoolFixture(t)
		fPath := filepath.Join(badFx.root, badFx.group, badFx.v2+".json")
		check(t, os.WriteFile(fPath, append(bytes.Clone(badFx.s2), ' '), 0o600) == nil, "corrupt snapshot")
		_, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, MemoriaReplayPayload{Action: "verify_pool", PoolRoot: badFx.root, Group: badFx.group}),
		})
		check(t, err != nil && strings.Contains(err.Error(), "sha256 mismatch"), "expected sha256 mismatch, got %v", err)
	})

	t.Run("ids_registry_mismatch", func(t *testing.T) {
		badFx := makeMemoriaPoolFixture(t)
		fPath := filepath.Join(badFx.root, badFx.group, badFx.v2+".ids")
		check(t, os.WriteFile(fPath, []byte(`["alice","bob","c","d","z"]`), 0o600) == nil, "corrupt .ids")
		_, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, MemoriaReplayPayload{Action: "verify_pool", PoolRoot: badFx.root, Group: badFx.group}),
		})
		check(t, err != nil && strings.Contains(err.Error(), ".ids sha256 mismatch"), "expected .ids mismatch, got %v", err)

		// Also test matching .ids hash with duplicate writer inside .ids.
		dupIDs := []byte(`["alice","alice"]`)
		dupSnap := must[[]byte](t)(MemoriaMarshalPoolSnapshot(MemoriaCollectiveSchema, "test", nil, 2, [27]int64{0, 0, 0, 0, 24}, sha256Hex(dupIDs)))
		_, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, MemoriaReplayPayload{
				Action: "verify_pool", Group: "test", Version: sha256Hex(dupSnap),
				SnapshotBase64: base64.StdEncoding.EncodeToString(dupSnap),
				RegistryBase64: base64.StdEncoding.EncodeToString(dupIDs),
			}),
		})
		check(t, err != nil && strings.Contains(err.Error(), "duplicate writer"), "expected duplicate writer in .ids, got %v", err)
	})

	t.Run("stale_cas_base", func(t *testing.T) {
		// Expected initial (null) previous on v2 fails.
		_, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, MemoriaReplayPayload{
				Action: "verify_pool", PoolRoot: fx.root, Group: fx.group,
				ExpectedPrevious: MemoriaNullableString{Present: true, IsNull: true},
			}),
		})
		check(t, err != nil && strings.Contains(err.Error(), "stale CAS previous"), "stale previous err=%v", err)

		// Replay packets expecting stale base v1 when pool head is v2 fails.
		_, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, MemoriaReplayPayload{
				Action: "verify_pool", PoolRoot: fx.root, Group: fx.group,
				ExpectedBase: MemoriaNullableString{Present: true, Value: fx.v1},
				Packets:      []MemoriaWriterPacket{makeMemoriaPacket(fx.group, "z", 0, 1, 2)},
			}),
		})
		check(t, err != nil && strings.Contains(err.Error(), "stale CAS base"), "stale base err=%v", err)
	})

	t.Run("duplicate_writer_packet", func(t *testing.T) {
		// Replaying alice again on top of v1 must fail.
		_, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, MemoriaReplayPayload{
				Action: "verify_pool", PoolRoot: fx.root, Group: fx.group, Version: fx.v1,
				Packets: append(slices.Clone(fx.pktsV2), fx.pktsV1[0]),
			}),
		})
		check(t, err != nil && strings.Contains(err.Error(), "duplicate writer"), "dup writer err=%v", err)

		// Duplicate writer within same batch must fail.
		dupBatch := []MemoriaWriterPacket{makeMemoriaPacket(fx.group, "dup1", 0, 0, 0), makeMemoriaPacket(fx.group, "dup1", 0, 0, 1)}
		_, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, MemoriaReplayPayload{
				Action: "verify_pool", PoolRoot: fx.root, Group: fx.group, Version: fx.v2,
				Packets: dupBatch,
			}),
		})
		check(t, err != nil && strings.Contains(err.Error(), "duplicate writer"), "batch dup writer err=%v", err)
	})

	t.Run("schema_and_group_mismatch", func(t *testing.T) {
		badSchemaSnap := must[[]byte](t)(MemoriaMarshalPoolSnapshot("tell-abc-v1-"+strings.Repeat("0", 64), "test", nil, 2, [27]int64{0, 0, 0, 0, 24}, sha256Hex(fx.r1)))
		_, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, MemoriaReplayPayload{
				Action: "verify_pool", Group: "test", Version: sha256Hex(badSchemaSnap),
				SnapshotBase64: base64.StdEncoding.EncodeToString(badSchemaSnap),
				RegistryBase64: base64.StdEncoding.EncodeToString(fx.r1),
			}),
		})
		check(t, err != nil && strings.Contains(err.Error(), "schema mismatch"), "schema mismatch err=%v", err)

		// Swapped group in inline snapshot.
		_, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, MemoriaReplayPayload{
				Action: "verify_pool", Group: "other-group", Version: fx.v1,
				SnapshotBase64: base64.StdEncoding.EncodeToString(fx.s1),
				RegistryBase64: base64.StdEncoding.EncodeToString(fx.r1),
			}),
		})
		check(t, err != nil && strings.Contains(err.Error(), "group mismatch"), "group mismatch err=%v", err)

		// Path traversal in group or version.
		_, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, MemoriaReplayPayload{Action: "verify_pool", PoolRoot: fx.root, Group: "../test"}),
		})
		check(t, err != nil, "group traversal accepted")
		_, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, MemoriaReplayPayload{Action: "verify_pool", PoolRoot: fx.root, Group: "test", Version: "../../test"}),
		})
		check(t, err != nil, "version traversal accepted")
	})

	t.Run("symlink_and_workspace_containment", func(t *testing.T) {
		symFx := makeMemoriaPoolFixture(t)
		// Replace current with a symlink to a file containing v2.
		targetFile := filepath.Join(t.TempDir(), "real-current")
		check(t, os.WriteFile(targetFile, []byte(symFx.v2), 0o600) == nil, "write real-current")
		curPath := filepath.Join(symFx.root, symFx.group, "current")
		check(t, os.Remove(curPath) == nil && os.Symlink(targetFile, curPath) == nil, "symlink current")
		_, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, MemoriaReplayPayload{Action: "verify_pool", PoolRoot: symFx.root, Group: symFx.group}),
		})
		check(t, err != nil, "symlinked current file must be rejected")

		// Symlinked group directory inside pool_root must be rejected.
		symPool := t.TempDir()
		check(t, os.Symlink(filepath.Join(fx.root, fx.group), filepath.Join(symPool, fx.group)) == nil, "symlink group dir")
		_, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, MemoriaReplayPayload{Action: "verify_pool", PoolRoot: symPool, Group: fx.group}),
		})
		check(t, err != nil, "symlinked group dir must be rejected")

		// pool_root escaping workspace_root must be rejected.
		wsOnly := t.TempDir()
		_, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: wsOnly}, exthelper.TurnRequest{
			Payload: mustJSON(t, MemoriaReplayPayload{Action: "verify_pool", PoolRoot: fx.root, Group: fx.group}),
		})
		check(t, err != nil && strings.Contains(err.Error(), "escapes workspace root"), "workspace escape err=%v", err)
	})

	t.Run("strict_json_negative_fixtures", func(t *testing.T) {
		dupKey := []byte(`{"schema":"` + MemoriaCollectiveSchema + `","schema":"` + MemoriaCollectiveSchema + `","group":"test","previous":null,"writers":2,"counts":[0,0,0,0,24,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"registry":"` + pinnedMemoriaR1SHA + `"}`)
		upperKey := []byte(`{"Schema":"` + MemoriaCollectiveSchema + `","group":"test","previous":null,"writers":2,"counts":[0,0,0,0,24,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"registry":"` + pinnedMemoriaR1SHA + `"}`)
		unknownField := []byte(`{"schema":"` + MemoriaCollectiveSchema + `","group":"test","previous":null,"writers":2,"counts":[0,0,0,0,24,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"registry":"` + pinnedMemoriaR1SHA + `","extra":1}`)
		nullWriters := []byte(`{"schema":"` + MemoriaCollectiveSchema + `","group":"test","previous":null,"writers":null,"counts":[0,0,0,0,24,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"registry":"` + pinnedMemoriaR1SHA + `"}`)
		trailing := append(bytes.Clone(fx.s1), []byte(" {}")...)
		invalidUTF8 := append([]byte{0xff, 0xfe}, fx.s1...)
		deepNest := []byte(strings.Repeat(`{"a":`, 66) + `1` + strings.Repeat(`}`, 66))

		for name, bad := range map[string][]byte{
			"duplicate_key": dupKey, "uppercase_key": upperKey, "unknown_field": unknownField,
			"null_writers": nullWriters, "trailing_json": trailing, "invalid_utf8": invalidUTF8, "deep_nesting": deepNest,
		} {
			_, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
				Payload: mustJSON(t, MemoriaReplayPayload{
					Action: "verify_pool", Group: "test", Version: sha256Hex(bad),
					SnapshotBase64: base64.StdEncoding.EncodeToString(bad),
					RegistryBase64: base64.StdEncoding.EncodeToString(fx.r1),
				}),
			})
			check(t, err != nil, "strict JSON case %s unexpectedly succeeded", name)
		}
	})
}

func TestMemoriaScorePrecision_PositiveAndTieAbstainDissent(t *testing.T) {
	eng := NewMemoriaReplayEngine()

	// Positive unique leader with prompt rendering.
	okResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, MemoriaReplayPayload{
			Action:  "score_precision",
			Counts:  []int64{4000000, 4000100, 1999900}, // needs 3 decimals
			History: "CABAAB",
		}),
	})
	okRes := okResp.Data.(MemoriaReplayResult)
	check(t, okResp.Action == "score_precision" && okRes.Passed && !okRes.Dissent && !okRes.Abstain, "positive precision: %+v", okRes)
	check(t, okRes.Precision.Places == 3 && okRes.Precision.Leader == "B" && okRes.Precision.Unique, "precision details: %+v", okRes.Precision)
	check(t, strings.Contains(okRes.Precision.Prompt, "Last six: C A B A A B") && strings.Contains(okRes.Precision.Prompt, "B 40.001%"), "prompt: %q", okRes.Precision.Prompt)

	// Negative / precision tie -> abstain + dissent (both local and with nex_witness_review!).
	for name, counts := range map[string][]int64{
		"tie_1_1_0":     {1, 1, 0},
		"zero_evidence": {0, 0, 0},
		"large_tie":     {4000000, 4000000, 2000000},
	} {
		t.Run("local_"+name, func(t *testing.T) {
			resp, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
				Payload: mustJSON(t, MemoriaReplayPayload{Action: "score_precision", Counts: counts}),
			})
			res := resp.Data.(MemoriaReplayResult)
			check(t, err != nil && resp.Action == "abstain" && res.Abstain && res.Dissent && !res.Passed && res.Precision.Places == -1 && res.Precision.Leader == "",
				"%s: resp=%+v res=%+v err=%v", name, resp, res, err)
		})
	}

	// Fixed requested_digits=0 rounds [100,101,0] to 50%/50%/0% -> abstain + dissent!
	zeroDigits := 0
	tieFixedResp, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, MemoriaReplayPayload{Action: "score_precision", Counts: []int64{100, 101, 0}, RequestedDigits: &zeroDigits}),
	})
	check(t, err != nil && tieFixedResp.Action == "abstain" && tieFixedResp.Data.(MemoriaReplayResult).Dissent, "fixed-digit tie: %+v err=%v", tieFixedResp, err)

	// Witness review flow on precision tie submits dissent=true bound to expected_report_hash.
	const reportHash = "report-hash-precision-tie"
	var sawDissent bool
	cli := &mockSidecarClient{
		mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
			check(t, tool == "nex_witness_review", "unexpected tool %s", tool)
			check(t, args["expected_report_hash"] == reportHash && args["task_name"] == "prec-task", "args=%+v", args)
			sawDissent, _ = args["dissent"].(bool)
			return &exthelper.MCPCallResult{}, nil
		},
	}
	wResp := mustTurn(t, eng, cli, exthelper.ExecAuthEnvelope{SwarmID: "swm-m"}, exthelper.TurnRequest{
		TaskName: "prec-task",
		Payload: mustJSON(t, MemoriaReplayPayload{
			Action:             "score_precision",
			Counts:             []int64{1, 1, 0},
			ExpectedReportHash: reportHash,
		}),
	})
	wRes := wResp.Data.(MemoriaReplayResult)
	check(t, wResp.Action == "dissent" && wRes.ReviewSubmitted && wRes.Abstain && wRes.Dissent && sawDissent, "precision witness tie: %+v", wRes)

	// Invalid precision inputs fail closed.
	badDigit := 6
	for _, bad := range []MemoriaReplayPayload{
		{Action: "score_precision", Counts: []int64{1, 2}},
		{Action: "score_precision", Counts: []int64{-1, 2, 3}},
		{Action: "score_precision", Counts: []int64{12000000, 0, 1}},
		{Action: "score_precision", Counts: []int64{1, 2, 0}, RequestedDigits: &badDigit},
	} {
		_, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{Payload: mustJSON(t, bad)})
		check(t, err != nil, "invalid precision payload accepted: %+v", bad)
	}
}

func TestMemoriaEvaluateHandoff_FrozenT8AndSwappedRoom(t *testing.T) {
	eng := NewMemoriaReplayEngine()
	_, voteBytes, voteDig := makeMemoriaVoteFixture(t)
	logits := []float64{0, math.Log(3), 0}
	room0, room1, cell0, ansA := 0, 1, 0, 0

	// 1. Positive frozen T=8 handoff (default Temperature omitted -> T=8).
	resp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, MemoriaReplayPayload{
			Action:             "evaluate_handoff",
			VoteSnapshotBase64: base64.StdEncoding.EncodeToString(voteBytes),
			VoteSnapshotSHA256: voteDig,
			ExpectedSource:     pinnedMemoriaVoteSource,
			Room:               &room0,
			ExpectedRoom:       &room0,
			Cell:               &cell0,
			History:            "CCAA",
			Logits:             logits,
			ClaimedPrediction:  "A",
			Answer:             &ansA,
		}),
	})
	res := resp.Data.(MemoriaReplayResult)
	check(t, resp.Action == "evaluate_handoff" && res.Passed && !res.Dissent && res.Handoff != nil, "handoff T=8: %+v", res)
	check(t, res.Handoff.FrozenTemp && res.Handoff.Temperature == 8.0 && res.Handoff.Primary != nil, "handoff meta: %+v", res.Handoff)
	check(t, res.Handoff.Primary.Read.Prediction == "A" && res.Handoff.Primary.SwappedRoom == 1 && res.Handoff.Primary.SwappedPrediction == "B" && res.Handoff.Primary.DiffersFromSwapped,
		"handoff primary vs swapped: %+v", res.Handoff.Primary)
	check(t, *res.Handoff.CorrectCount == 1 && *res.Handoff.SwappedCorrectCount == 0 && res.Handoff.MeanLogLoss != nil, "handoff scoring: %+v", res.Handoff)

	// 2. Positive filesystem vote_snapshot_path using os.OpenRoot + O_NOFOLLOW.
	snapDir := t.TempDir()
	check(t, os.WriteFile(filepath.Join(snapDir, "votes-16.json"), voteBytes, 0o600) == nil, "write votes-16.json")
	fsResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: snapDir}, exthelper.TurnRequest{
		Payload: mustJSON(t, MemoriaReplayPayload{
			Action:             "evaluate_handoff",
			VoteSnapshotPath:   "votes-16.json",
			VoteSnapshotSHA256: voteDig,
			Room:               &room0,
			History:            "AA",
			Logits:             logits,
		}),
	})
	check(t, fsResp.Data.(MemoriaReplayResult).Passed, "fs vote_snapshot_path failed: %+v", fsResp)

	// 3. Negative swapped-room fixtures (all 4 detection vectors!).
	swappedProbs := must[MemoriaHandoffRead](t)(func() (MemoriaHandoffRead, error) {
		b, _, err := MemoriaParseVoteSnapshot(voteBytes, voteDig, "")
		if err != nil {
			return MemoriaHandoffRead{}, err
		}
		return b.Read(room1, "AA", [3]float64{0, math.Log(3), 0}, MemoriaFrozenStudentTemp)
	}()).Probabilities

	for name, payload := range map[string]MemoriaReplayPayload{
		"expected_room_swapped": {
			Action: "evaluate_handoff", VoteSnapshotBase64: base64.StdEncoding.EncodeToString(voteBytes),
			Room: &room1, ExpectedRoom: &room0, History: "AA", Logits: logits,
		},
		"cell_room_swapped": {
			Action: "evaluate_handoff", VoteSnapshotBase64: base64.StdEncoding.EncodeToString(voteBytes),
			Room: &room1, Cell: &cell0, History: "AA", Logits: logits,
		},
		"claimed_prediction_from_swapped_room": {
			Action: "evaluate_handoff", VoteSnapshotBase64: base64.StdEncoding.EncodeToString(voteBytes),
			Room: &room0, History: "AA", Logits: logits, ClaimedPrediction: "B",
		},
		"claimed_probabilities_from_swapped_room": {
			Action: "evaluate_handoff", VoteSnapshotBase64: base64.StdEncoding.EncodeToString(voteBytes),
			Room: &room0, History: "AA", Logits: logits, ClaimedProbabilities: swappedProbs[:],
		},
	} {
		t.Run("swapped_"+name, func(t *testing.T) {
			_, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{Payload: mustJSON(t, payload)})
			check(t, err != nil && strings.Contains(err.Error(), "swapped room"), "%s: err=%v", name, err)
		})
	}

	// 4. Negative vote snapshot sha256 mismatch, source mismatch, symlink, and T=0.
	_, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, MemoriaReplayPayload{
			Action: "evaluate_handoff", VoteSnapshotBase64: base64.StdEncoding.EncodeToString(voteBytes),
			VoteSnapshotSHA256: strings.Repeat("a", 64), Room: &room0, History: "AA", Logits: logits,
		}),
	})
	check(t, err != nil && strings.Contains(err.Error(), "sha256 mismatch"), "vote sha mismatch err=%v", err)

	_, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, MemoriaReplayPayload{
			Action: "evaluate_handoff", VoteSnapshotBase64: base64.StdEncoding.EncodeToString(voteBytes),
			ExpectedSource: strings.Repeat("b", 64), Room: &room0, History: "AA", Logits: logits,
		}),
	})
	check(t, err != nil && strings.Contains(err.Error(), "source mismatch"), "vote source mismatch err=%v", err)

	zeroT := 0.0
	_, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, MemoriaReplayPayload{
			Action: "evaluate_handoff", VoteSnapshotBase64: base64.StdEncoding.EncodeToString(voteBytes),
			Room: &room0, History: "AA", Logits: logits, Temperature: &zeroT,
		}),
	})
	check(t, err != nil && strings.Contains(err.Error(), "positive finite temperature"), "T=0 err=%v", err)

	// Symlinked vote_snapshot_path must be rejected.
	outsideSnap := filepath.Join(t.TempDir(), "outside.json")
	check(t, os.WriteFile(outsideSnap, voteBytes, 0o600) == nil, "write outside snap")
	check(t, os.Symlink(outsideSnap, filepath.Join(snapDir, "link.json")) == nil, "symlink snap")
	_, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: snapDir}, exthelper.TurnRequest{
		Payload: mustJSON(t, MemoriaReplayPayload{
			Action: "evaluate_handoff", VoteSnapshotPath: "link.json", Room: &room0, History: "AA", Logits: logits,
		}),
	})
	check(t, err != nil, "symlinked vote_snapshot_path must fail")
}

func TestMemoriaWitnessReview_ManagedChecksAndInterruption(t *testing.T) {
	eng := NewMemoriaReplayEngine()
	const reportHash = "report-hash-memoria-gen1"

	makeArt := func(raw []byte, digest string, truncated bool) *exthelper.MCPCallResult {
		if digest == "" {
			digest = sha256Hex(raw)
		}
		return &exthelper.MCPCallResult{
			StructuredContent: map[string]any{"content": string(raw), "digest": digest, "truncated": truncated},
		}
	}

	// 1. Exact extcheck/cli.go witness probe payload.
	probeResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: json.RawMessage(`{"checks":[{"kind":"artifact_check","inline_content":"ok","must_contain":["ok"]}],"submit_review":false}`),
	})
	probeRes := probeResp.Data.(MemoriaWitnessResult)
	check(t, probeResp.Action == "approve" && probeRes.Passed && !probeRes.Dissent, "extcheck probe: %+v", probeRes)

	// 2. Narrow capabilities: command, file_exists, json_valid, and artifact_check+path fail closed.
	submitFalse := false
	narrowResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, MemoriaReplayPayload{
			SubmitReview: &submitFalse,
			Checks: []MemoriaCheckSpec{
				{Name: "cmd", Kind: "command", Argv: []string{"echo", "nope"}},
				{Name: "file", Kind: "file_exists", Path: "go.mod"},
				{Name: "json", Kind: "json_valid", InlineContent: `{"a":1}`},
				{Name: "path_art", Kind: "artifact_check", Path: "go.mod"},
			},
		}),
	})
	narrowRes := narrowResp.Data.(MemoriaWitnessResult)
	check(t, narrowResp.Action == "dissent" && !narrowRes.Passed && narrowRes.Dissent && narrowRes.ChecksFailed == 4, "narrow checks: %+v", narrowRes)

	// 3. Managed deliverExecutableReview wire compatibility using helpers.GateWitnessPayload (match & mismatch + truncated).
	const sample = "memoria-deliverable"
	sampleDig := sha256Hex([]byte(sample))
	for _, tc := range []struct {
		name      string
		wantDig   string
		truncated bool
		wantDiss  bool
	}{
		{"match", sampleDig, false, false},
		{"mismatch", strings.Repeat("0", 64), false, true},
		{"truncated", sampleDig, true, true},
	} {
		t.Run("managed_"+tc.name, func(t *testing.T) {
			cli := &mockSidecarClient{
				mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
					switch tool {
					case "nex_artifact_read":
						return makeArt([]byte(sample), sampleDig, tc.truncated), nil
					case "nex_witness_review":
						check(t, args["expected_report_hash"] == reportHash && args["dissent"] == tc.wantDiss && args["task_name"] == "chk-task", "review args=%+v", args)
						return &exthelper.MCPCallResult{}, nil
					default:
						t.Fatalf("unexpected tool %q", tool)
						return nil, nil
					}
				},
			}
			// Marshal using helpers.GateWitnessPayload to prove 100% wire parity with deliverExecutableReview.
			r := mustTurn(t, eng, cli, exthelper.ExecAuthEnvelope{SwarmID: "swm-mem"}, exthelper.TurnRequest{
				TaskName: "chk-task",
				Payload: mustJSON(t, GateWitnessPayload{
					SwarmID:            "swm-mem",
					TaskName:           "chk-task",
					ExpectedReportHash: reportHash,
					Checks:             []GateCheckSpec{{Name: "digest", Kind: "artifact_check", Slot: "output", ExpectedSHA256: tc.wantDig}},
				}),
			})
			gr := r.Data.(MemoriaWitnessResult)
			check(t, gr.ReviewSubmitted && gr.Dissent == tc.wantDiss && r.MCPCalls == 2, "%s: resp=%+v gr=%+v", tc.name, r, gr)
		})
	}

	// 4. Interruption on BOTH sides of nex_witness_review state boundary + idempotent retry recovery.
	t.Run("interruption_and_consistent_retry", func(t *testing.T) {
		_, voteBytes, voteDig := makeMemoriaVoteFixture(t)
		room0 := 0
		turnReq := exthelper.TurnRequest{
			TaskName: "handoff-retry",
			Payload: mustJSON(t, MemoriaReplayPayload{
				Action:             "evaluate_handoff",
				ExpectedReportHash: reportHash,
				VoteSnapshotBase64: base64.StdEncoding.EncodeToString(voteBytes),
				VoteSnapshotSHA256: voteDig,
				Room:               &room0,
				History:            "AA",
				Logits:             []float64{0, math.Log(3), 0},
			}),
		}

		// Pre-call cancellation must NOT invoke nex_witness_review.
		cancelledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		preCalls := 0
		preCli := &mockSidecarClient{
			mcpHandler: func(tool string, _ map[string]any) (*exthelper.MCPCallResult, error) {
				preCalls++
				return &exthelper.MCPCallResult{}, nil
			},
		}
		preResp, err := eng.HandleTurn(cancelledCtx, preCli, exthelper.ExecAuthEnvelope{SwarmID: "swm-mem"}, turnReq)
		check(t, errors.Is(err, context.Canceled) && preResp.Action == "review_failed" && preCalls == 0 && !preResp.Data.(MemoriaReplayResult).ReviewSubmitted,
			"pre-cancel: resp=%+v err=%v calls=%d", preResp, err, preCalls)

		// Mid-RPC transient error leaves ReviewSubmitted=false; retry yields identical assessment and commits once.
		attempt := 0
		var assessments []string
		flakyCli := &mockSidecarClient{
			mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
				check(t, tool == "nex_witness_review" && args["expected_report_hash"] == reportHash, "unexpected call: %s %+v", tool, args)
				assessments = append(assessments, args["assessment"].(string))
				attempt++
				if attempt == 1 {
					return nil, errors.New("transient sidecar error")
				}
				return &exthelper.MCPCallResult{}, nil
			},
		}
		failResp, err := eng.HandleTurn(context.Background(), flakyCli, exthelper.ExecAuthEnvelope{SwarmID: "swm-mem"}, turnReq)
		check(t, err != nil && failResp.Action == "review_failed" && !failResp.Data.(MemoriaReplayResult).ReviewSubmitted, "first attempt: %+v err=%v", failResp, err)

		okResp := mustTurn(t, eng, flakyCli, exthelper.ExecAuthEnvelope{SwarmID: "swm-mem"}, turnReq)
		okRes := okResp.Data.(MemoriaReplayResult)
		check(t, okResp.Action == "approve" && okRes.ReviewSubmitted && len(assessments) == 2 && assessments[0] == assessments[1], "retry mismatch: %+v %v", okRes, assessments)
	})

	// 5. Envelope fail-closed checks (missing report hash pin, empty payload, combined action+checks, unknown action/key).
	submitTrue := true
	for name, raw := range map[string]json.RawMessage{
		"empty":              nil,
		"empty_obj":          json.RawMessage(`{}`),
		"action_and_checks":  json.RawMessage(`{"action":"score_precision","checks":[{"kind":"artifact_check","inline_content":"ok"}]}`),
		"unknown_action":     json.RawMessage(`{"action":"bogus"}`),
		"unknown_key":        json.RawMessage(`{"action":"score_precision","unknown":1}`),
		"dup_key":            json.RawMessage(`{"action":"score_precision","action":"verify_pool"}`),
		"missing_report_pin": mustJSON(t, MemoriaReplayPayload{Action: "score_precision", Counts: []int64{3, 1, 0}, SubmitReview: &submitTrue, TaskName: "t1"}),
	} {
		t.Run("envelope_"+name, func(t *testing.T) {
			_, err := eng.HandleTurn(context.Background(), &mockSidecarClient{}, exthelper.ExecAuthEnvelope{SwarmID: "swm-m"}, exthelper.TurnRequest{
				SwarmID: "swm-m", TaskName: "t1", Payload: raw,
			})
			check(t, err != nil, "envelope %s unexpectedly succeeded", name)
		})
	}
}

// Regression for gen-1 blocking dissent: untrusted artifact bytes must never supply or
// relax a trust pin, and every supplied pin must be enforced (never silently ignored).
func TestMemoriaTrustBoundary_ArtifactCannotSupplyPinsAndPinsAreEnforced(t *testing.T) {
	fx := makeMemoriaPoolFixture(t)
	eng := NewMemoriaReplayEngine()
	const reportHash = "report-hash-memoria-gen2"
	const forgedSchema = "attacker-forged-schema-v999"

	forgedSnap := must[[]byte](t)(MemoriaMarshalPoolSnapshot(forgedSchema, "test", nil, 2, [27]int64{0, 0, 0, 0, 24}, sha256Hex(fx.r1)))
	b64 := base64.StdEncoding.EncodeToString

	// runMCP serves artifact bytes via nex_artifact_read and records the submitted verdict.
	runMCP := func(t *testing.T, artifact []byte, payload MemoriaReplayPayload, ctx context.Context) (exthelper.TurnResponse, error, []mockMCPCall) {
		t.Helper()
		cli := &mockSidecarClient{mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
			switch tool {
			case "nex_artifact_read":
				return &exthelper.MCPCallResult{StructuredContent: map[string]any{"content": string(artifact), "digest": sha256Hex(artifact), "truncated": false}}, nil
			case "nex_witness_review":
				check(t, args["expected_report_hash"] == reportHash && args["task_name"] == "pool-task", "review args=%+v", args)
				return &exthelper.MCPCallResult{}, nil
			default:
				t.Fatalf("unexpected tool %q", tool)
				return nil, nil
			}
		}}
		payload.Action, payload.ExpectedReportHash = "verify_pool", reportHash
		resp, err := eng.HandleTurn(ctx, cli, exthelper.ExecAuthEnvelope{SwarmID: "swm-mem"}, exthelper.TurnRequest{TaskName: "pool-task", Payload: mustJSON(t, payload)})
		return resp, err, cli.mcpCalls
	}
	reviewDissent := func(calls []mockMCPCall) (bool, bool) {
		for _, c := range calls {
			if c.Tool == "nex_witness_review" {
				d, _ := c.Args["dissent"].(bool)
				return true, d
			}
		}
		return false, false
	}

	// Defect 1: MCP artifact forging schema (with and without a smuggled expected_schema pin)
	// and smuggled CAS pins must produce a signed DISSENT, never an approval.
	for name, artifact := range map[string][]byte{
		"forged_schema_with_expected_schema": mustJSON(t, map[string]any{"group": "test", "expected_schema": forgedSchema, "snapshot_base64": b64(forgedSnap), "registry_base64": b64(fx.r1)}),
		"forged_schema_without_pin":          mustJSON(t, map[string]any{"group": "test", "snapshot_base64": b64(forgedSnap), "registry_base64": b64(fx.r1)}),
		"smuggled_expected_previous":         mustJSON(t, map[string]any{"expected_previous": nil, "snapshot_base64": b64(fx.s1), "registry_base64": b64(fx.r1)}),
		"smuggled_expected_base":             mustJSON(t, map[string]any{"expected_base": "initial", "snapshot_base64": b64(fx.s1), "registry_base64": b64(fx.r1)}),
		"smuggled_expected_version":          mustJSON(t, map[string]any{"expected_version": fx.v1, "snapshot_base64": b64(fx.s1), "registry_base64": b64(fx.r1)}),
		"group_claim_mismatch":               mustJSON(t, map[string]any{"group": "other", "snapshot_base64": b64(fx.s1), "registry_base64": b64(fx.r1)}),
	} {
		t.Run("mcp_reject_"+name, func(t *testing.T) {
			p := MemoriaReplayPayload{}
			if name == "group_claim_mismatch" {
				p.Group = "test"
			}
			resp, err, calls := runMCP(t, artifact, p, context.Background())
			res := resp.Data.(MemoriaReplayResult)
			reviewed, dissent := reviewDissent(calls)
			check(t, err == nil && resp.Action == "dissent" && res.Dissent && !res.Passed && res.ReviewSubmitted && reviewed && dissent,
				"%s: resp=%+v err=%v calls=%+v", name, resp, err, calls)
			check(t, res.Pool == nil, "%s: rejected turn leaked pool result: %+v", name, res.Pool)
		})
	}

	// Success on the MCP path: a legitimate data-only bundle under the default pinned schema
	// approves, and a caller CAS pin is enforced against the artifact (approve, then reject).
	t.Run("mcp_success_and_caller_pin_enforced", func(t *testing.T) {
		good := mustJSON(t, map[string]any{"group": "test", "version": fx.v2, "snapshot_base64": b64(fx.s2), "registry_base64": b64(fx.r2)})
		resp, err, calls := runMCP(t, good, MemoriaReplayPayload{ExpectedPrevious: MemoriaNullableString{Present: true, Value: fx.v1}}, context.Background())
		reviewed, dissent := reviewDissent(calls)
		check(t, err == nil && resp.Action == "approve" && reviewed && !dissent && resp.Data.(MemoriaReplayResult).Pool.Version == fx.v2, "good artifact: %+v err=%v", resp, err)

		resp, err, calls = runMCP(t, good, MemoriaReplayPayload{ExpectedPrevious: MemoriaNullableString{Present: true, IsNull: true}}, context.Background())
		reviewed, dissent = reviewDissent(calls)
		check(t, err == nil && resp.Action == "dissent" && reviewed && dissent && strings.Contains(resp.Data.(MemoriaReplayResult).Error, "stale CAS previous"), "pinned previous: %+v err=%v", resp, err)
	})

	// Interrupted attempt: context cancelled before the decision becomes final must not
	// submit any review, even for a forged artifact; a retry then commits exactly one dissent.
	t.Run("mcp_interrupted_then_retry", func(t *testing.T) {
		forged := mustJSON(t, map[string]any{"snapshot_base64": b64(forgedSnap), "registry_base64": b64(fx.r1)})
		cctx, cancel := context.WithCancel(context.Background())
		cancel()
		resp, err, calls := runMCP(t, forged, MemoriaReplayPayload{}, cctx)
		reviewed, _ := reviewDissent(calls)
		check(t, errors.Is(err, context.Canceled) && resp.Action == "review_failed" && !reviewed && !resp.Data.(MemoriaReplayResult).ReviewSubmitted, "interrupted: %+v err=%v", resp, err)
		resp, err, calls = runMCP(t, forged, MemoriaReplayPayload{}, context.Background())
		reviewed, dissent := reviewDissent(calls)
		check(t, err == nil && resp.Action == "dissent" && reviewed && dissent, "retry: %+v err=%v", resp, err)
	})

	// Defect 2: initial replay (expected_base=null) must enforce expected_version and
	// expected_registry_sha256 against the replayed result instead of ignoring them.
	initial := func(version, registry string) MemoriaReplayPayload {
		return MemoriaReplayPayload{
			Action: "verify_pool", Group: "test", ExpectedBase: MemoriaNullableString{Present: true, IsNull: true},
			ExpectedVersion: version, ExpectedRegistrySHA: registry, Packets: fx.pktsV1,
		}
	}
	for name, tc := range map[string]struct {
		p       MemoriaReplayPayload
		wantErr string
	}{
		"version_mismatch":  {initial(strings.Repeat("0", 64), ""), "replayed version mismatch"},
		"registry_mismatch": {initial("", strings.Repeat("1", 64)), "replayed registry sha256 mismatch"},
		"both_mismatch":     {initial(strings.Repeat("0", 64), strings.Repeat("1", 64)), "replayed version mismatch"},
	} {
		t.Run("initial_"+name, func(t *testing.T) {
			resp, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{Payload: mustJSON(t, tc.p)})
			res := resp.Data.(MemoriaReplayResult)
			check(t, err != nil && strings.Contains(err.Error(), tc.wantErr) && resp.Action == "reject" && res.Dissent && !res.Passed, "%s: resp=%+v err=%v", name, resp, err)
		})
	}
	okResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{Payload: mustJSON(t, initial(pinnedMemoriaV1, pinnedMemoriaR1SHA))})
	check(t, okResp.Data.(MemoriaReplayResult).Passed && okResp.Data.(MemoriaReplayResult).Pool.ReplayedVersion == pinnedMemoriaV1, "initial pins match: %+v", okResp)

	// Same enforcement through the compiled CLI (--oneshot exit code is the final decision).
	binPath := filepath.Join(t.TempDir(), "nectere-memoria-replay")
	if bOut, err := exec.Command("go", "build", "-o", binPath, "../cmd/nectere-memoria-replay").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, bOut)
	}
	for _, tc := range []struct {
		p    MemoriaReplayPayload
		exit int
	}{{initial(strings.Repeat("0", 64), strings.Repeat("1", 64)), 1}, {initial(pinnedMemoriaV1, pinnedMemoriaR1SHA), 0}} {
		cmd := exec.Command(binPath, "--oneshot")
		cmd.Stdin = bytes.NewReader(mustJSON(t, exthelper.IncomingMessage{ID: "i", Type: "turn", Payload: mustJSON(t, tc.p)}))
		out, _ := cmd.Output()
		check(t, cmd.ProcessState.ExitCode() == tc.exit, "oneshot exit=%d want %d out=%s", cmd.ProcessState.ExitCode(), tc.exit, out)
	}

	// verify_chain cannot be silently ignored on non-filesystem sources.
	_, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{Payload: mustJSON(t, MemoriaReplayPayload{
		Action: "verify_pool", VerifyChain: true, SnapshotBase64: b64(fx.s2), RegistryBase64: b64(fx.r2),
	})})
	check(t, err != nil && strings.Contains(err.Error(), "verify_chain requires pool_root"), "inline verify_chain err=%v", err)

	// score_precision: artifact requested_digits is a verified claim, never the policy.
	for name, tc := range map[string]struct {
		artifact string
		wantDiss bool
	}{
		"claim_matches_auto": {`{"counts":[4000000,4000100,1999900],"requested_digits":3}`, false},
		"claim_overrides":    {`{"counts":[4000000,4000100,1999900],"requested_digits":5}`, true},
		"smuggled_policy":    {`{"counts":[1,1,0],"allow_abstain":true}`, true},
	} {
		t.Run("precision_"+name, func(t *testing.T) {
			var dissent *bool
			cli := &mockSidecarClient{mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
				if tool == "nex_artifact_read" {
					return &exthelper.MCPCallResult{StructuredContent: map[string]any{"content": tc.artifact, "digest": sha256Hex([]byte(tc.artifact)), "truncated": false}}, nil
				}
				d, _ := args["dissent"].(bool)
				dissent = &d
				return &exthelper.MCPCallResult{}, nil
			}}
			resp := mustTurn(t, eng, cli, exthelper.ExecAuthEnvelope{SwarmID: "swm-mem"}, exthelper.TurnRequest{TaskName: "prec", Payload: mustJSON(t, MemoriaReplayPayload{Action: "score_precision", ExpectedReportHash: reportHash})})
			check(t, dissent != nil && *dissent == tc.wantDiss && resp.Data.(MemoriaReplayResult).Dissent == tc.wantDiss, "%s: resp=%+v", name, resp)
		})
	}
}

func TestMemoriaCLI_FlagsOneshotNDJSONAndManifest(t *testing.T) {
	eng := NewMemoriaReplayEngine()
	_, voteBytes, voteDig := makeMemoriaVoteFixture(t)
	room0 := 0

	// 1. --version -> exit 0, "<binary> <version>".
	var out, errBuf bytes.Buffer
	code := exthelper.RunCLI("nectere-memoria-replay", eng, []string{"--version"}, strings.NewReader(""), &out, &errBuf)
	check(t, code == 0 && strings.HasPrefix(out.String(), "nectere-memoria-replay ") && len(strings.Fields(out.String())) == 2, "--version: code=%d out=%q err=%q", code, out.String(), errBuf.String())

	// 2. unknown flag -> exit 2.
	out.Reset()
	errBuf.Reset()
	code = exthelper.RunCLI("nectere-memoria-replay", eng, []string{"--unsupported-nectere-flag"}, strings.NewReader(""), &out, &errBuf)
	check(t, code == 2, "unknown flag exit = %d want 2", code)

	// 3. --oneshot bad JSON -> exit 1 with ok=false, zero_llm_tokens=true.
	out.Reset()
	errBuf.Reset()
	code = exthelper.RunCLI("nectere-memoria-replay", eng, []string{"--oneshot"}, strings.NewReader("{"), &out, &errBuf)
	check(t, code == 1, "--oneshot bad JSON exit = %d want 1", code)
	var badMsg exthelper.OutgoingMessage
	check(t, json.Unmarshal(out.Bytes(), &badMsg) == nil && !badMsg.OK && badMsg.ZeroLLMTokens && badMsg.Agent == "memoria-vote-replay", "bad msg: %+v", badMsg)

	// 4. --oneshot precision tie -> exit 1 (fail-closed abstain/dissent).
	out.Reset()
	errBuf.Reset()
	tieFrame := must[[]byte](t)(json.Marshal(exthelper.IncomingMessage{
		ID: "tie-1", Type: "turn",
		Payload: mustJSON(t, MemoriaReplayPayload{Action: "score_precision", Counts: []int64{1, 1, 0}}),
	}))
	code = exthelper.RunCLI("nectere-memoria-replay", eng, []string{"--oneshot"}, bytes.NewReader(tieFrame), &out, &errBuf)
	check(t, code == 1, "--oneshot precision tie exit = %d want 1", code)

	// 5. --oneshot valid T=8 handoff -> exit 0 and exact prediction A.
	out.Reset()
	errBuf.Reset()
	handoffFrame := must[[]byte](t)(json.Marshal(exthelper.IncomingMessage{
		ID: "h-1", Type: "turn",
		Payload: mustJSON(t, MemoriaReplayPayload{
			Action: "evaluate_handoff", VoteSnapshotBase64: base64.StdEncoding.EncodeToString(voteBytes),
			VoteSnapshotSHA256: voteDig, Room: &room0, History: "AA", Logits: []float64{0, math.Log(3), 0},
		}),
	}))
	code = exthelper.RunCLI("nectere-memoria-replay", eng, []string{"--oneshot"}, bytes.NewReader(handoffFrame), &out, &errBuf)
	check(t, code == 0, "--oneshot handoff exit = %d out=%s err=%s", code, out.String(), errBuf.String())
	var okEnv struct {
		OK            bool                `json:"ok"`
		Agent         string              `json:"agent"`
		ZeroLLMTokens bool                `json:"zero_llm_tokens"`
		Data          MemoriaReplayResult `json:"data"`
	}
	check(t, json.Unmarshal(out.Bytes(), &okEnv) == nil && okEnv.OK && okEnv.ZeroLLMTokens && okEnv.Agent == "memoria-vote-replay", "oneshot env: %+v", okEnv)
	check(t, okEnv.Data.Passed && okEnv.Data.Handoff.Primary.Read.Prediction == "A" && okEnv.Data.Handoff.Temperature == 8.0, "oneshot handoff data: %+v", okEnv.Data)

	// 6. Verify zero os/exec in transitive deps of cmd/nectere-memoria-replay.
	depsOut, err := exec.Command("go", "list", "-deps", "../cmd/nectere-memoria-replay").CombinedOutput()
	check(t, err == nil, "go list -deps: %v\n%s", err, depsOut)
	for _, dep := range strings.Fields(string(depsOut)) {
		check(t, dep != "os/exec", "cmd/nectere-memoria-replay must not depend on os/exec")
	}

	// 7. Compile and run real cmd/nectere-memoria-replay binary over NDJSON stdio.
	binPath := filepath.Join(t.TempDir(), "nectere-memoria-replay")
	if bOut, err := exec.Command("go", "build", "-o", binPath, "../cmd/nectere-memoria-replay").CombinedOutput(); err != nil {
		t.Fatalf("build cmd/nectere-memoria-replay: %v\n%s", err, bOut)
	}
	var stream bytes.Buffer
	stream.WriteString("{\n")
	enc := json.NewEncoder(&stream)
	for _, msg := range []exthelper.IncomingMessage{
		{ID: "p1", Type: "ping"},
		{ID: "t1", Type: "turn", Payload: json.RawMessage(`{"checks":[{"kind":"artifact_check","inline_content":"ok","must_contain":["ok"]}],"submit_review":false}`)},
		{ID: "t2", Type: "turn", Payload: mustJSON(t, MemoriaReplayPayload{Action: "score_precision", Counts: []int64{1, 7, 0}})},
		{ID: "s1", Type: "shutdown"},
	} {
		check(t, enc.Encode(msg) == nil, "encode stream msg")
	}
	runCmd := exec.Command(binPath)
	runCmd.Stdin = &stream
	stdout, err := runCmd.Output()
	check(t, err == nil, "run nectere-memoria-replay NDJSON: %v", err)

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
		check(t, got.ID == w.id && got.Type == w.typ && got.OK == w.ok && got.ZeroLLMTokens && got.Agent == "memoria-vote-replay", "frame %d: got=%+v want=%+v", i, got, w)
		if w.typ == "pong" {
			check(t, got.ProtocolVersion == exthelper.ProtocolVersion, "pong protocol version = %d", got.ProtocolVersion)
		}
	}
	check(t, !scan.Scan() && scan.Err() == nil, "unexpected trailing NDJSON output")

	// 8. Validate package agent.json descriptor fields required by swarm.BindExtension.
	agentRaw := must[[]byte](t)(os.ReadFile("../packages/memoria-vote-replay/agents/memoria-vote-replay/agent.json"))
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
	check(t, json.Unmarshal(agentRaw, &desc) == nil, "unmarshal agent.json")
	check(t, desc.Name == "memoria-vote-replay" && !desc.MainAgent && desc.Subagent && desc.Hidden && desc.DefaultRole == "verifier" && desc.CommandSpec.Command == "bin/nectere-memoria-replay",
		"unexpected agent.json: %+v", desc)
}
