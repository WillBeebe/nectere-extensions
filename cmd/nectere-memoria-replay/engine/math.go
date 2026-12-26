// Package engine implements the deterministic zero-LLM-token Memoria collective
// vote replay verifier and managed witness engine without importing os/exec.
package engine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"unicode/utf8"

	"github.com/WillBeebe/nectere-extensions/cmd/nectere-memoria-replay/engine/internal/memreplayw5/bank"
	"github.com/WillBeebe/nectere-extensions/cmd/nectere-memoria-replay/engine/internal/memreplayw5/precision"
	"github.com/WillBeebe/nectere/sdk/exthelper"
)

const (
	// MemoriaCollectiveSchema matches catena/memoria/memory.cjs
	// ('tell-abc-v1-' + sha256(shared.fari)).
	MemoriaCollectiveSchema = "tell-abc-v1-eaf8b3fb40684c9f6c4bd9aa15f3c431c1500c30dce6e5c6a5483dd3afb5388f"
	// MemoriaVoteSnapshotKind matches catena/memoria/handoff/reader.cjs.
	MemoriaVoteSnapshotKind = "memoria-qwen3-votes-v1"
	// MemoriaMethodDomain identifies deterministic Memoria replay verdicts.
	MemoriaMethodDomain = "nectere/memoria/v1"
	// MemoriaOutputSlot is the default MCP artifact slot for witness verification.
	MemoriaOutputSlot = "output"

	// MemoriaCells is the fixed 3x3x3 collective bank cell count (shared.fari).
	MemoriaCells = 27
	// MemoriaObsPerWriter is the fixed batch size per contributor (shared.fari).
	MemoriaObsPerWriter = 12
	// MemoriaMaxWriters is the maximum contributor capacity (shared.fari).
	MemoriaMaxWriters = 1_000_000
	// MemoriaMaxCellCount is the maximum total count bound (shared.fari & policy.fari).
	MemoriaMaxCellCount = 12_000_000

	// MemoriaVoteRooms is the fixed panel room count (handoff/reader.cjs).
	MemoriaVoteRooms = 32
	// MemoriaVoteCells is 32 rooms * 9 two-symbol suffixes (handoff/votes.fari).
	MemoriaVoteCells = 288
	// MemoriaVoteMaxSupport is the per-cell support cap (handoff/votes.fari).
	MemoriaVoteMaxSupport = 1_000_000
	// MemoriaFrozenStudentTemp is the frozen validation temperature T=8 (handoff/protocol.md).
	MemoriaFrozenStudentTemp = 8.0

	memoriaAgentName           = "memoria-vote-replay"
	memoriaMaxVersionFileBytes = 128
	memoriaMaxPoolFileBytes    = exthelper.MaxProtocolLineBytes
	memoriaMaxChainDepth       = 1024
	memoriaMaxBatchQueries     = 4096
	memoriaProbTolerance       = 1e-9
)

// MemoriaNullableString distinguishes an omitted JSON field from an explicit
// JSON null (e.g. initial CAS base) or a string value.
type MemoriaNullableString struct {
	Present bool
	IsNull  bool
	Value   string
}

// IsZero reports whether the field was omitted (used by encoding/json omitzero).
func (m MemoriaNullableString) IsZero() bool { return !m.Present }

// MarshalJSON encodes an explicit null as JSON null and string values as JSON strings.
func (m MemoriaNullableString) MarshalJSON() ([]byte, error) {
	if !m.Present || m.IsNull {
		return []byte("null"), nil
	}
	return json.Marshal(m.Value)
}

// UnmarshalJSON records presence and distinguishes explicit JSON null from strings.
func (m *MemoriaNullableString) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	m.Present = true
	if bytes.Equal(trimmed, []byte("null")) {
		m.IsNull = true
		m.Value = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return err
	}
	m.IsNull = false
	m.Value = s
	return nil
}

// MemoriaCollectiveBank is a thin Go adapter backed by memreplayw5/bank.
type MemoriaCollectiveBank struct {
	state bank.CollectiveState
	init  bool
}

// NewMemoriaCollectiveBank constructs an empty, unsealed 27-cell observation bank.
func NewMemoriaCollectiveBank() *MemoriaCollectiveBank {
	st, err := bank.TryCollectiveNew()
	if err != nil {
		return &MemoriaCollectiveBank{}
	}
	return &MemoriaCollectiveBank{state: st, init: true}
}

func (b *MemoriaCollectiveBank) ensure() (bank.CollectiveState, error) {
	if b.init {
		return b.state, nil
	}
	st, err := bank.TryCollectiveNew()
	if err != nil {
		return bank.CollectiveState{}, err
	}
	b.state, b.init = st, true
	return b.state, nil
}

func safeHistoryArg(history string) (string, bool) {
	if !utf8.ValidString(history) || len(history) > 16 {
		return "", true
	}
	return history, len(history) > 6
}

func unwrapBank[T any](res bank.F5Result[T, string], err error) (T, error) {
	if err != nil {
		var zero T
		return zero, err
	}
	if !res.Ok {
		var zero T
		return zero, errors.New(res.Err)
	}
	return res.Val, nil
}

func (b *MemoriaCollectiveBank) applyBankOp(fn func(bank.CollectiveState) (bank.F5Result[bank.CollectiveState, string], error)) error {
	st, err := b.ensure()
	if err != nil {
		return err
	}
	next, err := unwrapBank(fn(st))
	if err != nil {
		return err
	}
	b.state = next
	return nil
}

// MemoriaSymbolValid reports whether k is a valid symbol index in 0..2.
func MemoriaSymbolValid(k int) bool {
	ok, err := bank.TrySymbolValid(int64(k))
	return err == nil && ok
}

// MemoriaCollectiveAddress computes (3*a + b)*3 + k from shared.fari.
func MemoriaCollectiveAddress(a, b, k int) (int, error) {
	idx, err := unwrapBank(bank.TryCollectiveAddress(int64(a), int64(b), int64(k)))
	if err != nil {
		return -1, err
	}
	return int(idx), nil
}

// MemoriaParseHistoryContext validates a 2..6 symbol history in [ABC] and returns
// the last two symbol indices (matching share.cjs, format.cjs, and reader.cjs).
func MemoriaParseHistoryContext(history string) (int, int, error) {
	arg, tooLong := safeHistoryArg(history)
	cp, err := unwrapBank(bank.TryParseHistoryContext(arg, tooLong))
	if err != nil {
		return 0, 0, fmt.Errorf("memoria: history %q invalid (%w)", history, err)
	}
	return int(cp.A), int(cp.B), nil
}

// Learn records one observation into a single-writer batch (max 12 observations).
func (b *MemoriaCollectiveBank) Learn(a, prev, outcome int) bool {
	return b.applyBankOp(func(st bank.CollectiveState) (bank.F5Result[bank.CollectiveState, string], error) {
		return bank.TryCollectiveLearn(st, int64(a), int64(prev), int64(outcome))
	}) == nil
}

// Stage loads one non-negative integer count into the staging buffer before Merge.
func (b *MemoriaCollectiveBank) Stage(i int, value int64) bool {
	return b.applyBankOp(func(st bank.CollectiveState) (bank.F5Result[bank.CollectiveState, string], error) {
		return bank.TryCollectiveStage(st, int64(i), value)
	}) == nil
}

// Merge validates all 27 staged cells sum to writers*12 before mutating bank counts.
func (b *MemoriaCollectiveBank) Merge(writers int64) bool {
	return b.applyBankOp(func(st bank.CollectiveState) (bank.F5Result[bank.CollectiveState, string], error) {
		return bank.TryCollectiveMerge(st, writers)
	}) == nil
}

// Apply stages 27 counts and merges them as writers contributors (matching memory.cjs).
func (b *MemoriaCollectiveBank) Apply(counts []int64, writers int64) error {
	wrongLen := len(counts) != MemoriaCells
	var safeCounts []int64
	if !wrongLen {
		safeCounts = counts
	}
	return b.applyBankOp(func(st bank.CollectiveState) (bank.F5Result[bank.CollectiveState, string], error) {
		return bank.TryCollectiveApply(st, safeCounts, wrongLen, int64(len(counts)), writers)
	})
}

// Freeze seals the bank against further Learn, Stage, or Merge calls.
func (b *MemoriaCollectiveBank) Freeze() {
	if st, err := b.ensure(); err == nil {
		if fz, ferr := bank.TryCollectiveFreeze(st); ferr == nil {
			b.state = fz
		}
	}
}

// Cell returns the count stored at cell index i (0..26).
func (b *MemoriaCollectiveBank) Cell(i int) int64 {
	st, err := b.ensure()
	if err != nil {
		return 0
	}
	v, err := bank.TryCollectiveCell(st, int64(i))
	if err != nil {
		return 0
	}
	return v
}

// Cells returns a copy of all 27 cell counts.
func (b *MemoriaCollectiveBank) Cells() [MemoriaCells]int64 {
	var out [MemoriaCells]int64
	if st, err := b.ensure(); err == nil {
		copy(out[:], st.Bank)
	}
	return out
}

// Contributors returns the total number of merged contributors.
func (b *MemoriaCollectiveBank) Contributors() int64 {
	if st, err := b.ensure(); err == nil {
		return st.People
	}
	return 0
}

// Probability computes the Laplace-smoothed probability (count+1)/(n+3) from shared.fari.
func (b *MemoriaCollectiveBank) Probability(a, prev, k int) (float64, error) {
	st, err := b.ensure()
	if err != nil {
		return 0, err
	}
	return unwrapBank(bank.TryCollectiveProbability(st, int64(a), int64(prev), int64(k)))
}

// Predict returns the highest-probability symbol index with first-letter tie breaking (A>B>C).
func (b *MemoriaCollectiveBank) Predict(a, prev int) (int, error) {
	st, err := b.ensure()
	if err != nil {
		return -1, err
	}
	v, err := unwrapBank(bank.TryCollectivePredict(st, int64(a), int64(prev)))
	if err != nil {
		return -1, err
	}
	return int(v), nil
}

// MemoriaCollectiveQuery summarizes counts, smoothed probabilities, and leader for a context.
type MemoriaCollectiveQuery struct {
	History       string     `json:"history,omitempty"`
	Counts        [3]int64   `json:"counts"`
	Evidence      int64      `json:"evidence"`
	Probabilities [3]float64 `json:"probabilities"`
	Pick          int        `json:"pick"`
	Unique        bool       `json:"unique"`
	Prediction    string     `json:"prediction,omitempty"`
	Places        int        `json:"places"`
}

// Query evaluates a 2-symbol context against the collective bank.
func (b *MemoriaCollectiveBank) Query(a, prev int) (MemoriaCollectiveQuery, error) {
	st, err := b.ensure()
	if err != nil {
		return MemoriaCollectiveQuery{}, err
	}
	q, err := unwrapBank(bank.TryCollectiveQuery(st, int64(a), int64(prev)))
	if err != nil {
		return MemoriaCollectiveQuery{}, err
	}
	var counts [3]int64
	var probs [3]float64
	copy(counts[:], q.Counts)
	copy(probs[:], q.Probabilities)
	return MemoriaCollectiveQuery{
		Counts: counts, Evidence: q.Evidence, Probabilities: probs,
		Pick: int(q.Pick), Unique: q.Unique, Prediction: q.Prediction,
		Places: MemoriaPrecisionPlaces(counts[0], counts[1], counts[2]),
	}, nil
}

func unwrapPrecision[T any](res precision.F5Result[T, string], err error) (T, error) {
	if err != nil {
		var zero T
		return zero, err
	}
	if !res.Ok {
		var zero T
		return zero, errors.New(res.Err)
	}
	return res.Val, nil
}

// MemoriaPrecisionRate computes exact integer half-up scaled percentage from
// catena/memoria/precision/policy.fari: floor((200 * count * 10^digits + total) / (2 * total)).
func MemoriaPrecisionRate(count, total int64, digits int) (int64, error) {
	return unwrapPrecision(precision.TryPrecisionRate(count, total, int64(digits)))
}

// MemoriaPrecisionPlaces is an exact port of catena/memoria/precision/policy.fari:places(a,b,c).
// It returns the smallest decimal budget in 0..5 that preserves a unique leader, or -1 to abstain.
func MemoriaPrecisionPlaces(a, b, c int64) int {
	p, err := precision.TryPrecisionPlaces(a, b, c)
	if err != nil {
		return -1
	}
	return int(p)
}

// MemoriaFormatPercentages formats exact rounded percentages at digits (0..5)
// matching catena/memoria/format.cjs.
func MemoriaFormatPercentages(counts [3]int64, digits int) ([3]string, error) {
	var out [3]string
	vals, err := unwrapPrecision(precision.TryFormatPercentages(counts[0], counts[1], counts[2], int64(digits)))
	if err != nil {
		return out, err
	}
	copy(out[:], vals)
	return out, nil
}

// MemoriaFormatPrompt reproduces catena/memoria/format.cjs prompt rendering.
func MemoriaFormatPrompt(history string, counts [3]int64, digits int) (string, error) {
	arg, tooLong := safeHistoryArg(history)
	return unwrapPrecision(precision.TryFormatPrompt(arg, tooLong, counts[0], counts[1], counts[2], int64(digits)))
}

// MemoriaVoteBank is a thin Go adapter backed by memreplayw5/bank.
type MemoriaVoteBank struct {
	state bank.VoteState
	init  bool
}

// NewMemoriaVoteBank constructs an empty, unsealed 288-cell teacher vote bank.
func NewMemoriaVoteBank() *MemoriaVoteBank {
	st, err := bank.TryVoteNew()
	if err != nil {
		return &MemoriaVoteBank{}
	}
	return &MemoriaVoteBank{state: st, init: true}
}

func (v *MemoriaVoteBank) ensure() (bank.VoteState, error) {
	if v.init {
		return v.state, nil
	}
	st, err := bank.TryVoteNew()
	if err != nil {
		return bank.VoteState{}, err
	}
	v.state, v.init = st, true
	return v.state, nil
}

// MemoriaVoteAddress maps (room in 0..31, history in [ABC]{2,6}) to cell 0..287
// matching catena/memoria/handoff/reader.cjs.
func MemoriaVoteAddress(room int, history string) (int, error) {
	arg, tooLong := safeHistoryArg(history)
	res, err := bank.TryVoteAddress(int64(room), arg, tooLong)
	if err != nil {
		return -1, err
	}
	if !res.Ok {
		return -1, errors.New(res.Err)
	}
	return int(res.Val), nil
}

// MemoriaProposal computes shifted Boltzmann likelihoods exp((z_k - max(z))/T)
// matching catena/memoria/handoff/reader.cjs.
func MemoriaProposal(logits [3]float64, temperature float64) ([3]float64, error) {
	var out [3]float64
	if math.IsNaN(temperature) || math.IsInf(temperature, 0) || temperature <= 0 {
		return out, fmt.Errorf("memoria: expected positive finite temperature, got %v", temperature)
	}
	for i, z := range logits {
		if math.IsNaN(z) || math.IsInf(z, 0) {
			return out, fmt.Errorf("memoria: non-finite logit at index %d", i)
		}
	}
	peak := max(logits[0], max(logits[1], logits[2]))
	for i, z := range logits {
		out[i] = math.Exp((z - peak) / temperature)
	}
	return out, nil
}

// Count returns the hard teacher vote count for (cell, symbol k).
func (v *MemoriaVoteBank) Count(cell, k int) int64 {
	st, err := v.ensure()
	if err != nil {
		return 0
	}
	c, err := bank.TryVoteCount(st, int64(cell), int64(k))
	if err != nil {
		return 0
	}
	return c
}

// Support returns the total teacher votes in cell.
func (v *MemoriaVoteBank) Support(cell int) int64 {
	st, err := v.ensure()
	if err != nil {
		return 0
	}
	s, err := bank.TryVoteSupport(st, int64(cell))
	if err != nil {
		return 0
	}
	return s
}

// Add records n hard votes for (cell, k), enforcing votes.fari bounds.
func (v *MemoriaVoteBank) Add(cell, k int, n int64) bool {
	st, err := v.ensure()
	if err != nil {
		return false
	}
	res, err := bank.TryVoteAdd(st, int64(cell), int64(k), n)
	if err != nil || !res.Ok {
		return false
	}
	v.state = res.Val
	return true
}

// Freeze seals the vote bank against further mutations.
func (v *MemoriaVoteBank) Freeze() {
	st, err := v.ensure()
	if err != nil {
		return
	}
	if fz, ferr := bank.TryVoteFreeze(st); ferr == nil {
		v.state = fz
	}
}

// Posterior computes the smoothed teacher-student posterior from votes.fari:
// posterior(cell, k, p0, p1, p2) = (p_k * (count(cell, k) + 1)) / sum_j(p_j * (count(cell, j) + 1)).
func (v *MemoriaVoteBank) Posterior(cell, k int, p0, p1, p2 float64) float64 {
	if math.IsNaN(p0) || math.IsInf(p0, 0) || math.IsNaN(p1) || math.IsInf(p1, 0) || math.IsNaN(p2) || math.IsInf(p2, 0) {
		return 0
	}
	st, err := v.ensure()
	if err != nil {
		return 0
	}
	out, err := bank.TryVotePosterior(st, int64(cell), int64(k), p0, p1, p2)
	if err != nil {
		return 0
	}
	return out
}

// MemoriaHandoffRead holds one deterministic vote-bank posterior readout.
type MemoriaHandoffRead struct {
	Room          int        `json:"room"`
	Cell          int        `json:"cell"`
	History       string     `json:"history"`
	Temperature   float64    `json:"temperature"`
	Votes         [3]int64   `json:"votes"`
	Support       int64      `json:"support"`
	Probabilities [3]float64 `json:"probabilities"`
	Pick          int        `json:"pick"`
	Prediction    string     `json:"prediction"`
	Tie           bool       `json:"tie"`
}

// Read evaluates a student's logits at temperature against the sealed vote bank
// for (room, history) with first-letter tie breaking (A>B>C).
func (v *MemoriaVoteBank) Read(room int, history string, logits [3]float64, temperature float64) (MemoriaHandoffRead, error) {
	st, err := v.ensure()
	if err != nil {
		return MemoriaHandoffRead{}, err
	}
	p, err := MemoriaProposal(logits, temperature)
	if err != nil {
		return MemoriaHandoffRead{}, err
	}
	arg, tooLong := safeHistoryArg(history)
	res, err := bank.TryVoteReadWithProposal(st, int64(room), arg, tooLong, p[0], p[1], p[2])
	if err != nil {
		return MemoriaHandoffRead{}, err
	}
	if !res.Ok {
		return MemoriaHandoffRead{}, errors.New(res.Err)
	}
	ro := res.Val
	var votes [3]int64
	var probs [3]float64
	copy(votes[:], ro.Votes)
	copy(probs[:], ro.Probabilities)
	return MemoriaHandoffRead{
		Room: int(ro.Room), Cell: int(ro.Cell), History: history, Temperature: temperature,
		Votes: votes, Support: ro.Support, Probabilities: probs,
		Pick: int(ro.Pick), Prediction: ro.Prediction, Tie: ro.Tie,
	}, nil
}

type memoriaPoolSnapshotWire struct {
	Schema   *string `json:"schema"`
	Group    *string `json:"group"`
	Previous *string `json:"previous"`
	Writers  *int64  `json:"writers"`
	Counts   []int64 `json:"counts"`
	Registry *string `json:"registry"`
}

type memoriaCanonicalPoolSnapshot struct {
	Schema   string              `json:"schema"`
	Group    string              `json:"group"`
	Previous *string             `json:"previous"`
	Writers  int64               `json:"writers"`
	Counts   [MemoriaCells]int64 `json:"counts"`
	Registry string              `json:"registry"`
}

// MemoriaMarshalPoolSnapshot serializes a collective snapshot in the exact canonical
// key order of catena/memoria/memory.cjs so SHA-256 version hashes match byte-for-byte.
func MemoriaMarshalPoolSnapshot(schema, group string, previous *string, writers int64, counts [MemoriaCells]int64, registrySHA256 string) ([]byte, error) {
	if schema == "" || !isValidMemoriaToken(group) || !isLowerHex64(registrySHA256) {
		return nil, errors.New("memoria: invalid canonical pool snapshot fields")
	}
	if previous != nil && !isLowerHex64(*previous) {
		return nil, errors.New("memoria: previous version must be lowercase 64-hex SHA-256")
	}
	bank := NewMemoriaCollectiveBank()
	if err := bank.Apply(counts[:], writers); err != nil {
		return nil, err
	}
	return json.Marshal(memoriaCanonicalPoolSnapshot{
		Schema: schema, Group: group, Previous: previous, Writers: writers, Counts: counts, Registry: registrySHA256,
	})
}

type memoriaVoteSnapshotWire struct {
	Kind   *string   `json:"kind"`
	Source *string   `json:"source"`
	Counts [][]int64 `json:"counts"`
}

type memoriaCanonicalVoteSnapshot struct {
	Kind   string                     `json:"kind"`
	Source string                     `json:"source"`
	Counts [MemoriaVoteCells][3]int64 `json:"counts"`
}

// MemoriaVoteSnapshotInfo holds verified digest and source metadata for a vote bank snapshot.
type MemoriaVoteSnapshotInfo struct {
	Kind   string `json:"kind"`
	Source string `json:"source"`
	SHA256 string `json:"sha256"`
}

// MemoriaMarshalVoteSnapshot serializes a teacher vote bank in the exact canonical
// format of catena/memoria/handoff/reader.cjs (including trailing newline).
func MemoriaMarshalVoteSnapshot(bank *MemoriaVoteBank, source string) ([]byte, error) {
	if bank == nil {
		return nil, errors.New("memoria: nil vote bank")
	}
	if !isLowerHex64(source) {
		return nil, errors.New("memoria: vote snapshot source must be lowercase 64-hex SHA-256")
	}
	var counts [MemoriaVoteCells][3]int64
	for i := 0; i < MemoriaVoteCells; i++ {
		counts[i] = [3]int64{bank.Count(i, 0), bank.Count(i, 1), bank.Count(i, 2)}
	}
	raw, err := json.Marshal(memoriaCanonicalVoteSnapshot{Kind: MemoriaVoteSnapshotKind, Source: source, Counts: counts})
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// MemoriaParseVoteSnapshot strictly verifies a serialized teacher vote bank snapshot's
// digest, schema, source hash, and 288x3 bounded vote counts.
func MemoriaParseVoteSnapshot(raw []byte, expectedSHA256, expectedSource string) (*MemoriaVoteBank, MemoriaVoteSnapshotInfo, error) {
	if len(raw) == 0 {
		return nil, MemoriaVoteSnapshotInfo{}, errors.New("memoria: empty vote snapshot")
	}
	digest := sha256Hex(raw)
	if expectedSHA256 != "" {
		if !isLowerHex64(expectedSHA256) {
			return nil, MemoriaVoteSnapshotInfo{}, errors.New("memoria: expected vote_snapshot_sha256 must be lowercase 64-hex SHA-256")
		}
		if digest != expectedSHA256 {
			return nil, MemoriaVoteSnapshotInfo{}, fmt.Errorf("memoria: vote snapshot sha256 mismatch: got %s want %s", digest, expectedSHA256)
		}
	}
	var wire memoriaVoteSnapshotWire
	if err := memoriaStrictDecode(raw, &wire, false, nil); err != nil {
		return nil, MemoriaVoteSnapshotInfo{}, fmt.Errorf("memoria: invalid vote snapshot JSON: %w", err)
	}
	if wire.Kind == nil || *wire.Kind != MemoriaVoteSnapshotKind {
		return nil, MemoriaVoteSnapshotInfo{}, fmt.Errorf("memoria: vote snapshot kind must be %q", MemoriaVoteSnapshotKind)
	}
	if wire.Source == nil || !isLowerHex64(*wire.Source) {
		return nil, MemoriaVoteSnapshotInfo{}, errors.New("memoria: vote snapshot source must be lowercase 64-hex SHA-256")
	}
	if expectedSource != "" {
		if !isLowerHex64(expectedSource) {
			return nil, MemoriaVoteSnapshotInfo{}, errors.New("memoria: expected_source must be lowercase 64-hex SHA-256")
		}
		if *wire.Source != expectedSource {
			return nil, MemoriaVoteSnapshotInfo{}, fmt.Errorf("memoria: vote snapshot source mismatch: got %s want %s", *wire.Source, expectedSource)
		}
	}
	if len(wire.Counts) != MemoriaVoteCells {
		return nil, MemoriaVoteSnapshotInfo{}, fmt.Errorf("memoria: expected %d vote cells, got %d", MemoriaVoteCells, len(wire.Counts))
	}
	flat := make([]int64, 0, MemoriaVoteCells*3)
	wrongShape := len(wire.Counts) != MemoriaVoteCells
	if !wrongShape {
		for _, row := range wire.Counts {
			if len(row) != 3 {
				wrongShape = true
				break
			}
			flat = append(flat, row[0], row[1], row[2])
		}
	}
	if wrongShape {
		flat = nil
	}
	loadRes, lerr := bank.TryVoteLoadSnapshotRows(flat, wrongShape)
	if lerr != nil {
		return nil, MemoriaVoteSnapshotInfo{}, lerr
	}
	if !loadRes.Ok {
		return nil, MemoriaVoteSnapshotInfo{}, errors.New(loadRes.Err)
	}
	return &MemoriaVoteBank{state: loadRes.Val, init: true}, MemoriaVoteSnapshotInfo{Kind: *wire.Kind, Source: *wire.Source, SHA256: digest}, nil
}

// isValidMemoriaToken mirrors /^[a-z0-9][a-z0-9_-]{0,62}$/ from catena/memoria/memory.cjs.
func isValidMemoriaToken(s string) bool {
	empty := len(s) == 0
	tooLong := !utf8.ValidString(s) || len(s) > 63
	arg := ""
	if !tooLong {
		arg = s
	}
	ok, err := bank.TryIsValidToken(arg, empty, tooLong)
	return err == nil && ok
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func isLowerHex64(s string) bool {
	lenOK := len(s) == 64 && utf8.ValidString(s)
	arg := ""
	if lenOK {
		arg = s
	}
	ok, err := bank.TryIsLowerHex64(arg, lenOK)
	return err == nil && ok
}

func memoriaDecodeEnvelope(data []byte, dst any) error {
	return memoriaStrictDecode(data, dst, true, nil)
}

func memoriaStrictDecode(data []byte, dst any, allowAllNulls bool, nullableTopKeys map[string]bool) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := memoriaValidateJSONValue(dec, tok, 0, allowAllNulls, nullableTopKeys); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func memoriaValidateJSONValue(dec *json.Decoder, tok json.Token, depth int, allowNull bool, nullableTopKeys map[string]bool) error {
	if depth > 64 {
		return errors.New("JSON nesting exceeds 64 levels")
	}
	if tok == nil {
		if allowNull {
			return nil
		}
		return errors.New("null values are not allowed")
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kt.(string)
			if !ok {
				return errors.New("object key must be a string")
			}
			if key != strings.ToLower(key) || seen[key] {
				return fmt.Errorf("duplicate or non-lowercase JSON key %q", key)
			}
			seen[key] = true
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			childAllowNull := allowNull || (depth == 0 && nullableTopKeys[key])
			if err := memoriaValidateJSONValue(dec, vt, depth+1, childAllowNull, nil); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		for dec.More() {
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := memoriaValidateJSONValue(dec, vt, depth+1, allowNull, nil); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return nil
}
