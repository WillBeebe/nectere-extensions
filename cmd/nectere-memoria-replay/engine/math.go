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
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/WillBeebe/nectere/v2/exthelper"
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

var memoriaSymbols = [3]string{"A", "B", "C"}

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

// MemoriaCollectiveBank is a deterministic Go port of catena/memoria/shared.fari.
type MemoriaCollectiveBank struct {
	bank    [MemoriaCells]int64
	staged  [MemoriaCells]int64
	people  int64
	samples int64
	sealed  bool
}

// NewMemoriaCollectiveBank constructs an empty, unsealed 27-cell observation bank.
func NewMemoriaCollectiveBank() *MemoriaCollectiveBank { return &MemoriaCollectiveBank{} }

// MemoriaSymbolValid reports whether k is a valid symbol index in 0..2.
func MemoriaSymbolValid(k int) bool { return k >= 0 && k < 3 }

// MemoriaCollectiveAddress computes (3*a + b)*3 + k from shared.fari.
func MemoriaCollectiveAddress(a, b, k int) (int, error) {
	if !MemoriaSymbolValid(a) || !MemoriaSymbolValid(b) || !MemoriaSymbolValid(k) {
		return -1, fmt.Errorf("memoria: invalid symbol indices (%d,%d,%d)", a, b, k)
	}
	return (3*a+b)*3 + k, nil
}

// MemoriaParseHistoryContext validates a 2..6 symbol history in [ABC] and returns
// the last two symbol indices (matching share.cjs, format.cjs, and reader.cjs).
func MemoriaParseHistoryContext(history string) (int, int, error) {
	if len(history) < 2 || len(history) > 6 {
		return 0, 0, fmt.Errorf("memoria: history %q must be 2..6 symbols from ABC", history)
	}
	for i := 0; i < len(history); i++ {
		if memoriaSymbolIndex(history[i]) < 0 {
			return 0, 0, fmt.Errorf("memoria: invalid symbol %q in history %q", history[i], history)
		}
	}
	n := len(history)
	return memoriaSymbolIndex(history[n-2]), memoriaSymbolIndex(history[n-1]), nil
}

func memoriaSymbolIndex(ch byte) int {
	switch ch {
	case 'A':
		return 0
	case 'B':
		return 1
	case 'C':
		return 2
	default:
		return -1
	}
}

// Learn records one observation into a single-writer batch (max 12 observations).
func (b *MemoriaCollectiveBank) Learn(a, prev, outcome int) bool {
	if b.sealed || b.people != 0 || b.samples >= MemoriaObsPerWriter ||
		!MemoriaSymbolValid(a) || !MemoriaSymbolValid(prev) || !MemoriaSymbolValid(outcome) {
		return false
	}
	b.bank[(3*a+prev)*3+outcome]++
	b.samples++
	return true
}

// Stage loads one non-negative integer count into the staging buffer before Merge.
func (b *MemoriaCollectiveBank) Stage(i int, value int64) bool {
	if b.sealed || i < 0 || i >= MemoriaCells || value < 0 || value > MemoriaMaxCellCount {
		return false
	}
	b.staged[i] = value
	return true
}

// Merge validates all 27 staged cells sum to writers*12 before mutating bank counts.
func (b *MemoriaCollectiveBank) Merge(writers int64) bool {
	if b.sealed || b.samples != 0 || writers < 1 || writers > MemoriaMaxWriters || b.people+writers > MemoriaMaxWriters {
		return false
	}
	var sum int64
	for i := 0; i < MemoriaCells; i++ {
		sum += b.staged[i]
	}
	if sum != writers*MemoriaObsPerWriter {
		return false
	}
	for i := 0; i < MemoriaCells; i++ {
		b.bank[i] += b.staged[i]
		b.staged[i] = 0
	}
	b.people += writers
	return true
}

// Apply stages 27 counts and merges them as writers contributors (matching memory.cjs).
func (b *MemoriaCollectiveBank) Apply(counts []int64, writers int64) error {
	if len(counts) != MemoriaCells {
		return fmt.Errorf("memoria: expected %d cells, got %d", MemoriaCells, len(counts))
	}
	for i, v := range counts {
		if !b.Stage(i, v) {
			return fmt.Errorf("memoria: invalid cell count at index %d: %d", i, v)
		}
	}
	if !b.Merge(writers) {
		return fmt.Errorf("memoria: counts sum does not match %d writers * %d observations (or bank sealed/full)", writers, MemoriaObsPerWriter)
	}
	return nil
}

// Freeze seals the bank against further Learn, Stage, or Merge calls.
func (b *MemoriaCollectiveBank) Freeze() { b.sealed = true }

// Cell returns the count stored at cell index i (0..26).
func (b *MemoriaCollectiveBank) Cell(i int) int64 {
	if i < 0 || i >= MemoriaCells {
		return 0
	}
	return b.bank[i]
}

// Cells returns a copy of all 27 cell counts.
func (b *MemoriaCollectiveBank) Cells() [MemoriaCells]int64 { return b.bank }

// Contributors returns the total number of merged contributors.
func (b *MemoriaCollectiveBank) Contributors() int64 { return b.people }

// Probability computes the Laplace-smoothed probability (count+1)/(n+3) from shared.fari.
func (b *MemoriaCollectiveBank) Probability(a, prev, k int) (float64, error) {
	base, err := MemoriaCollectiveAddress(a, prev, 0)
	if err != nil {
		return 0, err
	}
	if !MemoriaSymbolValid(k) {
		return 0, fmt.Errorf("memoria: invalid outcome symbol %d", k)
	}
	n := b.bank[base] + b.bank[base+1] + b.bank[base+2]
	return float64(b.bank[base+k]+1) / float64(n+3), nil
}

// Predict returns the highest-probability symbol index with first-letter tie breaking (A>B>C).
func (b *MemoriaCollectiveBank) Predict(a, prev int) (int, error) {
	best := 0
	bestProb, err := b.Probability(a, prev, 0)
	if err != nil {
		return -1, err
	}
	for k := 1; k < 3; k++ {
		p, err := b.Probability(a, prev, k)
		if err != nil {
			return -1, err
		}
		if p > bestProb {
			best, bestProb = k, p
		}
	}
	return best, nil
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
	base, err := MemoriaCollectiveAddress(a, prev, 0)
	if err != nil {
		return MemoriaCollectiveQuery{}, err
	}
	counts := [3]int64{b.bank[base], b.bank[base+1], b.bank[base+2]}
	evidence := counts[0] + counts[1] + counts[2]
	var probs [3]float64
	for k := 0; k < 3; k++ {
		probs[k] = float64(counts[k]+1) / float64(evidence+3)
	}
	pick, err := b.Predict(a, prev)
	if err != nil {
		return MemoriaCollectiveQuery{}, err
	}
	maxCount := max(counts[0], max(counts[1], counts[2]))
	freq := 0
	for _, c := range counts {
		if c == maxCount {
			freq++
		}
	}
	unique := freq == 1
	pred := ""
	if unique {
		pred = memoriaSymbols[pick]
	}
	return MemoriaCollectiveQuery{
		Counts:        counts,
		Evidence:      evidence,
		Probabilities: probs,
		Pick:          pick,
		Unique:        unique,
		Prediction:    pred,
		Places:        MemoriaPrecisionPlaces(counts[0], counts[1], counts[2]),
	}, nil
}

// MemoriaPrecisionRate computes exact integer half-up scaled percentage from
// catena/memoria/precision/policy.fari: floor((200 * count * 10^digits + total) / (2 * total)).
func MemoriaPrecisionRate(count, total int64, digits int) (int64, error) {
	if total <= 0 || total > MemoriaMaxCellCount || count < 0 || count > total || digits < 0 || digits > 5 {
		return 0, fmt.Errorf("memoria: invalid precision rate parameters (count=%d total=%d digits=%d)", count, total, digits)
	}
	scale := memoriaPow10(digits)
	return (200*count*scale + total) / (2 * total), nil
}

// MemoriaPrecisionPlaces is an exact port of catena/memoria/precision/policy.fari:places(a,b,c).
// It returns the smallest decimal budget in 0..5 that preserves a unique leader, or -1 to abstain.
func MemoriaPrecisionPlaces(a, b, c int64) int {
	if a < 0 || b < 0 || c < 0 || a > MemoriaMaxCellCount || b > MemoriaMaxCellCount || c > MemoriaMaxCellCount {
		return -1
	}
	n := a + b + c
	if n <= 0 || n > MemoriaMaxCellCount {
		return -1
	}
	denom := 2 * n
	for d := 0; d <= 5; d++ {
		scale := memoriaPow10(d)
		x := (200*a*scale + n) / denom
		y := (200*b*scale + n) / denom
		z := (200*c*scale + n) / denom
		if (x > y && x > z) || (y > x && y > z) || (z > x && z > y) {
			return d
		}
	}
	return -1
}

// MemoriaFormatPercentages formats exact rounded percentages at digits (0..5)
// matching catena/memoria/format.cjs.
func MemoriaFormatPercentages(counts [3]int64, digits int) ([3]string, error) {
	var out [3]string
	if digits < 0 || digits > 5 {
		return out, fmt.Errorf("memoria: digits %d must be in 0..5", digits)
	}
	for _, c := range counts {
		if c < 0 || c > MemoriaMaxCellCount {
			return out, fmt.Errorf("memoria: invalid count %d", c)
		}
	}
	total := counts[0] + counts[1] + counts[2]
	if total <= 0 || total > MemoriaMaxCellCount {
		return out, fmt.Errorf("memoria: invalid total count %d", total)
	}
	for i, c := range counts {
		q, err := MemoriaPrecisionRate(c, total, digits)
		if err != nil {
			return out, err
		}
		out[i] = memoriaFormatScaledRate(q, digits)
	}
	return out, nil
}

// MemoriaFormatPrompt reproduces catena/memoria/format.cjs prompt rendering.
func MemoriaFormatPrompt(history string, counts [3]int64, digits int) (string, error) {
	if _, _, err := MemoriaParseHistoryContext(history); err != nil {
		return "", err
	}
	rates, err := MemoriaFormatPercentages(counts, digits)
	if err != nil {
		return "", err
	}
	prefix := "Recent symbols: "
	if len(history) == 6 {
		prefix = "Last six: "
	}
	spaced := strings.Join(strings.Split(history, ""), " ")
	return fmt.Sprintf("%s%s. For this context historical frequencies were A %s%%, B %s%%, C %s%%. Which symbol has the highest probability of occurring next? Answer with one letter only: A, B or C.",
		prefix, spaced, rates[0], rates[1], rates[2]), nil
}

func memoriaPow10(digits int) int64 {
	scale := int64(1)
	for range digits {
		scale *= 10
	}
	return scale
}

func memoriaFormatScaledRate(q int64, digits int) string {
	s := strconv.FormatInt(q, 10)
	if digits == 0 {
		return s
	}
	if len(s) <= digits {
		s = strings.Repeat("0", digits+1-len(s)) + s
	}
	cut := len(s) - digits
	return s[:cut] + "." + s[cut:]
}

// MemoriaVoteBank is a deterministic Go port of catena/memoria/handoff/votes.fari.
type MemoriaVoteBank struct {
	cells  [MemoriaVoteCells * 3]int64
	sealed bool
}

// NewMemoriaVoteBank constructs an empty, unsealed 288-cell teacher vote bank.
func NewMemoriaVoteBank() *MemoriaVoteBank { return &MemoriaVoteBank{} }

// MemoriaVoteAddress maps (room in 0..31, history in [ABC]{2,6}) to cell 0..287
// matching catena/memoria/handoff/reader.cjs.
func MemoriaVoteAddress(room int, history string) (int, error) {
	if room < 0 || room >= MemoriaVoteRooms {
		return -1, fmt.Errorf("memoria: invalid room %d (want 0..%d)", room, MemoriaVoteRooms-1)
	}
	a, b, err := MemoriaParseHistoryContext(history)
	if err != nil {
		return -1, err
	}
	return 9*room + 3*a + b, nil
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
	if cell < 0 || cell >= MemoriaVoteCells || !MemoriaSymbolValid(k) {
		return 0
	}
	return v.cells[cell*3+k]
}

// Support returns the total teacher votes in cell.
func (v *MemoriaVoteBank) Support(cell int) int64 {
	if cell < 0 || cell >= MemoriaVoteCells {
		return 0
	}
	base := cell * 3
	return v.cells[base] + v.cells[base+1] + v.cells[base+2]
}

// Add records n hard votes for (cell, k), enforcing votes.fari bounds.
func (v *MemoriaVoteBank) Add(cell, k int, n int64) bool {
	if v.sealed || cell < 0 || cell >= MemoriaVoteCells || !MemoriaSymbolValid(k) ||
		n < 0 || n > MemoriaVoteMaxSupport || v.Support(cell)+n > MemoriaVoteMaxSupport {
		return false
	}
	v.cells[cell*3+k] += n
	return true
}

// Freeze seals the vote bank against further mutations.
func (v *MemoriaVoteBank) Freeze() { v.sealed = true }

// Posterior computes the smoothed teacher-student posterior from votes.fari:
// posterior(cell, k, p0, p1, p2) = (p_k * (count(cell, k) + 1)) / sum_j(p_j * (count(cell, j) + 1)).
func (v *MemoriaVoteBank) Posterior(cell, k int, p0, p1, p2 float64) float64 {
	if cell < 0 || cell >= MemoriaVoteCells || !MemoriaSymbolValid(k) {
		return 0
	}
	if math.IsNaN(p0) || math.IsInf(p0, 0) || p0 < 0 ||
		math.IsNaN(p1) || math.IsInf(p1, 0) || p1 < 0 ||
		math.IsNaN(p2) || math.IsInf(p2, 0) || p2 < 0 {
		return 0
	}
	a := p0 * float64(v.Count(cell, 0)+1)
	b := p1 * float64(v.Count(cell, 1)+1)
	c := p2 * float64(v.Count(cell, 2)+1)
	total := a + b + c
	if total <= 0 || math.IsNaN(total) || math.IsInf(total, 0) {
		return 0
	}
	switch k {
	case 0:
		return a / total
	case 1:
		return b / total
	default:
		return c / total
	}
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
	cell, err := MemoriaVoteAddress(room, history)
	if err != nil {
		return MemoriaHandoffRead{}, err
	}
	p, err := MemoriaProposal(logits, temperature)
	if err != nil {
		return MemoriaHandoffRead{}, err
	}
	votes := [3]int64{v.Count(cell, 0), v.Count(cell, 1), v.Count(cell, 2)}
	probs := [3]float64{
		v.Posterior(cell, 0, p[0], p[1], p[2]),
		v.Posterior(cell, 1, p[0], p[1], p[2]),
		v.Posterior(cell, 2, p[0], p[1], p[2]),
	}
	best := 0
	for k := 1; k < 3; k++ {
		if probs[k] > probs[best] {
			best = k
		}
	}
	tieCount := 0
	for _, prob := range probs {
		if prob == probs[best] {
			tieCount++
		}
	}
	return MemoriaHandoffRead{
		Room: room, Cell: cell, History: history, Temperature: temperature,
		Votes: votes, Support: votes[0] + votes[1] + votes[2],
		Probabilities: probs, Pick: best, Prediction: memoriaSymbols[best], Tie: tieCount > 1,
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
	bank := NewMemoriaVoteBank()
	for i, row := range wire.Counts {
		if len(row) != 3 {
			return nil, MemoriaVoteSnapshotInfo{}, fmt.Errorf("memoria: invalid vote row length %d at cell %d", len(row), i)
		}
		for k, n := range row {
			if !bank.Add(i, k, n) {
				return nil, MemoriaVoteSnapshotInfo{}, fmt.Errorf("memoria: invalid vote count %d at cell %d symbol %d", n, i, k)
			}
		}
	}
	bank.Freeze()
	return bank, MemoriaVoteSnapshotInfo{Kind: *wire.Kind, Source: *wire.Source, SHA256: digest}, nil
}

// isValidMemoriaToken mirrors /^[a-z0-9][a-z0-9_-]{0,62}$/ from catena/memoria/memory.cjs.
func isValidMemoriaToken(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlnum {
			return false
		}
		if !isAlnum && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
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
