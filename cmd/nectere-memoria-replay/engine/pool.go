package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/WillBeebe/nectere/v2/exthelper"
)

type memoriaVerifiedSnapshot struct {
	version        string
	schema         string
	group          string
	previous       *string
	writers        int64
	counts         [MemoriaCells]int64
	registrySHA256 string
	writerIDs      []string
	idSet          map[string]struct{}
	bank           *MemoriaCollectiveBank
}

// executeVerifyPool verifies a Memoria pool snapshot and optionally replays packets.
//
// Trust boundary: every pin (expected_schema, expected_version, expected_previous,
// expected_base, expected_registry_sha256, group, verify_chain) comes ONLY from the
// caller's turn payload. Bytes read from an untrusted worker artifact are data to be
// verified against those pins; they can never supply or relax a pin. Every pin that
// is supplied is enforced or the turn fails closed (no pin is silently ignored).
func executeVerifyPool(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, wsRoot string, payload MemoriaReplayPayload) (*MemoriaPoolResult, int, error) {
	// Fixed once from the trusted payload; never reassigned from artifact bytes.
	expectedSchema := firstNonEmpty(payload.ExpectedSchema, MemoriaCollectiveSchema)
	if payload.ExpectedVersion != "" && !isLowerHex64(payload.ExpectedVersion) {
		return nil, 0, errors.New("memoria: expected_version must be lowercase 64-hex SHA-256")
	}
	if payload.ExpectedRegistrySHA != "" && !isLowerHex64(payload.ExpectedRegistrySHA) {
		return nil, 0, errors.New("memoria: expected_registry_sha256 must be lowercase 64-hex SHA-256")
	}

	hasFS := strings.TrimSpace(payload.PoolRoot) != ""
	hasInlineSnap := len(bytes.TrimSpace(payload.Snapshot)) > 0 || strings.TrimSpace(payload.SnapshotBase64) != ""
	if hasFS && hasInlineSnap {
		return nil, 0, errors.New("memoria: specify either pool_root or inline snapshot, not both")
	}
	if payload.VerifyChain && !hasFS {
		return nil, 0, errors.New("memoria: verify_chain requires pool_root (ancestor snapshots are not available from inline or artifact sources)")
	}

	var mcpCalls int
	var snap *memoriaVerifiedSnapshot
	var chainDepth int
	var err error
	group := strings.TrimSpace(payload.Group)

	switch {
	case hasFS:
		if !isValidMemoriaToken(group) {
			return nil, 0, fmt.Errorf("memoria: invalid group token %q", payload.Group)
		}
		snap, chainDepth, err = verifyPoolFromFS(wsRoot, payload.PoolRoot, group, expectedSchema, payload)
		if err != nil {
			return nil, 0, err
		}
	case hasInlineSnap:
		snap, err = verifyPoolInline(group, expectedSchema, payload)
		if err != nil {
			return nil, 0, err
		}
		group = snap.group
	case len(payload.Packets) > 0 && payload.ExpectedBase.Present && (payload.ExpectedBase.IsNull || payload.ExpectedBase.Value == "initial"):
		if !isValidMemoriaToken(group) {
			return nil, 0, fmt.Errorf("memoria: invalid group token %q", payload.Group)
		}
	case client != nil && taskName != "":
		var raw []byte
		raw, mcpCalls, err = readVerifiedMCPArtifact(ctx, client, swarmID, taskName, firstNonEmpty(payload.Slot, MemoriaOutputSlot))
		if err != nil {
			return nil, mcpCalls, err
		}
		// Untrusted data-only bundle. Trust pins (expected_schema, expected_previous,
		// expected_base, expected_version, expected_registry_sha256, ...) are NOT
		// fields here, so DisallowUnknownFields rejects any artifact that tries to
		// smuggle them in (fail closed). group/version are claims checked against
		// the verified snapshot and any caller pin, never used to relax a pin.
		var bundle struct {
			Group          string                `json:"group,omitempty"`
			Version        string                `json:"version,omitempty"`
			Snapshot       json.RawMessage       `json:"snapshot,omitempty"`
			SnapshotBase64 string                `json:"snapshot_base64,omitempty"`
			Registry       json.RawMessage       `json:"registry,omitempty"`
			RegistryBase64 string                `json:"registry_base64,omitempty"`
			Packets        []MemoriaWriterPacket `json:"packets,omitempty"`
		}
		if err := memoriaDecodeEnvelope(raw, &bundle); err != nil {
			return nil, mcpCalls, fmt.Errorf("memoria: parse pool artifact bundle: %w", err)
		}
		if bundle.Group != "" && group != "" && bundle.Group != group {
			return nil, mcpCalls, fmt.Errorf("memoria: artifact group claim %q mismatches pinned group %q", bundle.Group, group)
		}
		if bundle.Version != "" && payload.Version != "" && bundle.Version != payload.Version {
			return nil, mcpCalls, fmt.Errorf("memoria: artifact version claim %q mismatches pinned version %q", bundle.Version, payload.Version)
		}
		if len(payload.Packets) > 0 && len(bundle.Packets) > 0 {
			return nil, mcpCalls, errors.New("memoria: packets supplied by both payload and artifact (ambiguous)")
		}
		sub := payload
		sub.Version = firstNonEmpty(payload.Version, bundle.Version)
		sub.Snapshot, sub.SnapshotBase64 = bundle.Snapshot, bundle.SnapshotBase64
		sub.Registry, sub.RegistryBase64 = bundle.Registry, bundle.RegistryBase64
		if len(sub.Packets) == 0 {
			sub.Packets = bundle.Packets
		}
		claimedGroup := firstNonEmpty(group, bundle.Group)
		snap, err = verifyPoolInline(claimedGroup, expectedSchema, sub)
		if err != nil {
			return nil, mcpCalls, err
		}
		// Only data (version, snapshot, registry, packets) is taken from the artifact;
		// pins on payload remain exactly as the trusted caller supplied them.
		group = snap.group
		payload.Version, payload.Packets = sub.Version, sub.Packets
	default:
		return nil, 0, errors.New("memoria: verify_pool requires pool_root, inline snapshot+registry, or authenticated MCP artifact")
	}

	if payload.ExpectedBase.Present {
		actualBase := ""
		if snap != nil {
			actualBase = snap.version
		}
		if err := checkMemoriaCAS("CAS base", actualBase, payload.ExpectedBase); err != nil {
			return nil, mcpCalls, err
		}
	}

	bank := NewMemoriaCollectiveBank()
	seenIDs := make(map[string]struct{})
	res := &MemoriaPoolResult{Group: group, Schema: expectedSchema, ChainDepth: chainDepth}
	var prevForReplay *string
	if snap != nil {
		if payload.ExpectedVersion != "" && snap.version != payload.ExpectedVersion {
			return nil, mcpCalls, fmt.Errorf("memoria: version mismatch: got %s want %s", snap.version, payload.ExpectedVersion)
		}
		if payload.ExpectedRegistrySHA != "" && snap.registrySHA256 != payload.ExpectedRegistrySHA {
			return nil, mcpCalls, fmt.Errorf("memoria: registry sha256 mismatch: got %s want %s", snap.registrySHA256, payload.ExpectedRegistrySHA)
		}
		if payload.ExpectedPrevious.Present {
			actualPrev := ""
			if snap.previous != nil {
				actualPrev = *snap.previous
			}
			if err := checkMemoriaCAS("CAS previous", actualPrev, payload.ExpectedPrevious); err != nil {
				return nil, mcpCalls, err
			}
		}
		if err := bank.Apply(snap.counts[:], snap.writers); err != nil {
			return nil, mcpCalls, err
		}
		for id := range snap.idSet {
			seenIDs[id] = struct{}{}
		}
		res.Version, res.Previous, res.RegistrySHA256 = snap.version, snap.previous, snap.registrySHA256
		res.Writers, res.WriterIDs, res.Counts = snap.writers, slices.Clone(snap.writerIDs), snap.counts
		vCopy := snap.version
		prevForReplay = &vCopy
	} else if payload.ExpectedPrevious.Present {
		if err := checkMemoriaCAS("CAS previous", "", payload.ExpectedPrevious); err != nil {
			return nil, mcpCalls, err
		}
	}

	if len(payload.Packets) > 0 {
		for idx, pkt := range payload.Packets {
			if pkt.Schema != expectedSchema {
				return nil, mcpCalls, fmt.Errorf("memoria: packet %d schema mismatch: got %q want %q", idx, pkt.Schema, expectedSchema)
			}
			if pkt.Group != group {
				return nil, mcpCalls, fmt.Errorf("memoria: packet %d group mismatch: got %q want %q", idx, pkt.Group, group)
			}
			if !isValidMemoriaToken(pkt.ID) {
				return nil, mcpCalls, fmt.Errorf("memoria: packet %d invalid writer id %q", idx, pkt.ID)
			}
			if _, dup := seenIDs[pkt.ID]; dup {
				return nil, mcpCalls, fmt.Errorf("memoria: duplicate writer %q", pkt.ID)
			}
			if err := bank.Apply(pkt.Counts, 1); err != nil {
				return nil, mcpCalls, fmt.Errorf("memoria: packet %d (%s): %w", idx, pkt.ID, err)
			}
			seenIDs[pkt.ID] = struct{}{}
		}
		sortedIDs := make([]string, 0, len(seenIDs))
		for id := range seenIDs {
			sortedIDs = append(sortedIDs, id)
		}
		slices.Sort(sortedIDs)
		regBytes, err := json.Marshal(sortedIDs)
		if err != nil {
			return nil, mcpCalls, err
		}
		regSHA := sha256Hex(regBytes)
		snapBytes, err := MemoriaMarshalPoolSnapshot(expectedSchema, group, prevForReplay, bank.Contributors(), bank.Cells(), regSHA)
		if err != nil {
			return nil, mcpCalls, err
		}
		res.PacketsReplayed = len(payload.Packets)
		res.ReplayedVersion = sha256Hex(snapBytes)
		res.ReplayedRegistrySHA = regSHA
		res.ReplayedWriters = bank.Contributors()
		res.Counts = bank.Cells()
		res.WriterIDs = sortedIDs
	}

	// With no prior snapshot (initial replay) the only state that version and
	// registry pins can bind to is the replayed result. Enforce them; never ignore.
	if snap == nil {
		if len(payload.Packets) == 0 {
			return nil, mcpCalls, errors.New("memoria: no snapshot and no packets to verify")
		}
		if payload.ExpectedVersion != "" && res.ReplayedVersion != payload.ExpectedVersion {
			return nil, mcpCalls, fmt.Errorf("memoria: replayed version mismatch: got %s want %s", res.ReplayedVersion, payload.ExpectedVersion)
		}
		if payload.ExpectedRegistrySHA != "" && res.ReplayedRegistrySHA != payload.ExpectedRegistrySHA {
			return nil, mcpCalls, fmt.Errorf("memoria: replayed registry sha256 mismatch: got %s want %s", res.ReplayedRegistrySHA, payload.ExpectedRegistrySHA)
		}
	}

	bank.Freeze()
	if h := strings.TrimSpace(payload.History); h != "" {
		a, b, err := MemoriaParseHistoryContext(h)
		if err != nil {
			return nil, mcpCalls, err
		}
		q, err := bank.Query(a, b)
		if err != nil {
			return nil, mcpCalls, err
		}
		q.History = h
		res.Query = &q
	}
	return res, mcpCalls, nil
}

func checkMemoriaCAS(label, actual string, expected MemoriaNullableString) error {
	if expected.IsNull || expected.Value == "initial" {
		if actual != "" {
			return fmt.Errorf("memoria: stale %s: expected initial (null), got %s", label, actual)
		}
		return nil
	}
	if !isLowerHex64(expected.Value) {
		return fmt.Errorf("memoria: invalid %s expectation %q (want null, \"initial\", or 64-hex SHA-256)", label, expected.Value)
	}
	if actual != expected.Value {
		if actual == "" {
			return fmt.Errorf("memoria: stale %s: got initial (null) want %s", label, expected.Value)
		}
		return fmt.Errorf("memoria: stale %s: got %s want %s", label, actual, expected.Value)
	}
	return nil
}

func verifyPoolFromFS(wsRoot, poolRootPath, group, expectedSchema string, payload MemoriaReplayPayload) (*memoriaVerifiedSnapshot, int, error) {
	root, err := openSafePoolRoot(wsRoot, poolRootPath)
	if err != nil {
		return nil, 0, err
	}
	defer root.Close()

	gInfo, err := root.Lstat(group)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && len(payload.Packets) > 0 && payload.Version == "" &&
			payload.ExpectedBase.Present && (payload.ExpectedBase.IsNull || payload.ExpectedBase.Value == "initial") {
			return nil, 0, nil
		}
		return nil, 0, fmt.Errorf("memoria: stat group %q: %w", group, err)
	}
	if gInfo.Mode()&os.ModeSymlink != 0 || !gInfo.IsDir() {
		return nil, 0, fmt.Errorf("memoria: group %q must be a regular directory", group)
	}
	groupRoot, err := root.OpenRoot(group)
	if err != nil {
		return nil, 0, fmt.Errorf("memoria: open group root %q: %w", group, err)
	}
	defer groupRoot.Close()

	version := strings.TrimSpace(payload.Version)
	if version == "" {
		curRaw, rerr := readBoundedRegularFile(groupRoot, "current", memoriaMaxVersionFileBytes)
		if rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) && len(payload.Packets) > 0 &&
				payload.ExpectedBase.Present && (payload.ExpectedBase.IsNull || payload.ExpectedBase.Value == "initial") {
				return nil, 0, nil
			}
			return nil, 0, fmt.Errorf("memoria: read current version: %w", rerr)
		}
		version = string(curRaw)
	}
	if !isLowerHex64(version) {
		return nil, 0, fmt.Errorf("memoria: invalid version digest %q", version)
	}

	head, err := loadAndVerifyFSVersion(groupRoot, group, version, expectedSchema)
	if err != nil {
		return nil, 0, err
	}
	depth := 1
	if payload.VerifyChain {
		seen := map[string]struct{}{head.version: {}}
		child := head
		for child.previous != nil {
			if depth >= memoriaMaxChainDepth {
				return nil, depth, fmt.Errorf("memoria: pool chain exceeds max depth %d", memoriaMaxChainDepth)
			}
			prevVer := *child.previous
			if _, loop := seen[prevVer]; loop {
				return nil, depth, fmt.Errorf("memoria: cycle detected in pool history at %s", prevVer)
			}
			seen[prevVer] = struct{}{}
			parent, perr := loadAndVerifyFSVersion(groupRoot, group, prevVer, expectedSchema)
			if perr != nil {
				return nil, depth, fmt.Errorf("memoria: ancestor %s: %w", prevVer, perr)
			}
			if err := verifyMemoriaPoolTransition(parent, child); err != nil {
				return nil, depth, err
			}
			child = parent
			depth++
		}
	}
	return head, depth, nil
}

func loadAndVerifyFSVersion(groupRoot *os.Root, group, version, expectedSchema string) (*memoriaVerifiedSnapshot, error) {
	snapRaw, err := readBoundedRegularFile(groupRoot, version+".json", memoriaMaxPoolFileBytes)
	if err != nil {
		return nil, fmt.Errorf("memoria: read snapshot %s.json: %w", version, err)
	}
	if got := sha256Hex(snapRaw); got != version {
		return nil, fmt.Errorf("memoria: snapshot sha256 mismatch: got %s want %s", got, version)
	}
	idsRaw, err := readBoundedRegularFile(groupRoot, version+".ids", memoriaMaxPoolFileBytes)
	if err != nil {
		return nil, fmt.Errorf("memoria: read registry %s.ids: %w", version, err)
	}
	return verifyPoolSnapshotBytes(version, group, expectedSchema, snapRaw, idsRaw)
}

func verifyMemoriaPoolTransition(parent, child *memoriaVerifiedSnapshot) error {
	if child.writers <= parent.writers {
		return fmt.Errorf("memoria: non-monotonic writers from %s (%d) to %s (%d)", parent.version, parent.writers, child.version, child.writers)
	}
	for id := range parent.idSet {
		if _, ok := child.idSet[id]; !ok {
			return fmt.Errorf("memoria: writer %q disappeared between %s and %s", id, parent.version, child.version)
		}
	}
	var deltaSum int64
	for i := 0; i < MemoriaCells; i++ {
		if child.counts[i] < parent.counts[i] {
			return fmt.Errorf("memoria: cell %d count decreased between %s and %s", i, parent.version, child.version)
		}
		deltaSum += child.counts[i] - parent.counts[i]
	}
	if deltaSum != (child.writers-parent.writers)*MemoriaObsPerWriter {
		return fmt.Errorf("memoria: count delta %d != writer delta %d * %d", deltaSum, child.writers-parent.writers, MemoriaObsPerWriter)
	}
	return nil
}

func verifyPoolInline(group, expectedSchema string, payload MemoriaReplayPayload) (*memoriaVerifiedSnapshot, error) {
	snapRaw, err := decodeInlineOrBase64(payload.Snapshot, payload.SnapshotBase64, "snapshot")
	if err != nil {
		return nil, err
	}
	idsRaw, err := decodeInlineOrBase64(payload.Registry, payload.RegistryBase64, "registry")
	if err != nil {
		return nil, err
	}
	actualVersion := sha256Hex(snapRaw)
	if v := strings.TrimSpace(payload.Version); v != "" {
		if !isLowerHex64(v) {
			return nil, fmt.Errorf("memoria: invalid version digest %q", v)
		}
		if actualVersion != v {
			return nil, fmt.Errorf("memoria: snapshot sha256 mismatch: got %s want %s", actualVersion, v)
		}
	}
	return verifyPoolSnapshotBytes(actualVersion, group, expectedSchema, snapRaw, idsRaw)
}

func verifyPoolSnapshotBytes(version, expectedGroup, expectedSchema string, snapRaw, idsRaw []byte) (*memoriaVerifiedSnapshot, error) {
	if got := sha256Hex(snapRaw); got != version {
		return nil, fmt.Errorf("memoria: snapshot sha256 mismatch: got %s want %s", got, version)
	}
	var wire memoriaPoolSnapshotWire
	if err := memoriaStrictDecode(snapRaw, &wire, false, map[string]bool{"previous": true}); err != nil {
		return nil, fmt.Errorf("memoria: invalid snapshot JSON: %w", err)
	}
	if wire.Schema == nil || *wire.Schema != expectedSchema {
		gotSchema := ""
		if wire.Schema != nil {
			gotSchema = *wire.Schema
		}
		return nil, fmt.Errorf("memoria: schema mismatch: got %q want %q", gotSchema, expectedSchema)
	}
	if wire.Group == nil || !isValidMemoriaToken(*wire.Group) {
		return nil, errors.New("memoria: invalid or missing snapshot group")
	}
	if expectedGroup != "" && *wire.Group != expectedGroup {
		return nil, fmt.Errorf("memoria: group mismatch: got %q want %q", *wire.Group, expectedGroup)
	}
	if wire.Previous != nil && !isLowerHex64(*wire.Previous) {
		return nil, fmt.Errorf("memoria: invalid previous version digest %q", *wire.Previous)
	}
	if wire.Writers == nil {
		return nil, errors.New("memoria: missing writers count")
	}
	if wire.Registry == nil || !isLowerHex64(*wire.Registry) {
		return nil, errors.New("memoria: invalid or missing registry sha256 digest")
	}
	bank := NewMemoriaCollectiveBank()
	if err := bank.Apply(wire.Counts, *wire.Writers); err != nil {
		return nil, err
	}
	bank.Freeze()

	if len(idsRaw) == 0 {
		return nil, errors.New("memoria: missing registry (.ids) content")
	}
	if gotReg := sha256Hex(idsRaw); gotReg != *wire.Registry {
		return nil, fmt.Errorf("memoria: registry .ids sha256 mismatch: got %s want %s", gotReg, *wire.Registry)
	}
	var ids []string
	if err := memoriaStrictDecode(idsRaw, &ids, false, nil); err != nil {
		return nil, fmt.Errorf("memoria: invalid registry .ids JSON: %w", err)
	}
	idSet := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if !isValidMemoriaToken(id) {
			return nil, fmt.Errorf("memoria: invalid writer id %q in registry", id)
		}
		if _, dup := idSet[id]; dup {
			return nil, fmt.Errorf("memoria: duplicate writer %q in registry", id)
		}
		idSet[id] = struct{}{}
	}
	if int64(len(ids)) != bank.Contributors() {
		return nil, fmt.Errorf("memoria: registry size %d != snapshot writers %d", len(ids), bank.Contributors())
	}
	var prevCopy *string
	if wire.Previous != nil {
		p := *wire.Previous
		prevCopy = &p
	}
	return &memoriaVerifiedSnapshot{
		version: version, schema: *wire.Schema, group: *wire.Group, previous: prevCopy,
		writers: bank.Contributors(), counts: bank.Cells(), registrySHA256: *wire.Registry,
		writerIDs: ids, idSet: idSet, bank: bank,
	}, nil
}

func executeScorePrecision(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName string, payload MemoriaReplayPayload) (*MemoriaPrecisionResult, int, error) {
	countsSlice := payload.Counts
	requestedDigits := payload.RequestedDigits
	history := strings.TrimSpace(payload.History)
	mcpCalls := 0
	// claimedDigits is an untrusted artifact claim: it is verified against the
	// effective policy (payload pin or auto places) and can never set the policy.
	var claimedDigits *int

	if len(countsSlice) == 0 && client != nil && taskName != "" {
		raw, calls, err := readVerifiedMCPArtifact(ctx, client, swarmID, taskName, firstNonEmpty(payload.Slot, MemoriaOutputSlot))
		mcpCalls = calls
		if err != nil {
			return nil, mcpCalls, err
		}
		var art struct {
			Counts          []int64 `json:"counts"`
			RequestedDigits *int    `json:"requested_digits,omitempty"`
			History         string  `json:"history,omitempty"`
		}
		if err := memoriaDecodeEnvelope(raw, &art); err != nil {
			return nil, mcpCalls, fmt.Errorf("memoria: parse precision artifact: %w", err)
		}
		countsSlice = art.Counts
		claimedDigits = art.RequestedDigits
		if artHistory := strings.TrimSpace(art.History); artHistory != "" {
			if history != "" && history != artHistory {
				return nil, mcpCalls, fmt.Errorf("memoria: artifact history claim %q mismatches pinned history %q", artHistory, history)
			}
			history = artHistory
		}
	}

	if len(countsSlice) != 3 {
		return nil, mcpCalls, fmt.Errorf("memoria: score_precision requires 3 counts [a,b,c], got %d", len(countsSlice))
	}
	counts := [3]int64{countsSlice[0], countsSlice[1], countsSlice[2]}
	for i, c := range counts {
		if c < 0 || c > MemoriaMaxCellCount {
			return nil, mcpCalls, fmt.Errorf("memoria: count[%d]=%d out of range 0..%d", i, c, MemoriaMaxCellCount)
		}
	}
	total := counts[0] + counts[1] + counts[2]
	if total > MemoriaMaxCellCount {
		return nil, mcpCalls, fmt.Errorf("memoria: total counts %d exceeds max %d", total, MemoriaMaxCellCount)
	}
	if requestedDigits != nil && (*requestedDigits < 0 || *requestedDigits > 5) {
		return nil, mcpCalls, fmt.Errorf("memoria: requested_digits %d must be in 0..5", *requestedDigits)
	}
	if history != "" {
		if _, _, err := MemoriaParseHistoryContext(history); err != nil {
			return nil, mcpCalls, err
		}
	}

	autoPlaces := MemoriaPrecisionPlaces(counts[0], counts[1], counts[2])
	places := autoPlaces
	if requestedDigits != nil {
		places = *requestedDigits
	}
	if claimedDigits != nil && *claimedDigits != places {
		return nil, mcpCalls, fmt.Errorf("memoria: artifact requested_digits claim %d mismatches verified places %d", *claimedDigits, places)
	}

	res := &MemoriaPrecisionResult{Counts: counts, Total: total, AutoPlaces: autoPlaces, Places: places}
	if total <= 0 || places < 0 {
		res.Places, res.Abstain = -1, true
		return res, mcpCalls, nil
	}
	var rates [3]int64
	var pcts [3]string
	for i, c := range counts {
		q, err := MemoriaPrecisionRate(c, total, places)
		if err != nil {
			return nil, mcpCalls, err
		}
		rates[i], pcts[i] = q, memoriaFormatScaledRate(q, places)
	}
	res.Rates, res.Percentages = rates, pcts
	switch {
	case rates[0] > rates[1] && rates[0] > rates[2]:
		res.Unique, res.Leader = true, "A"
	case rates[1] > rates[0] && rates[1] > rates[2]:
		res.Unique, res.Leader = true, "B"
	case rates[2] > rates[0] && rates[2] > rates[1]:
		res.Unique, res.Leader = true, "C"
	default:
		res.Abstain = true
		return res, mcpCalls, nil
	}
	if history != "" {
		prompt, err := MemoriaFormatPrompt(history, counts, places)
		if err != nil {
			return nil, mcpCalls, err
		}
		res.Prompt = prompt
	}
	return res, mcpCalls, nil
}

func executeEvaluateHandoff(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, wsRoot string, payload MemoriaReplayPayload) (*MemoriaHandoffResult, int, error) {
	snapRaw, mcpCalls, err := loadVoteSnapshotBytes(ctx, client, swarmID, taskName, wsRoot, payload)
	if err != nil {
		return nil, mcpCalls, err
	}
	bank, info, err := MemoriaParseVoteSnapshot(snapRaw, strings.TrimSpace(payload.VoteSnapshotSHA256), strings.TrimSpace(payload.ExpectedSource))
	if err != nil {
		return nil, mcpCalls, err
	}

	defaultTemp := MemoriaFrozenStudentTemp
	if payload.Temperature != nil {
		defaultTemp = *payload.Temperature
	}
	if math.IsNaN(defaultTemp) || math.IsInf(defaultTemp, 0) || defaultTemp <= 0 {
		return nil, mcpCalls, fmt.Errorf("memoria: expected positive finite temperature, got %v", defaultTemp)
	}

	hasSingle := payload.Room != nil || strings.TrimSpace(payload.History) != "" || len(payload.Logits) > 0
	hasBatch := len(payload.Queries) > 0
	if hasSingle && hasBatch {
		return nil, mcpCalls, errors.New("memoria: specify either single handoff query or queries batch, not both")
	}
	if !hasSingle && !hasBatch {
		return nil, mcpCalls, errors.New("memoria: evaluate_handoff requires room/history/logits or queries")
	}

	var queries []MemoriaHandoffQuery
	if hasSingle {
		if payload.Room == nil {
			return nil, mcpCalls, errors.New("memoria: room is required for single handoff query")
		}
		queries = []MemoriaHandoffQuery{{
			Room: *payload.Room, ExpectedRoom: payload.ExpectedRoom, Cell: payload.Cell,
			History: payload.History, Logits: payload.Logits, Temperature: payload.Temperature,
			ClaimedPrediction: payload.ClaimedPrediction, ClaimedProbabilities: payload.ClaimedProbabilities, Answer: payload.Answer,
		}}
	} else {
		if len(payload.Queries) > memoriaMaxBatchQueries {
			return nil, mcpCalls, fmt.Errorf("memoria: queries batch size %d exceeds max %d", len(payload.Queries), memoriaMaxBatchQueries)
		}
		queries = payload.Queries
	}

	out := &MemoriaHandoffResult{
		Snapshot: info, Temperature: defaultTemp, FrozenTemp: defaultTemp == MemoriaFrozenStudentTemp,
		QueriesTotal: len(queries), Results: make([]MemoriaHandoffQueryResult, 0, len(queries)),
	}
	var correctCount, swappedCorrectCount, answeredCount int
	var totalLogLoss float64

	for idx, q := range queries {
		qRes, qErr := evaluateOneHandoffQuery(bank, q, defaultTemp)
		if qErr != nil {
			return out, mcpCalls, fmt.Errorf("memoria: query[%d]: %w", idx, qErr)
		}
		if qRes.DiffersFromSwapped {
			out.DiffersFromSwappedCount++
		}
		if qRes.DiffersFromTeacher {
			out.DiffersFromTeacherCount++
		}
		if qRes.Read.Tie {
			out.TieCount++
		}
		if qRes.Correct != nil {
			answeredCount++
			if *qRes.Correct {
				correctCount++
			}
			if qRes.SwappedCorrect != nil && *qRes.SwappedCorrect {
				swappedCorrectCount++
			}
			if qRes.LogLoss != nil {
				totalLogLoss += *qRes.LogLoss
			}
		}
		out.Results = append(out.Results, qRes)
	}
	if hasSingle && len(out.Results) == 1 {
		primary := out.Results[0]
		out.Primary = &primary
	}
	if answeredCount > 0 {
		out.CorrectCount, out.SwappedCorrectCount = &correctCount, &swappedCorrectCount
		meanLoss := totalLogLoss / float64(answeredCount)
		out.MeanLogLoss = &meanLoss
	}
	return out, mcpCalls, nil
}

func evaluateOneHandoffQuery(bank *MemoriaVoteBank, q MemoriaHandoffQuery, defaultTemp float64) (MemoriaHandoffQueryResult, error) {
	if q.Room < 0 || q.Room >= MemoriaVoteRooms {
		return MemoriaHandoffQueryResult{}, fmt.Errorf("invalid room %d (want 0..%d)", q.Room, MemoriaVoteRooms-1)
	}
	if q.ExpectedRoom != nil {
		if *q.ExpectedRoom < 0 || *q.ExpectedRoom >= MemoriaVoteRooms {
			return MemoriaHandoffQueryResult{}, fmt.Errorf("invalid expected_room %d", *q.ExpectedRoom)
		}
		if q.Room != *q.ExpectedRoom {
			if q.Room == (*q.ExpectedRoom ^ 1) {
				return MemoriaHandoffQueryResult{}, fmt.Errorf("swapped room detected: got paired room %d want %d", q.Room, *q.ExpectedRoom)
			}
			return MemoriaHandoffQueryResult{}, fmt.Errorf("room mismatch: got %d want %d", q.Room, *q.ExpectedRoom)
		}
	}
	cell, err := MemoriaVoteAddress(q.Room, q.History)
	if err != nil {
		return MemoriaHandoffQueryResult{}, err
	}
	if q.Cell != nil {
		if *q.Cell < 0 || *q.Cell >= MemoriaVoteCells {
			return MemoriaHandoffQueryResult{}, fmt.Errorf("invalid cell %d (want 0..%d)", *q.Cell, MemoriaVoteCells-1)
		}
		if cell != *q.Cell {
			wantRoom := *q.Cell / 9
			if q.Room == (wantRoom^1) && cell%9 == *q.Cell%9 {
				return MemoriaHandoffQueryResult{}, fmt.Errorf("swapped room detected: room %d (cell %d) mismatches paired room %d (cell %d)", q.Room, cell, wantRoom, *q.Cell)
			}
			return MemoriaHandoffQueryResult{}, fmt.Errorf("room/cell mismatch: address(room=%d, history=%q)=%d != cell=%d", q.Room, q.History, cell, *q.Cell)
		}
	}
	if len(q.Logits) != 3 {
		return MemoriaHandoffQueryResult{}, fmt.Errorf("expected 3 logits [A,B,C], got %d", len(q.Logits))
	}
	logits := [3]float64{q.Logits[0], q.Logits[1], q.Logits[2]}
	temp := defaultTemp
	if q.Temperature != nil {
		temp = *q.Temperature
	}

	read, err := bank.Read(q.Room, q.History, logits, temp)
	if err != nil {
		return MemoriaHandoffQueryResult{}, err
	}
	swappedRoom := q.Room ^ 1
	swappedRead, err := bank.Read(swappedRoom, q.History, logits, temp)
	if err != nil {
		return MemoriaHandoffQueryResult{}, err
	}
	teacherRead, err := bank.Read(q.Room, q.History, [3]float64{0, 0, 0}, 1.0)
	if err != nil {
		return MemoriaHandoffQueryResult{}, err
	}
	bareBank := NewMemoriaVoteBank()
	bareBank.Freeze()
	bareRead, err := bareBank.Read(q.Room, q.History, logits, temp)
	if err != nil {
		return MemoriaHandoffQueryResult{}, err
	}

	if cp := strings.TrimSpace(q.ClaimedPrediction); cp != "" {
		if cp != "A" && cp != "B" && cp != "C" {
			return MemoriaHandoffQueryResult{}, fmt.Errorf("invalid claimed_prediction %q (want A, B, or C)", cp)
		}
		if cp != read.Prediction {
			if cp == swappedRead.Prediction {
				return MemoriaHandoffQueryResult{}, fmt.Errorf("swapped room detected: claimed_prediction %q mismatches room %d prediction %q (matches paired room %d)", cp, q.Room, read.Prediction, swappedRoom)
			}
			return MemoriaHandoffQueryResult{}, fmt.Errorf("claimed_prediction %q mismatches replayed prediction %q", cp, read.Prediction)
		}
	}
	if len(q.ClaimedProbabilities) > 0 {
		if len(q.ClaimedProbabilities) != 3 {
			return MemoriaHandoffQueryResult{}, fmt.Errorf("claimed_probabilities must have 3 elements, got %d", len(q.ClaimedProbabilities))
		}
		for i, p := range q.ClaimedProbabilities {
			if math.IsNaN(p) || math.IsInf(p, 0) {
				return MemoriaHandoffQueryResult{}, fmt.Errorf("non-finite claimed_probabilities[%d]", i)
			}
		}
		if !memoriaProbsNear(q.ClaimedProbabilities, read.Probabilities, memoriaProbTolerance) {
			if memoriaProbsNear(q.ClaimedProbabilities, swappedRead.Probabilities, memoriaProbTolerance) {
				return MemoriaHandoffQueryResult{}, fmt.Errorf("swapped room detected: claimed_probabilities match paired room %d instead of room %d", swappedRoom, q.Room)
			}
			return MemoriaHandoffQueryResult{}, fmt.Errorf("claimed_probabilities %v mismatch replayed posterior %v", q.ClaimedProbabilities, read.Probabilities)
		}
	}

	res := MemoriaHandoffQueryResult{
		Read: read, SwappedRoom: swappedRoom, SwappedPrediction: swappedRead.Prediction, SwappedProbs: swappedRead.Probabilities,
		DiffersFromSwapped: read.Prediction != swappedRead.Prediction, TeacherPrediction: teacherRead.Prediction,
		DiffersFromTeacher: read.Prediction != teacherRead.Prediction, BarePrediction: bareRead.Prediction,
	}
	if q.Answer != nil {
		if !MemoriaSymbolValid(*q.Answer) {
			return MemoriaHandoffQueryResult{}, fmt.Errorf("invalid answer symbol %d (want 0..2)", *q.Answer)
		}
		ok, swOK := read.Pick == *q.Answer, swappedRead.Pick == *q.Answer
		res.Correct, res.SwappedCorrect = &ok, &swOK
		if pAns := read.Probabilities[*q.Answer]; pAns > 0 {
			loss := -math.Log(pAns)
			res.LogLoss = &loss
		}
	}
	return res, nil
}

func memoriaProbsNear(got []float64, want [3]float64, tol float64) bool {
	if len(got) != 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		if math.Abs(got[i]-want[i]) > tol {
			return false
		}
	}
	return true
}

func loadVoteSnapshotBytes(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, wsRoot string, payload MemoriaReplayPayload) ([]byte, int, error) {
	hasRaw := len(bytes.TrimSpace(payload.VoteSnapshot)) > 0
	hasB64 := strings.TrimSpace(payload.VoteSnapshotBase64) != ""
	hasPath := strings.TrimSpace(payload.VoteSnapshotPath) != ""
	sources := 0
	if hasRaw {
		sources++
	}
	if hasB64 {
		sources++
	}
	if hasPath {
		sources++
	}
	if sources > 1 {
		return nil, 0, errors.New("memoria: specify only one of vote_snapshot, vote_snapshot_base64, or vote_snapshot_path")
	}
	if hasRaw {
		return bytes.Clone(payload.VoteSnapshot), 0, nil
	}
	if hasB64 {
		dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payload.VoteSnapshotBase64))
		if err != nil {
			return nil, 0, fmt.Errorf("memoria: invalid vote_snapshot_base64: %w", err)
		}
		if len(dec) == 0 {
			return nil, 0, errors.New("memoria: empty vote_snapshot_base64")
		}
		return dec, 0, nil
	}
	if hasPath {
		baseDir := firstNonEmpty(payload.PoolRoot, wsRoot)
		if baseDir == "" {
			return nil, 0, errors.New("memoria: vote_snapshot_path requires pool_root or workspace_root containment")
		}
		root, err := openSafePoolRoot(wsRoot, baseDir)
		if err != nil {
			return nil, 0, err
		}
		defer root.Close()
		raw, err := readBoundedRegularFile(root, strings.TrimSpace(payload.VoteSnapshotPath), memoriaMaxPoolFileBytes)
		return raw, 0, err
	}
	if client != nil && taskName != "" {
		return readVerifiedMCPArtifact(ctx, client, swarmID, taskName, firstNonEmpty(payload.Slot, MemoriaOutputSlot))
	}
	return nil, 0, errors.New("memoria: missing vote snapshot")
}

func openSafePoolRoot(wsRoot, poolRoot string) (*os.Root, error) {
	target := strings.TrimSpace(poolRoot)
	if target == "" {
		return nil, errors.New("memoria: pool_root is required")
	}
	if strings.TrimSpace(wsRoot) != "" {
		resolved, err := resolveSafePath(wsRoot, target)
		if err != nil {
			return nil, fmt.Errorf("memoria: %w", err)
		}
		target = resolved
	} else {
		target = filepath.Clean(target)
	}
	info, err := os.Lstat(target)
	if err != nil {
		return nil, fmt.Errorf("memoria: stat pool_root: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, errors.New("memoria: pool_root must be a regular directory (not a symlink)")
	}
	root, err := os.OpenRoot(target)
	if err != nil {
		return nil, fmt.Errorf("memoria: open pool_root: %w", err)
	}
	return root, nil
}

// readBoundedRegularFile reads a relative regular file inside root without following
// symlinks (component Lstat + O_NOFOLLOW + os.SameFile + io.LimitReader).
func readBoundedRegularFile(root *os.Root, relPath string, maxBytes int64) ([]byte, error) {
	cleaned := filepath.Clean(strings.TrimSpace(relPath))
	if cleaned == "" || cleaned == "." || !filepath.IsLocal(cleaned) {
		return nil, fmt.Errorf("invalid relative path %q", relPath)
	}
	parts := strings.Split(filepath.ToSlash(cleaned), "/")
	for i := 0; i < len(parts)-1; i++ {
		dirRel := filepath.FromSlash(strings.Join(parts[:i+1], "/"))
		dInfo, err := root.Lstat(dirRel)
		if err != nil {
			return nil, err
		}
		if dInfo.Mode()&os.ModeSymlink != 0 || !dInfo.IsDir() {
			return nil, fmt.Errorf("directory component %q is not a regular directory", dirRel)
		}
	}
	linfo, err := root.Lstat(cleaned)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("path %q is not a regular file", cleaned)
	}
	if linfo.Size() > maxBytes {
		return nil, fmt.Errorf("file %q exceeds max size %d bytes", cleaned, maxBytes)
	}
	f, err := root.OpenFile(cleaned, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, fmt.Errorf("file %q changed during read", cleaned)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds max size %d bytes", cleaned, maxBytes)
	}
	return data, nil
}

func resolveSafePath(baseDir, relOrAbs string) (string, error) {
	base, p := strings.TrimSpace(baseDir), strings.TrimSpace(relOrAbs)
	if p == "" {
		return base, nil
	}
	if base == "" {
		return filepath.Clean(p), nil
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return "", fmt.Errorf("invalid base dir: %w", err)
	}
	target := filepath.Clean(p)
	if !filepath.IsAbs(p) {
		target = filepath.Clean(filepath.Join(absBase, p))
	}
	if escapesRoot(absBase, target) {
		return "", fmt.Errorf("path %q escapes workspace root %q", relOrAbs, absBase)
	}
	evalBase := absBase
	if resolved, rerr := filepath.EvalSymlinks(absBase); rerr == nil {
		evalBase = resolved
	}
	for cur, tail := target, []string(nil); ; cur = filepath.Dir(cur) {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			slices.Reverse(tail)
			if escapesRoot(evalBase, filepath.Join(append([]string{resolved}, tail...)...)) {
				return "", fmt.Errorf("path %q escapes workspace root %q via symlink", relOrAbs, absBase)
			}
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append(tail, filepath.Base(cur))
	}
	return target, nil
}

func escapesRoot(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	return err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func decodeInlineOrBase64(raw json.RawMessage, b64, field string) ([]byte, error) {
	hasRaw := len(bytes.TrimSpace(raw)) > 0
	hasB64 := strings.TrimSpace(b64) != ""
	if hasRaw && hasB64 {
		return nil, fmt.Errorf("memoria: specify only one of %s or %s_base64", field, field)
	}
	if hasRaw {
		return bytes.Clone(raw), nil
	}
	if hasB64 {
		dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
		if err != nil {
			return nil, fmt.Errorf("memoria: invalid %s_base64: %w", field, err)
		}
		if len(dec) == 0 {
			return nil, fmt.Errorf("memoria: empty %s_base64", field)
		}
		return dec, nil
	}
	return nil, fmt.Errorf("memoria: missing %s", field)
}
