package engine

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/WillBeebe/nectere-extensions/cmd/nectere-speculum-witness/engine/internal/speculumw5/conspectus"
	"github.com/WillBeebe/nectere/sdk/exthelper"
)

const (
	// ConspectusCheckpointSchema is the canonical schema for signed workspace checkpoints.
	ConspectusCheckpointSchema = "conspectus/checkpoint/v1"
	// ConspectusBundleSchema is the canonical schema for a paired pre/post checkpoint bundle.
	ConspectusBundleSchema = "conspectus/bundle/v1"
	// ConspectusMethodDomain identifies Conspectus checkpoint verification in Nexum assessments.
	ConspectusMethodDomain = "nectere/conspectus/v1"
	// ConspectusEvidenceSlot is the default MCP artifact slot for checkpoint bundles.
	ConspectusEvidenceSlot = "checkpoint"
	// ConspectusGenesisHead is the canonical zero history head before a session's pre checkpoint.
	ConspectusGenesisHead = "0000000000000000000000000000000000000000000000000000000000000000"

	conspectusAgentName       = "conspectus-checkpoint-witness"
	conspectusSignDomain      = "conspectus/checkpoint/v1\x00"
	conspectusDigestDomain    = "conspectus/checkpoint-digest/v1\x00"
	conspectusGrantDomain     = "conspectus/grant/v1\x00"
	conspectusEmptySHA256     = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	conspectusMaxFileBytes    = 4 << 20
	conspectusMaxFiles        = 4096
	conspectusMaxSpansPerFile = 256
)

// ConspectusByteRange represents a 0-based byte span [Offset, Offset+Length) within a file.
type ConspectusByteRange struct {
	Offset int64 `json:"offset"`
	Length int64 `json:"length"`
}

// ConspectusFileEntry captures one observed regular file in a signed workspace checkpoint.
type ConspectusFileEntry struct {
	Path          string                `json:"path"`
	SHA256        string                `json:"sha256"`
	Size          int64                 `json:"size"`
	Mode          uint32                `json:"mode,omitempty"`
	IsSymlink     bool                  `json:"is_symlink,omitempty"`
	DirtyPreexist bool                  `json:"dirty_preexist,omitempty"`
	ChangedSpans  []ConspectusByteRange `json:"changed_spans,omitempty"`
}

// ConspectusCheckpoint is one domain-separated Ed25519-signed workspace checkpoint
// conforming to schema "conspectus/checkpoint/v1".
type ConspectusCheckpoint struct {
	Schema          string                `json:"schema"`
	Phase           string                `json:"phase"`
	Session         string                `json:"session,omitempty"`
	SwarmID         string                `json:"swarm_id,omitempty"`
	TaskName        string                `json:"task_name,omitempty"`
	TaskID          string                `json:"task_id,omitempty"`
	ProtocolID      string                `json:"protocol_id,omitempty"`
	WorkerID        string                `json:"worker_id,omitempty"`
	LeaseGeneration uint64                `json:"lease_generation"`
	GrantDigest     string                `json:"grant_digest"`
	ReservationID   string                `json:"reservation_id,omitempty"`
	FenceToken      uint64                `json:"fence_token,omitempty"`
	Sequence        uint64                `json:"sequence"`
	PrevHead        string                `json:"prev_head"`
	HistoryHead     string                `json:"history_head,omitempty"`
	ObservedAt      string                `json:"observed_at,omitempty"`
	Files           []ConspectusFileEntry `json:"files"`
	ObserverPubKey  string                `json:"observer_pub_key,omitempty"`
	Signature       string                `json:"signature"`
}

// ConspectusBundle pairs a signed pre checkpoint and post checkpoint into one verifiable artifact.
type ConspectusBundle struct {
	Schema string               `json:"schema"`
	Pre    ConspectusCheckpoint `json:"pre"`
	Post   ConspectusCheckpoint `json:"post"`
}

type conspectusBundleWire struct {
	Schema *string               `json:"schema"`
	Pre    *ConspectusCheckpoint `json:"pre"`
	Post   *ConspectusCheckpoint `json:"post"`
}

// ConspectusGrant defines the leased workspace scope committed to by GrantDigest.
type ConspectusGrant struct {
	SwarmID         string   `json:"swarm_id,omitempty"`
	TaskName        string   `json:"task_name,omitempty"`
	TaskID          string   `json:"task_id,omitempty"`
	ProtocolID      string   `json:"protocol_id,omitempty"`
	WorkerID        string   `json:"worker_id,omitempty"`
	LeaseGeneration uint64   `json:"lease_generation"`
	OwnedPaths      []string `json:"owned_paths"`
	ReadPaths       []string `json:"read_paths,omitempty"`
	ReservationID   string   `json:"reservation_id,omitempty"`
	FenceToken      uint64   `json:"fence_token,omitempty"`
}

// ConspectusFileDiff describes one observed file mutation between pre and post checkpoints.
type ConspectusFileDiff struct {
	Path          string                `json:"path"`
	Kind          string                `json:"kind"`
	PreSHA256     string                `json:"pre_sha256,omitempty"`
	PostSHA256    string                `json:"post_sha256,omitempty"`
	PreSize       int64                 `json:"pre_size,omitempty"`
	PostSize      int64                 `json:"post_size,omitempty"`
	ChangedSpans  []ConspectusByteRange `json:"changed_spans,omitempty"`
	SpansObserved bool                  `json:"spans_observed"`
	InOwnedPaths  bool                  `json:"in_owned_paths"`
	InReadPaths   bool                  `json:"in_read_paths"`
	DirtyPreexist bool                  `json:"dirty_preexist,omitempty"`
	Violation     string                `json:"violation,omitempty"`
}

// ConspectusVerifyParams holds the independently pinned trust anchors and lease bounds
// used to verify a pre/post workspace checkpoint pair offline.
type ConspectusVerifyParams struct {
	ObserverPubKey          string           `json:"observer_pub_key"`
	ExpectedHistoryHead     string           `json:"expected_history_head"`
	ExpectedPrevHead        string           `json:"expected_prev_head,omitempty"`
	ExpectedLeaseGeneration uint64           `json:"expected_lease_generation"`
	ExpectedGrantDigest     string           `json:"expected_grant_digest"`
	Grant                   *ConspectusGrant `json:"grant,omitempty"`
	OwnedPaths              *[]string        `json:"owned_paths,omitempty"`
	ReadPaths               []string         `json:"read_paths,omitempty"`
	ExpectedSession         string           `json:"expected_session,omitempty"`
	ExpectedSwarmID         string           `json:"expected_swarm_id,omitempty"`
	ExpectedTaskName        string           `json:"expected_task_name,omitempty"`
	ContextSwarmID          string           `json:"-"`
	ContextTaskName         string           `json:"-"`
	ExpectedTaskID          string           `json:"expected_task_id,omitempty"`
	ExpectedProtocolID      string           `json:"expected_protocol_id,omitempty"`
	ExpectedWorkerID        string           `json:"expected_worker_id,omitempty"`
	ExpectedReservationID   string           `json:"expected_reservation_id,omitempty"`
	ExpectedFenceToken      uint64           `json:"expected_fence_token,omitempty"`
	WorkspaceRoot           string           `json:"workspace_root,omitempty"`
	VerifyWorkspaceDisk     bool             `json:"verify_workspace_disk,omitempty"`
}

// ConspectusWitnessPayload configures one deterministic Conspectus verification
// or managed executable witness turn.
type ConspectusWitnessPayload struct {
	Action                  string              `json:"action,omitempty"`
	SwarmID                 string              `json:"swarm_id,omitempty"`
	TaskName                string              `json:"task_name,omitempty"`
	ExpectedReportHash      string              `json:"expected_report_hash,omitempty"`
	ObserverPubKey          string              `json:"observer_pub_key,omitempty"`
	ExpectedHistoryHead     string              `json:"expected_history_head,omitempty"`
	ExpectedPrevHead        string              `json:"expected_prev_head,omitempty"`
	ExpectedLeaseGeneration uint64              `json:"expected_lease_generation,omitempty"`
	ExpectedGrantDigest     string              `json:"expected_grant_digest,omitempty"`
	Grant                   *ConspectusGrant    `json:"grant,omitempty"`
	OwnedPaths              *[]string           `json:"owned_paths,omitempty"`
	ReadPaths               []string            `json:"read_paths,omitempty"`
	ExpectedSession         string              `json:"expected_session,omitempty"`
	ExpectedSwarmID         string              `json:"expected_swarm_id,omitempty"`
	ExpectedTaskName        string              `json:"expected_task_name,omitempty"`
	ExpectedTaskID          string              `json:"expected_task_id,omitempty"`
	ExpectedProtocolID      string              `json:"expected_protocol_id,omitempty"`
	ExpectedWorkerID        string              `json:"expected_worker_id,omitempty"`
	ExpectedReservationID   string              `json:"expected_reservation_id,omitempty"`
	ExpectedFenceToken      uint64              `json:"expected_fence_token,omitempty"`
	PreCheckpoint           json.RawMessage     `json:"pre_checkpoint,omitempty"`
	PostCheckpoint          json.RawMessage     `json:"post_checkpoint,omitempty"`
	Bundle                  json.RawMessage     `json:"bundle,omitempty"`
	BundleBase64            string              `json:"bundle_base64,omitempty"`
	ExpectedBundleSHA256    string              `json:"expected_bundle_sha256,omitempty"`
	BundleSlot              string              `json:"bundle_slot,omitempty"`
	PreSlot                 string              `json:"pre_slot,omitempty"`
	PostSlot                string              `json:"post_slot,omitempty"`
	WorkspaceRoot           string              `json:"workspace_root,omitempty"`
	VerifyWorkspaceDisk     bool                `json:"verify_workspace_disk,omitempty"`
	SubmitReview            *bool               `json:"submit_review,omitempty"`
	Park                    *bool               `json:"park,omitempty"`
	ChallengeNote           string              `json:"challenge_note,omitempty"`
	Checks                  []ArtifactCheckSpec `json:"checks,omitempty"`
}

// ConspectusVerifyResult is the structured output of one Conspectus verification turn.
type ConspectusVerifyResult struct {
	Action              string               `json:"action"`
	MethodDomain        string               `json:"method_domain"`
	SwarmID             string               `json:"swarm_id,omitempty"`
	TaskName            string               `json:"task_name,omitempty"`
	Passed              bool                 `json:"passed"`
	Dissent             bool                 `json:"dissent"`
	ObserverPubKey      string               `json:"observer_pub_key,omitempty"`
	PreDigest           string               `json:"pre_digest,omitempty"`
	PostDigest          string               `json:"post_digest,omitempty"`
	HistoryHead         string               `json:"history_head,omitempty"`
	LeaseGeneration     uint64               `json:"lease_generation,omitempty"`
	GrantDigest         string               `json:"grant_digest,omitempty"`
	BundleSHA256        string               `json:"bundle_sha256,omitempty"`
	AddedPaths          []string             `json:"added_paths,omitempty"`
	ModifiedPaths       []string             `json:"modified_paths,omitempty"`
	DeletedPaths        []string             `json:"deleted_paths,omitempty"`
	UntouchedPeerPaths  []string             `json:"untouched_peer_paths,omitempty"`
	UntouchedFilesCount int                  `json:"untouched_files_count"`
	Diffs               []ConspectusFileDiff `json:"diffs,omitempty"`
	Violations          []string             `json:"violations,omitempty"`
	ReviewSubmitted     bool                 `json:"review_submitted"`
	Assessment          string               `json:"assessment,omitempty"`
	Error               string               `json:"error,omitempty"`
}

// ConspectusWitnessEngine implements the Conspectus checkpoint witness contract.
// Its actions (verify_checkpoint, inspect_checkpoint) are also exposed directly
// by SpeculumWitnessEngine via the consolidated nectere-speculum-witness binary.
type ConspectusWitnessEngine struct{}

var _ exthelper.Engine = (*ConspectusWitnessEngine)(nil)

// NewConspectusWitnessEngine constructs a deterministic Conspectus workspace checkpoint witness engine.
func NewConspectusWitnessEngine() *ConspectusWitnessEngine { return &ConspectusWitnessEngine{} }

func (e *ConspectusWitnessEngine) Name() string { return conspectusAgentName }

func (e *ConspectusWitnessEngine) Capabilities() []string {
	return []string{"verify_checkpoint", "inspect_checkpoint", "artifact_check", "nex_witness_review"}
}

type conspectusCanonicalPayload struct {
	Schema          string                `json:"schema"`
	Phase           string                `json:"phase"`
	Session         string                `json:"session,omitempty"`
	SwarmID         string                `json:"swarm_id,omitempty"`
	TaskName        string                `json:"task_name,omitempty"`
	TaskID          string                `json:"task_id,omitempty"`
	ProtocolID      string                `json:"protocol_id,omitempty"`
	WorkerID        string                `json:"worker_id,omitempty"`
	LeaseGeneration uint64                `json:"lease_generation"`
	GrantDigest     string                `json:"grant_digest"`
	ReservationID   string                `json:"reservation_id,omitempty"`
	FenceToken      uint64                `json:"fence_token,omitempty"`
	Sequence        uint64                `json:"sequence"`
	PrevHead        string                `json:"prev_head"`
	ObservedAt      string                `json:"observed_at,omitempty"`
	Files           []ConspectusFileEntry `json:"files"`
	ObserverPubKey  string                `json:"observer_pub_key,omitempty"`
}

// ConspectusGrantDigest computes the canonical domain-separated SHA-256 digest of a workspace grant.
func ConspectusGrantDigest(grant ConspectusGrant) (string, error) {
	if grant.LeaseGeneration == 0 {
		return "", errors.New("conspectus: grant lease_generation must be > 0")
	}
	owned, err := conspectusNormalizeScopeList(grant.OwnedPaths, "owned_paths")
	if err != nil {
		return "", err
	}
	read, err := conspectusNormalizeScopeList(grant.ReadPaths, "read_paths")
	if err != nil {
		return "", err
	}
	canon := ConspectusGrant{
		SwarmID: strings.TrimSpace(grant.SwarmID), TaskName: strings.TrimSpace(grant.TaskName),
		TaskID: strings.TrimSpace(grant.TaskID), ProtocolID: strings.TrimSpace(grant.ProtocolID),
		WorkerID: strings.TrimSpace(grant.WorkerID), LeaseGeneration: grant.LeaseGeneration,
		OwnedPaths: owned, ReadPaths: read,
		ReservationID: strings.TrimSpace(grant.ReservationID), FenceToken: grant.FenceToken,
	}
	raw, err := conspectusMarshalCanonical(canon)
	if err != nil {
		return "", fmt.Errorf("conspectus: encode canonical grant: %w", err)
	}
	h := sha256.New()
	h.Write([]byte(conspectusGrantDomain))
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Sign canonicalizes c, binds the observer's Ed25519 public key, signs the domain-separated
// canonical JSON payload, and sets Signature and HistoryHead.
func (c *ConspectusCheckpoint) Sign(priv ed25519.PrivateKey) error {
	if c == nil || len(priv) != ed25519.PrivateKeySize {
		return errors.New("conspectus: checkpoint and valid Ed25519 private key are required")
	}
	if c.Schema == "" {
		c.Schema = ConspectusCheckpointSchema
	}
	files := make([]ConspectusFileEntry, len(c.Files))
	copy(files, c.Files)
	for i := range files {
		if len(files[i].ChangedSpans) > 0 {
			spans := slices.Clone(files[i].ChangedSpans)
			slices.SortFunc(spans, func(a, b ConspectusByteRange) int {
				return cmp.Or(cmp.Compare(a.Offset, b.Offset), cmp.Compare(a.Length, b.Length))
			})
			files[i].ChangedSpans = spans
		}
	}
	slices.SortFunc(files, func(a, b ConspectusFileEntry) int { return cmp.Compare(a.Path, b.Path) })
	c.Files = files
	c.ObserverPubKey = hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	if err := conspectusValidateCheckpointStructure(c); err != nil {
		return err
	}
	canonical, err := conspectusCanonicalUnsignedBytes(c)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(priv, conspectusSigningPreimage(canonical))
	c.Signature = hex.EncodeToString(sig)
	c.HistoryHead = conspectusDigestBytes(canonical, sig)
	return nil
}

// Digest computes the domain-separated SHA-256 digest committing to the canonical payload
// and signature of a signed checkpoint.
func (c *ConspectusCheckpoint) Digest() (string, error) {
	if c == nil {
		return "", errors.New("conspectus: nil checkpoint")
	}
	if err := conspectusValidateCheckpointStructure(c); err != nil {
		return "", err
	}
	sigBytes, err := conspectusDecodeSignature(c.Signature)
	if err != nil {
		return "", err
	}
	canonical, err := conspectusCanonicalUnsignedBytes(c)
	if err != nil {
		return "", err
	}
	return conspectusDigestBytes(canonical, sigBytes), nil
}

// Verify checks c's structure, path safety, symlink rejection, domain-separated Ed25519
// signature against the independently pinned observer public key, and HistoryHead integrity.
func (c *ConspectusCheckpoint) Verify(pub ed25519.PublicKey) (string, error) {
	if c == nil || len(pub) != ed25519.PublicKeySize {
		return "", errors.New("conspectus: checkpoint and valid pinned Ed25519 observer public key are required")
	}
	if err := conspectusValidateCheckpointStructure(c); err != nil {
		return "", err
	}
	hhStr, _, hhTooLong, hhUTF8 := prepBoundedStr(c.HistoryHead, 128)
	pkStr, pkEmpty, pkTooLong, pkUTF8 := prepBoundedStr(c.ObserverPubKey, 128)
	pinnedHex := hex.EncodeToString(pub)

	sigVerified := false
	var digest string
	var canonical []byte
	sigBytes, sigErr := conspectusDecodeSignature(c.Signature)
	if sigErr == nil {
		var cerr error
		canonical, cerr = conspectusCanonicalUnsignedBytes(c)
		if cerr != nil {
			return "", cerr
		}
		sigVerified = ed25519.Verify(pub, conspectusSigningPreimage(canonical), sigBytes)
		if sigVerified {
			digest = conspectusDigestBytes(canonical, sigBytes)
		}
	}
	verRes, verr := conspectus.TryVerifyCheckpointSigAndHead(conspectus.VerifySigMetaIn{
		IsNil: false, PubLen: int64(len(pub)),
		HistoryHead: hhStr, HistoryHeadTooLong: hhTooLong, HistoryHeadUtf8Ok: hhUTF8,
		ObserverPubKey: pkStr, ObserverPubKeyEmpty: pkEmpty, ObserverPubKeyTooLong: pkTooLong, ObserverPubKeyUtf8Ok: pkUTF8,
		PinnedPubHex: pinnedHex, SigVerified: sigVerified && sigErr == nil, ComputedDigest: digest,
	})
	if verr != nil {
		return "", fariInternalError("conspectus", "VerifyCheckpointSigAndHead", verr)
	}
	if !verRes.Ok {
		switch verRes.Code {
		case "sig_invalid":
			if sigErr != nil {
				return "", sigErr
			}
			return "", errors.New(verRes.Message)
		case "digest_mismatch":
			return "", fmt.Errorf("conspectus: checkpoint history_head mismatch: got %s want %s", c.HistoryHead, digest)
		default:
			return "", errors.New(verRes.Message)
		}
	}
	return digest, nil
}

// ComputeChangedByteRanges computes the minimal 0-based enclosing byte range [Offset, Offset+Length)
// covering all differences between before and after. Identical slices return nil.
func ComputeChangedByteRanges(before, after []byte) []ConspectusByteRange {
	if len(before) <= streamChunkSize && len(after) <= streamChunkSize {
		out, err := conspectus.TryComputeChangedRangeBounded(before, after)
		if err != nil || !out.Changed {
			return nil
		}
		return []ConspectusByteRange{{Offset: out.Offset, Length: out.Length}}
	}
	minLen := min(len(before), len(after))
	prefix := 0
	for prefix < minLen {
		n := min(streamChunkSize, minLen-prefix)
		p, err := conspectus.TryChunkCommonPrefix(before[prefix:prefix+n], after[prefix:prefix+n])
		if err != nil {
			break
		}
		prefix += int(p)
		if int(p) < n {
			break
		}
	}
	suffix, maxSuffix := 0, minLen-prefix
	for suffix < maxSuffix {
		n := min(streamChunkSize, maxSuffix-suffix)
		endB := len(before) - suffix
		endA := len(after) - suffix
		s, err := conspectus.TryChunkCommonSuffix(before[endB-n:endB], after[endA-n:endA], int64(n))
		if err != nil {
			break
		}
		suffix += int(s)
		if int(s) < n {
			break
		}
	}
	fin, err := conspectus.TryFinalizeChangedRange(int64(len(before)), int64(len(after)), int64(prefix), int64(suffix))
	if err != nil || !fin.Changed {
		return nil
	}
	return []ConspectusByteRange{{Offset: fin.Offset, Length: fin.Length}}
}

// VerifyConspectusCheckpoints performs full fail-closed cryptographic, history-chain,
// lease/grant binding, exact byte-range diff, and owned_paths/read_paths scope verification
// over a paired pre and post workspace checkpoint.
func VerifyConspectusCheckpoints(pre, post *ConspectusCheckpoint, params ConspectusVerifyParams) (ConspectusVerifyResult, error) {
	out := ConspectusVerifyResult{
		MethodDomain:    ConspectusMethodDomain,
		SwarmID:         firstNonEmpty(params.ExpectedSwarmID, params.ContextSwarmID),
		TaskName:        firstNonEmpty(params.ExpectedTaskName, params.ContextTaskName),
		LeaseGeneration: params.ExpectedLeaseGeneration,
		GrantDigest:     strings.TrimSpace(params.ExpectedGrantDigest),
	}
	fail := func(err error) (ConspectusVerifyResult, error) {
		out.Passed, out.Dissent, out.Error = false, true, err.Error()
		return out, err
	}

	pub, pubHex, ownedPaths, readPaths, pinErr := conspectusValidateVerifyPins(params)
	if pinErr != nil {
		return fail(pinErr)
	}
	out.ObserverPubKey = pubHex
	if pre == nil {
		return fail(errors.New("conspectus: missing pre checkpoint"))
	}
	if post == nil {
		return fail(errors.New("conspectus: missing post checkpoint"))
	}

	preDigest, err := pre.Verify(pub)
	if err != nil {
		return fail(fmt.Errorf("pre checkpoint: %w", err))
	}
	out.PreDigest = preDigest

	postDigest, err := post.Verify(pub)
	if err != nil {
		return fail(fmt.Errorf("post checkpoint: %w", err))
	}
	out.PostDigest, out.HistoryHead = postDigest, postDigest

	chainRes, cerr := conspectus.TryVerifyChainInvariants(conspectus.ChainMetaIn{
		PrePhase: pre.Phase, PostPhase: post.Phase, PreSeq: pre.Sequence, PostSeq: post.Sequence,
		ExpectedPrevHead: params.ExpectedPrevHead, PrePrevHead: pre.PrevHead, PostPrevHead: post.PrevHead,
		PreDigest: preDigest, PostDigest: postDigest, ExpectedHistoryHead: params.ExpectedHistoryHead,
		PreLeaseGen: pre.LeaseGeneration, PostLeaseGen: post.LeaseGeneration, ExpectedLeaseGen: params.ExpectedLeaseGeneration,
		PreGrantDigest: pre.GrantDigest, PostGrantDigest: post.GrantDigest, ExpectedGrantDigest: params.ExpectedGrantDigest,
	})
	if cerr != nil {
		return fail(fariInternalError("conspectus", "VerifyChainInvariants", cerr))
	}
	if !chainRes.Ok {
		switch chainRes.Code {
		case "pre_phase":
			return fail(fmt.Errorf("conspectus: pre checkpoint phase = %q, want \"pre\"", pre.Phase))
		case "post_phase":
			return fail(fmt.Errorf("conspectus: post checkpoint phase = %q, want \"post\"", post.Phase))
		case "seq_order":
			return fail(fmt.Errorf("conspectus: post sequence %d must exceed pre sequence %d", post.Sequence, pre.Sequence))
		case "prev_head":
			return fail(fmt.Errorf("conspectus: pre prev_head mismatch: got %s want %s", pre.PrevHead, params.ExpectedPrevHead))
		case "broken_chain":
			return fail(fmt.Errorf("conspectus: broken history chain: post.prev_head %s != pre.digest %s", post.PrevHead, preDigest))
		case "stale_head":
			return fail(fmt.Errorf("conspectus: stale or mismatched history_head: got %s want %s", postDigest, params.ExpectedHistoryHead))
		case "lease_gen":
			return fail(fmt.Errorf("conspectus: lease_generation mismatch: pre=%d post=%d want=%d", pre.LeaseGeneration, post.LeaseGeneration, params.ExpectedLeaseGeneration))
		case "grant_digest":
			return fail(fmt.Errorf("conspectus: substituted or mismatched grant_digest: pre=%s post=%s want=%s", pre.GrantDigest, post.GrantDigest, params.ExpectedGrantDigest))
		default:
			return fail(errors.New(chainRes.Message))
		}
	}
	if err := conspectusVerifyBindings(pre, post, params); err != nil {
		return fail(err)
	}
	if err := conspectusDiffAndCheckScope(pre, post, ownedPaths, readPaths, &out); err != nil {
		return fail(err)
	}
	if params.VerifyWorkspaceDisk {
		if err := conspectusVerifyDiskState(params.WorkspaceRoot, post, out.DeletedPaths); err != nil {
			return fail(err)
		}
	}
	if len(out.Violations) > 0 {
		return fail(fmt.Errorf("conspectus: scope violations (%d): %s", len(out.Violations), strings.Join(out.Violations, "; ")))
	}
	out.Passed, out.Dissent = true, false
	return out, nil
}

func (e *ConspectusWitnessEngine) HandleTurn(ctx context.Context, client exthelper.SidecarClient, auth exthelper.ExecAuthEnvelope, req exthelper.TurnRequest) (exthelper.TurnResponse, error) {
	rawPayload := bytes.TrimSpace(req.Payload)
	if len(rawPayload) == 0 {
		if p := strings.TrimSpace(req.Prompt); strings.HasPrefix(p, "{") {
			rawPayload = []byte(p)
		}
	}
	if len(rawPayload) == 0 {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "conspectus-witness payload is required"}, errors.New("conspectus-witness: payload is required (fail closed)")
	}
	var payload ConspectusWitnessPayload
	if err := decodeStrictJSON(rawPayload, &payload, true); err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "invalid conspectus-witness payload"}, fmt.Errorf("conspectus-witness: parse payload: %w", err)
	}

	swarmID := firstNonEmpty(payload.SwarmID, req.SwarmID, auth.SwarmID)
	taskName := firstNonEmpty(payload.TaskName, req.TaskName)
	reportHash := strings.TrimSpace(payload.ExpectedReportHash)
	action := strings.ToLower(strings.TrimSpace(payload.Action))
	actStr, _, actTooLong, actUTF8 := prepBoundedStr(action, 64)
	route, rerr := conspectus.TryRouteConspectusTurn(conspectus.TurnRouteIn{
		PayloadEmpty: false, ChecksCount: int64(len(payload.Checks)),
		ActionNorm: actStr, ActionTooLong: actTooLong, ActionUtf8Ok: actUTF8,
		SubmitReviewSet: payload.SubmitReview != nil, SubmitReviewVal: payload.SubmitReview != nil && *payload.SubmitReview,
		HasClient: client != nil, TaskNameEmpty: taskName == "", ReportHashEmpty: reportHash == "",
		BundleShaPresent: payload.ExpectedBundleSHA256 != "", BundleShaValidHex64: isLowerHex64(payload.ExpectedBundleSHA256),
	})
	if rerr != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "conspectus routing failure"}, fariInternalError("conspectus", "RouteConspectusTurn", rerr)
	}
	if !route.Ok && route.Mode != "inspect" && route.Mode != "verify" {
		if route.Summary == "unsupported conspectus-witness action" {
			return exthelper.TurnResponse{Action: route.TurnAction, Summary: route.Summary}, fmt.Errorf("conspectus-witness: unsupported action %q", payload.Action)
		}
		return exthelper.TurnResponse{Action: route.TurnAction, Summary: route.Summary}, errors.New(route.ErrMsg)
	}
	if route.Mode == "artifact_checks" {
		return e.handleArtifactChecks(ctx, client, swarmID, taskName, reportHash, payload, req.Park)
	}
	return handleCheckpointTurn(ctx, client, auth, req, swarmID, taskName, reportHash, action, payload, conspectusAgentName)
}

func handleCheckpointTurn(ctx context.Context, client exthelper.SidecarClient, auth exthelper.ExecAuthEnvelope, req exthelper.TurnRequest, swarmID, taskName, reportHash, action string, payload ConspectusWitnessPayload, agentLabel string) (exthelper.TurnResponse, error) {
	actStr, _, actTooLong, actUTF8 := prepBoundedStr(action, 64)
	route, rerr := conspectus.TryRouteConspectusTurn(conspectus.TurnRouteIn{
		PayloadEmpty: false, ChecksCount: 0,
		ActionNorm: actStr, ActionTooLong: actTooLong, ActionUtf8Ok: actUTF8,
		SubmitReviewSet: payload.SubmitReview != nil, SubmitReviewVal: payload.SubmitReview != nil && *payload.SubmitReview,
		HasClient: client != nil, TaskNameEmpty: taskName == "", ReportHashEmpty: reportHash == "",
		BundleShaPresent: payload.ExpectedBundleSHA256 != "", BundleShaValidHex64: isLowerHex64(payload.ExpectedBundleSHA256),
	})
	if rerr != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "conspectus routing failure"}, fariInternalError("conspectus", "RouteConspectusTurn", rerr)
	}
	if !route.Ok && route.Summary != "invalid expected_bundle_sha256 format" {
		return exthelper.TurnResponse{Action: route.TurnAction, Summary: route.Summary}, errors.New(route.ErrMsg)
	}
	submitReview := route.SubmitReview

	params := conspectusParamsFromPayload(payload, auth, req, swarmID, taskName)
	if _, _, _, _, err := conspectusValidateVerifyPins(params); err != nil {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid conspectus verification pins"}, err
	}
	if !route.Ok {
		return exthelper.TurnResponse{Action: route.TurnAction, Summary: route.Summary}, errors.New(route.ErrMsg)
	}
	if err := conspectusCheckSourceAmbiguity(payload); err != nil {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "ambiguous checkpoint input source"}, err
	}

	pre, post, bundleSHA, mcpCalls, loadErr := conspectusLoadCheckpoints(ctx, client, swarmID, taskName, payload)
	out := ConspectusVerifyResult{
		Action: action, MethodDomain: ConspectusMethodDomain, SwarmID: swarmID, TaskName: taskName,
		LeaseGeneration: params.ExpectedLeaseGeneration, GrantDigest: params.ExpectedGrantDigest, BundleSHA256: bundleSHA,
	}
	var verifyErr error
	if loadErr != nil {
		verifyErr, out.Dissent, out.Error = loadErr, true, loadErr.Error()
	} else {
		out, verifyErr = VerifyConspectusCheckpoints(pre, post, params)
		out.Action, out.BundleSHA256 = action, bundleSHA
	}
	out.Assessment = formatConspectusAssessment(agentLabel, action, taskName, out, payload.ChallengeNote)

	if submitReview {
		if err := ctx.Err(); err != nil {
			return exthelper.TurnResponse{Action: "review_failed", Summary: "context cancelled before nex_witness_review", Data: out, MCPCalls: mcpCalls}, err
		}
		if err := postWitnessReview(ctx, client, swarmID, taskName, out.Dissent, out.Assessment, derefOr(payload.Park, req.Park), reportHash); err != nil {
			return exthelper.TurnResponse{Action: "review_failed", Summary: "conspectus verification ran but nex_witness_review failed", Data: out, MCPCalls: mcpCalls + 1}, err
		}
		mcpCalls++
		out.ReviewSubmitted = true
		verdict := "approve"
		if out.Dissent {
			verdict = "dissent"
		}
		return exthelper.TurnResponse{
			Action: verdict, Data: out, MCPCalls: mcpCalls,
			Summary: fmt.Sprintf("%s %s on %s (review_submitted=true, added=%d modified=%d deleted=%d violations=%d)",
				agentLabel, verdict, firstNonEmpty(taskName, "<local>"), len(out.AddedPaths), len(out.ModifiedPaths), len(out.DeletedPaths), len(out.Violations)),
		}, nil
	}

	if verifyErr != nil {
		return exthelper.TurnResponse{Action: "reject", Data: out, MCPCalls: mcpCalls, Summary: fmt.Sprintf("conspectus %s rejected: %s", action, verifyErr.Error())}, verifyErr
	}
	return exthelper.TurnResponse{
		Action: action, Data: out, MCPCalls: mcpCalls,
		Summary: fmt.Sprintf("conspectus %s ok (head=%.12s added=%d modified=%d deleted=%d untouched=%d)",
			action, out.HistoryHead, len(out.AddedPaths), len(out.ModifiedPaths), len(out.DeletedPaths), out.UntouchedFilesCount),
	}, nil
}

func (e *ConspectusWitnessEngine) handleArtifactChecks(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash string, payload ConspectusWitnessPayload, reqPark bool) (exthelper.TurnResponse, error) {
	return runArtifactChecksTurn(ctx, client, swarmID, taskName, reportHash, payload.Checks, payload.SubmitReview, payload.Park, payload.ChallengeNote, reqPark, conspectusAgentName, "conspectus-witness")
}
