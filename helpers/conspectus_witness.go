package helpers

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/WillBeebe/nectere/exthelper"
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
	Action                  string           `json:"action,omitempty"`
	SwarmID                 string           `json:"swarm_id,omitempty"`
	TaskName                string           `json:"task_name,omitempty"`
	ExpectedReportHash      string           `json:"expected_report_hash,omitempty"`
	ObserverPubKey          string           `json:"observer_pub_key,omitempty"`
	ExpectedHistoryHead     string           `json:"expected_history_head,omitempty"`
	ExpectedPrevHead        string           `json:"expected_prev_head,omitempty"`
	ExpectedLeaseGeneration uint64           `json:"expected_lease_generation,omitempty"`
	ExpectedGrantDigest     string           `json:"expected_grant_digest,omitempty"`
	Grant                   *ConspectusGrant `json:"grant,omitempty"`
	OwnedPaths              *[]string        `json:"owned_paths,omitempty"`
	ReadPaths               []string         `json:"read_paths,omitempty"`
	ExpectedSession         string           `json:"expected_session,omitempty"`
	ExpectedSwarmID         string           `json:"expected_swarm_id,omitempty"`
	ExpectedTaskName        string           `json:"expected_task_name,omitempty"`
	ExpectedTaskID          string           `json:"expected_task_id,omitempty"`
	ExpectedProtocolID      string           `json:"expected_protocol_id,omitempty"`
	ExpectedWorkerID        string           `json:"expected_worker_id,omitempty"`
	ExpectedReservationID   string           `json:"expected_reservation_id,omitempty"`
	ExpectedFenceToken      uint64           `json:"expected_fence_token,omitempty"`
	PreCheckpoint           json.RawMessage  `json:"pre_checkpoint,omitempty"`
	PostCheckpoint          json.RawMessage  `json:"post_checkpoint,omitempty"`
	Bundle                  json.RawMessage  `json:"bundle,omitempty"`
	BundleBase64            string           `json:"bundle_base64,omitempty"`
	ExpectedBundleSHA256    string           `json:"expected_bundle_sha256,omitempty"`
	BundleSlot              string           `json:"bundle_slot,omitempty"`
	PreSlot                 string           `json:"pre_slot,omitempty"`
	PostSlot                string           `json:"post_slot,omitempty"`
	WorkspaceRoot           string           `json:"workspace_root,omitempty"`
	VerifyWorkspaceDisk     bool             `json:"verify_workspace_disk,omitempty"`
	SubmitReview            *bool            `json:"submit_review,omitempty"`
	Park                    *bool            `json:"park,omitempty"`
	ChallengeNote           string           `json:"challenge_note,omitempty"`
	Checks                  []GateCheckSpec  `json:"checks,omitempty"`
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

// ConspectusWitnessEngine implements the signed extension "conspectus-checkpoint-witness".
type ConspectusWitnessEngine struct{}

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
	if !isLowerHex64(c.HistoryHead) {
		return "", errors.New("conspectus: checkpoint history_head must be lowercase 64-hex SHA-256")
	}
	if c.ObserverPubKey != "" && c.ObserverPubKey != hex.EncodeToString(pub) {
		return "", fmt.Errorf("conspectus: checkpoint observer_pub_key %q does not match pinned observer key", c.ObserverPubKey)
	}
	sigBytes, err := conspectusDecodeSignature(c.Signature)
	if err != nil {
		return "", err
	}
	canonical, err := conspectusCanonicalUnsignedBytes(c)
	if err != nil {
		return "", err
	}
	if !ed25519.Verify(pub, conspectusSigningPreimage(canonical), sigBytes) {
		return "", errors.New("conspectus: invalid Ed25519 checkpoint signature")
	}
	digest := conspectusDigestBytes(canonical, sigBytes)
	if c.HistoryHead != digest {
		return "", fmt.Errorf("conspectus: checkpoint history_head mismatch: got %s want %s", c.HistoryHead, digest)
	}
	return digest, nil
}

// ComputeChangedByteRanges computes the minimal 0-based enclosing byte range [Offset, Offset+Length)
// covering all differences between before and after. Identical slices return nil.
func ComputeChangedByteRanges(before, after []byte) []ConspectusByteRange {
	if bytes.Equal(before, after) {
		return nil
	}
	minLen := min(len(before), len(after))
	prefix := 0
	for prefix < minLen && before[prefix] == after[prefix] {
		prefix++
	}
	suffix, maxSuffix := 0, minLen-prefix
	for suffix < maxSuffix && before[len(before)-1-suffix] == after[len(after)-1-suffix] {
		suffix++
	}
	length := int64(max(len(before), len(after)) - suffix - prefix)
	if length <= 0 {
		return nil
	}
	return []ConspectusByteRange{{Offset: int64(prefix), Length: length}}
}

// CaptureWorkspaceFiles safely snapshots workspace regular files using os.OpenRoot,
// component-by-component Lstat+OpenRoot+SameFile descent, leaf O_NOFOLLOW+SameFile,
// and bounded reads. Any symlink or workspace escape fails closed.
func CaptureWorkspaceFiles(workspaceRoot string, targetPaths []string, prevContents map[string][]byte) ([]ConspectusFileEntry, map[string][]byte, error) {
	if strings.TrimSpace(workspaceRoot) == "" || !filepath.IsAbs(workspaceRoot) {
		return nil, nil, errors.New("conspectus: workspace_root must be an absolute path")
	}
	root, err := os.OpenRoot(workspaceRoot)
	if err != nil {
		return nil, nil, fmt.Errorf("conspectus: open workspace root: %w", err)
	}
	defer root.Close()

	collected := make(map[string]ConspectusFileEntry)
	contents := make(map[string][]byte)

	recordFile := func(dir *os.Root, name, relPath string, linfo os.FileInfo) error {
		if _, dup := collected[relPath]; dup {
			return nil
		}
		if len(collected) >= conspectusMaxFiles {
			return fmt.Errorf("conspectus: file count exceeds limit %d", conspectusMaxFiles)
		}
		data, mode, err := conspectusReadRegularFile(dir, name, relPath, linfo)
		if err != nil {
			return err
		}
		entry := ConspectusFileEntry{Path: relPath, SHA256: sha256Hex(data), Size: int64(len(data)), Mode: uint32(mode.Perm())}
		if prevContents != nil {
			if prev, existed := prevContents[relPath]; existed {
				entry.ChangedSpans = ComputeChangedByteRanges(prev, data)
			} else if len(data) > 0 {
				entry.ChangedSpans = []ConspectusByteRange{{Offset: 0, Length: int64(len(data))}}
			}
		}
		collected[relPath], contents[relPath] = entry, data
		return nil
	}

	var walkDir func(dir *os.Root, prefix string) error
	visitEntry := func(parent *os.Root, name, relPath string) error {
		linfo, err := parent.Lstat(name)
		if err != nil {
			return fmt.Errorf("conspectus: lstat %q: %w", relPath, err)
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("conspectus: symlink rejected at %q", relPath)
		}
		if linfo.IsDir() {
			sub, err := conspectusDescendDir(parent, name, relPath, linfo)
			if err != nil {
				return err
			}
			return errors.Join(walkDir(sub, relPath), sub.Close())
		}
		return recordFile(parent, name, relPath, linfo)
	}
	walkDir = func(dir *os.Root, prefix string) error {
		df, err := dir.Open(".")
		if err != nil {
			return err
		}
		entries, rerr := df.ReadDir(-1)
		if err := errors.Join(rerr, df.Close()); err != nil {
			return err
		}
		slices.SortFunc(entries, func(a, b os.DirEntry) int { return cmp.Compare(a.Name(), b.Name()) })
		for _, ent := range entries {
			name := ent.Name()
			if name == ".git" && prefix == "" {
				continue
			}
			relPath := name
			if prefix != "" {
				relPath = prefix + "/" + name
			}
			if err := conspectusValidateFilePath(relPath); err != nil {
				return err
			}
			if err := visitEntry(dir, name, relPath); err != nil {
				return err
			}
		}
		return nil
	}

	if targetPaths == nil {
		if err := walkDir(root, ""); err != nil {
			return nil, nil, err
		}
	} else {
		normPaths, err := conspectusNormalizeScopeList(targetPaths, "target_paths")
		if err != nil {
			return nil, nil, err
		}
		for _, rel := range normPaths {
			parent, leaf, err := conspectusOpenParent(root, rel, false)
			if err != nil {
				return nil, nil, err
			}
			if err := errors.Join(visitEntry(parent, leaf, rel), parent.Close()); err != nil {
				return nil, nil, err
			}
		}
	}

	files := make([]ConspectusFileEntry, 0, len(collected))
	for _, entry := range collected {
		files = append(files, entry)
	}
	slices.SortFunc(files, func(a, b ConspectusFileEntry) int { return cmp.Compare(a.Path, b.Path) })
	return files, contents, nil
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

	switch {
	case pre.Phase != "pre":
		return fail(fmt.Errorf("conspectus: pre checkpoint phase = %q, want \"pre\"", pre.Phase))
	case post.Phase != "post":
		return fail(fmt.Errorf("conspectus: post checkpoint phase = %q, want \"post\"", post.Phase))
	case post.Sequence <= pre.Sequence:
		return fail(fmt.Errorf("conspectus: post sequence %d must exceed pre sequence %d", post.Sequence, pre.Sequence))
	case params.ExpectedPrevHead != "" && pre.PrevHead != params.ExpectedPrevHead:
		return fail(fmt.Errorf("conspectus: pre prev_head mismatch: got %s want %s", pre.PrevHead, params.ExpectedPrevHead))
	case post.PrevHead != preDigest:
		return fail(fmt.Errorf("conspectus: broken history chain: post.prev_head %s != pre.digest %s", post.PrevHead, preDigest))
	case postDigest != params.ExpectedHistoryHead:
		return fail(fmt.Errorf("conspectus: stale or mismatched history_head: got %s want %s", postDigest, params.ExpectedHistoryHead))
	case pre.LeaseGeneration != params.ExpectedLeaseGeneration || post.LeaseGeneration != params.ExpectedLeaseGeneration:
		return fail(fmt.Errorf("conspectus: lease_generation mismatch: pre=%d post=%d want=%d", pre.LeaseGeneration, post.LeaseGeneration, params.ExpectedLeaseGeneration))
	case pre.GrantDigest != params.ExpectedGrantDigest || post.GrantDigest != params.ExpectedGrantDigest:
		return fail(fmt.Errorf("conspectus: substituted or mismatched grant_digest: pre=%s post=%s want=%s", pre.GrantDigest, post.GrantDigest, params.ExpectedGrantDigest))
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
	if err := conspectusDecodeEnvelope(rawPayload, &payload); err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "invalid conspectus-witness payload"}, fmt.Errorf("conspectus-witness: parse payload: %w", err)
	}

	swarmID := firstNonEmpty(payload.SwarmID, req.SwarmID, auth.SwarmID)
	taskName := firstNonEmpty(payload.TaskName, req.TaskName)
	reportHash := strings.TrimSpace(payload.ExpectedReportHash)
	action := strings.ToLower(strings.TrimSpace(payload.Action))

	if action != "" && len(payload.Checks) > 0 {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "cannot combine action and checks"}, errors.New("conspectus-witness: cannot combine action and checks in one turn")
	}
	if action == "" && len(payload.Checks) == 0 {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "action or checks is required"}, errors.New("conspectus-witness: action or checks is required (fail closed)")
	}
	if action == "" {
		return e.handleArtifactChecks(ctx, client, swarmID, taskName, reportHash, payload, req.Park)
	}
	switch action {
	case "inspect", "verify":
		return e.handleCheckpointTurn(ctx, client, auth, req, swarmID, taskName, reportHash, action, payload)
	default:
		return exthelper.TurnResponse{Action: "error", Summary: "unsupported conspectus-witness action"}, fmt.Errorf("conspectus-witness: unsupported action %q", payload.Action)
	}
}

func (e *ConspectusWitnessEngine) handleCheckpointTurn(ctx context.Context, client exthelper.SidecarClient, auth exthelper.ExecAuthEnvelope, req exthelper.TurnRequest, swarmID, taskName, reportHash, action string, payload ConspectusWitnessPayload) (exthelper.TurnResponse, error) {
	submitReview := false
	if action == "inspect" {
		if payload.SubmitReview != nil && *payload.SubmitReview {
			return exthelper.TurnResponse{Action: "fail_closed", Summary: "inspect cannot submit witness review"}, errors.New("conspectus-witness: inspect cannot submit nex_witness_review (use verify)")
		}
	} else {
		submitReview = derefOr(payload.SubmitReview, client != nil && taskName != "")
		if submitReview && (client == nil || taskName == "" || reportHash == "") {
			return exthelper.TurnResponse{Action: "error", Summary: "sidecar client, task_name, and expected_report_hash required for nex_witness_review"}, errors.New("conspectus-witness: sidecar client, task_name, and expected_report_hash are required to submit nex_witness_review")
		}
	}

	params := conspectusParamsFromPayload(payload, auth, req, swarmID, taskName)
	if _, _, _, _, err := conspectusValidateVerifyPins(params); err != nil {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid conspectus verification pins"}, err
	}
	if payload.ExpectedBundleSHA256 != "" && !isLowerHex64(payload.ExpectedBundleSHA256) {
		return exthelper.TurnResponse{Action: "fail_closed", Summary: "invalid expected_bundle_sha256 format"}, errors.New("conspectus-witness: expected_bundle_sha256 must be lowercase 64-hex SHA-256")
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
	out.Assessment = formatConspectusAssessment(action, taskName, out, payload.ChallengeNote)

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
			Summary: fmt.Sprintf("conspectus-witness %s on %s (review_submitted=true, added=%d modified=%d deleted=%d violations=%d)",
				verdict, firstNonEmpty(taskName, "<local>"), len(out.AddedPaths), len(out.ModifiedPaths), len(out.DeletedPaths), len(out.Violations)),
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

// handleArtifactChecks satisfies Nectere's managed executable witness contract
// (extcheck/cli.go and deliverExecutableReview). Only artifact_check (inline or
// authenticated MCP reads) is permitted; command execution and ambient filesystem
// path reads fail closed.
func (e *ConspectusWitnessEngine) handleArtifactChecks(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, reportHash string, payload ConspectusWitnessPayload, reqPark bool) (exthelper.TurnResponse, error) {
	submitReview := derefOr(payload.SubmitReview, client != nil && taskName != "")
	if submitReview && (client == nil || taskName == "" || reportHash == "") {
		return exthelper.TurnResponse{Action: "error", Summary: "sidecar client, task_name, and expected_report_hash required for nex_witness_review"}, errors.New("conspectus-witness: sidecar client, task_name, and expected_report_hash are required to submit nex_witness_review")
	}
	results := make([]GateCheckResult, 0, len(payload.Checks))
	passedAllRequired, passedCount, failedCount, mcpCalls := true, 0, 0, 0
	for idx, chk := range payload.Checks {
		res, calls := runConspectusArtifactCheck(ctx, client, swarmID, taskName, firstNonEmpty(chk.Name, fmt.Sprintf("check_%d", idx+1)), chk)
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
	assessment := formatConspectusGateAssessment(taskName, passedCount, len(results), results, payload.ChallengeNote)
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
		Summary: fmt.Sprintf("conspectus-witness %s on %s (%d/%d checks passed, review_submitted=%v)", action, firstNonEmpty(taskName, "<local>"), passedCount, len(results), out.ReviewSubmitted),
	}, nil
}

func runConspectusArtifactCheck(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, name string, chk GateCheckSpec) (res GateCheckResult, mcpCalls int) {
	start := time.Now()
	defer func() { res.DurationMs = time.Since(start).Milliseconds() }()
	kind := strings.ToLower(strings.TrimSpace(chk.Kind))
	res = GateCheckResult{Name: name, Kind: kind, Required: derefOr(chk.Required, true)}
	if kind != "artifact_check" {
		res.Detail = fmt.Sprintf("unsupported check kind %q (conspectus-checkpoint-witness allows artifact_check only)", chk.Kind)
		return
	}
	if strings.TrimSpace(chk.Path) != "" {
		res.Detail = "filesystem path reads are not permitted by conspectus-checkpoint-witness artifact_check"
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

func conspectusParamsFromPayload(payload ConspectusWitnessPayload, auth exthelper.ExecAuthEnvelope, req exthelper.TurnRequest, swarmID, taskName string) ConspectusVerifyParams {
	return ConspectusVerifyParams{
		ObserverPubKey:          strings.TrimSpace(payload.ObserverPubKey),
		ExpectedHistoryHead:     strings.TrimSpace(payload.ExpectedHistoryHead),
		ExpectedPrevHead:        strings.TrimSpace(payload.ExpectedPrevHead),
		ExpectedLeaseGeneration: payload.ExpectedLeaseGeneration,
		ExpectedGrantDigest:     strings.TrimSpace(payload.ExpectedGrantDigest),
		Grant:                   payload.Grant,
		OwnedPaths:              payload.OwnedPaths,
		ReadPaths:               payload.ReadPaths,
		ExpectedSession:         strings.TrimSpace(payload.ExpectedSession),
		ExpectedSwarmID:         strings.TrimSpace(payload.ExpectedSwarmID),
		ExpectedTaskName:        strings.TrimSpace(payload.ExpectedTaskName),
		ContextSwarmID:          swarmID,
		ContextTaskName:         taskName,
		ExpectedTaskID:          strings.TrimSpace(payload.ExpectedTaskID),
		ExpectedProtocolID:      strings.TrimSpace(payload.ExpectedProtocolID),
		ExpectedWorkerID:        strings.TrimSpace(payload.ExpectedWorkerID),
		ExpectedReservationID:   strings.TrimSpace(payload.ExpectedReservationID),
		ExpectedFenceToken:      payload.ExpectedFenceToken,
		WorkspaceRoot:           firstNonEmpty(payload.WorkspaceRoot, req.WorkspaceRoot, auth.WorkspaceRoot),
		VerifyWorkspaceDisk:     payload.VerifyWorkspaceDisk,
	}
}

func conspectusValidateVerifyPins(params ConspectusVerifyParams) (ed25519.PublicKey, string, []string, []string, error) {
	pub, pubHex, err := conspectusParseObserverPubKey(params.ObserverPubKey)
	if err != nil {
		return nil, "", nil, nil, err
	}
	switch {
	case !isLowerHex64(params.ExpectedHistoryHead):
		return nil, "", nil, nil, errors.New("conspectus: expected_history_head must be lowercase 64-hex SHA-256")
	case params.ExpectedPrevHead != "" && !isLowerHex64(params.ExpectedPrevHead):
		return nil, "", nil, nil, errors.New("conspectus: expected_prev_head must be lowercase 64-hex SHA-256")
	case params.ExpectedLeaseGeneration == 0:
		return nil, "", nil, nil, errors.New("conspectus: expected_lease_generation must be > 0")
	case !isLowerHex64(params.ExpectedGrantDigest):
		return nil, "", nil, nil, errors.New("conspectus: expected_grant_digest must be lowercase 64-hex SHA-256")
	case params.VerifyWorkspaceDisk && (strings.TrimSpace(params.WorkspaceRoot) == "" || !filepath.IsAbs(params.WorkspaceRoot)):
		return nil, "", nil, nil, errors.New("conspectus: verify_workspace_disk requires an absolute workspace_root")
	}

	var ownedPaths, readPaths []string
	if params.Grant != nil {
		if params.Grant.LeaseGeneration != params.ExpectedLeaseGeneration {
			return nil, "", nil, nil, fmt.Errorf("conspectus: grant lease_generation %d != expected_lease_generation %d", params.Grant.LeaseGeneration, params.ExpectedLeaseGeneration)
		}
		grantDigest, err := ConspectusGrantDigest(*params.Grant)
		if err != nil || grantDigest != params.ExpectedGrantDigest {
			return nil, "", nil, nil, cmp.Or(err, fmt.Errorf("conspectus: grant digest %s != expected_grant_digest %s", grantDigest, params.ExpectedGrantDigest))
		}
		if ownedPaths, err = conspectusNormalizeScopeList(params.Grant.OwnedPaths, "grant.owned_paths"); err != nil {
			return nil, "", nil, nil, err
		}
		if readPaths, err = conspectusNormalizeScopeList(params.Grant.ReadPaths, "grant.read_paths"); err != nil {
			return nil, "", nil, nil, err
		}
		if params.OwnedPaths != nil {
			if explicit, err := conspectusNormalizeScopeList(*params.OwnedPaths, "owned_paths"); err != nil || !slices.Equal(explicit, ownedPaths) {
				return nil, "", nil, nil, cmp.Or(err, errors.New("conspectus: owned_paths disagrees with grant.owned_paths"))
			}
		}
		if len(params.ReadPaths) > 0 {
			if explicit, err := conspectusNormalizeScopeList(params.ReadPaths, "read_paths"); err != nil || !slices.Equal(explicit, readPaths) {
				return nil, "", nil, nil, cmp.Or(err, errors.New("conspectus: read_paths disagrees with grant.read_paths"))
			}
		}
		return pub, pubHex, ownedPaths, readPaths, nil
	}
	if params.OwnedPaths == nil {
		return nil, "", nil, nil, errors.New("conspectus: owned_paths is required (pass [] for read-only)")
	}
	if ownedPaths, err = conspectusNormalizeScopeList(*params.OwnedPaths, "owned_paths"); err != nil {
		return nil, "", nil, nil, err
	}
	if readPaths, err = conspectusNormalizeScopeList(params.ReadPaths, "read_paths"); err != nil {
		return nil, "", nil, nil, err
	}
	return pub, pubHex, ownedPaths, readPaths, nil
}

func conspectusCheckSourceAmbiguity(payload ConspectusWitnessPayload) error {
	sources := 0
	for _, present := range []bool{
		conspectusHasRawValue(payload.PreCheckpoint) || conspectusHasRawValue(payload.PostCheckpoint),
		conspectusHasRawValue(payload.Bundle),
		strings.TrimSpace(payload.BundleBase64) != "",
		strings.TrimSpace(payload.BundleSlot) != "" || strings.TrimSpace(payload.PreSlot) != "" || strings.TrimSpace(payload.PostSlot) != "",
	} {
		if present {
			sources++
		}
	}
	if sources > 1 {
		return errors.New("conspectus-witness: specify only one checkpoint source (pre/post inline, bundle, bundle_base64, or MCP slot)")
	}
	if strings.TrimSpace(payload.BundleSlot) != "" && (strings.TrimSpace(payload.PreSlot) != "" || strings.TrimSpace(payload.PostSlot) != "") {
		return errors.New("conspectus-witness: cannot combine bundle_slot with pre_slot/post_slot")
	}
	if (strings.TrimSpace(payload.PreSlot) != "") != (strings.TrimSpace(payload.PostSlot) != "") {
		return errors.New("conspectus-witness: pre_slot and post_slot must both be set")
	}
	return nil
}

func conspectusDecodePair(preRaw, postRaw []byte) (*ConspectusCheckpoint, *ConspectusCheckpoint, error) {
	var pre, post ConspectusCheckpoint
	if err := strictDecode(preRaw, &pre); err != nil {
		return nil, nil, fmt.Errorf("conspectus: invalid pre checkpoint JSON: %w", err)
	}
	if err := strictDecode(postRaw, &post); err != nil {
		return nil, nil, fmt.Errorf("conspectus: invalid post checkpoint JSON: %w", err)
	}
	return &pre, &post, nil
}

func conspectusLoadCheckpoints(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName string, payload ConspectusWitnessPayload) (*ConspectusCheckpoint, *ConspectusCheckpoint, string, int, error) {
	if err := conspectusCheckSourceAmbiguity(payload); err != nil {
		return nil, nil, "", 0, err
	}
	if hasPre, hasPost := conspectusHasRawValue(payload.PreCheckpoint), conspectusHasRawValue(payload.PostCheckpoint); hasPre || hasPost {
		if !hasPre {
			return nil, nil, "", 0, errors.New("conspectus: missing pre checkpoint")
		}
		if !hasPost {
			return nil, nil, "", 0, errors.New("conspectus: missing post checkpoint")
		}
		pre, post, err := conspectusDecodePair(payload.PreCheckpoint, payload.PostCheckpoint)
		return pre, post, "", 0, err
	}
	if conspectusHasRawValue(payload.Bundle) {
		return conspectusDecodeBundleBytes(bytes.Clone(payload.Bundle), payload.ExpectedBundleSHA256, 0)
	}
	if b64 := strings.TrimSpace(payload.BundleBase64); b64 != "" {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, nil, "", 0, fmt.Errorf("conspectus: invalid bundle_base64: %w", err)
		}
		if len(raw) == 0 {
			return nil, nil, "", 0, errors.New("conspectus: empty checkpoint bundle")
		}
		return conspectusDecodeBundleBytes(raw, payload.ExpectedBundleSHA256, 0)
	}
	if client != nil && taskName != "" {
		if preSlot := strings.TrimSpace(payload.PreSlot); preSlot != "" {
			preRaw, c1, err := readVerifiedMCPArtifact(ctx, client, swarmID, taskName, preSlot)
			if err != nil {
				return nil, nil, "", c1, fmt.Errorf("conspectus: missing pre checkpoint (%w)", err)
			}
			postRaw, c2, err := readVerifiedMCPArtifact(ctx, client, swarmID, taskName, strings.TrimSpace(payload.PostSlot))
			if err != nil {
				return nil, nil, "", c1 + c2, fmt.Errorf("conspectus: missing post checkpoint (%w)", err)
			}
			pre, post, err := conspectusDecodePair(preRaw, postRaw)
			return pre, post, "", c1 + c2, err
		}
		raw, calls, err := readVerifiedMCPArtifact(ctx, client, swarmID, taskName, firstNonEmpty(payload.BundleSlot, ConspectusEvidenceSlot))
		if err != nil {
			return nil, nil, "", calls, fmt.Errorf("conspectus: missing checkpoint bundle (%w)", err)
		}
		return conspectusDecodeBundleBytes(raw, payload.ExpectedBundleSHA256, calls)
	}
	return nil, nil, "", 0, errors.New("conspectus: missing pre and post checkpoints")
}

func conspectusDecodeBundleBytes(raw []byte, wantSHA string, calls int) (*ConspectusCheckpoint, *ConspectusCheckpoint, string, int, error) {
	bundleSHA := sha256Hex(raw)
	if wantSHA != "" && bundleSHA != wantSHA {
		return nil, nil, bundleSHA, calls, fmt.Errorf("conspectus: bundle sha256 mismatch: got %s want %s", bundleSHA, wantSHA)
	}
	var wire conspectusBundleWire
	if err := strictDecode(raw, &wire); err != nil {
		return nil, nil, bundleSHA, calls, fmt.Errorf("conspectus: invalid checkpoint bundle JSON: %w", err)
	}
	if wire.Schema == nil || *wire.Schema != ConspectusBundleSchema {
		return nil, nil, bundleSHA, calls, fmt.Errorf("conspectus: bundle schema must be %q", ConspectusBundleSchema)
	}
	if wire.Pre == nil {
		return nil, nil, bundleSHA, calls, errors.New("conspectus: missing pre checkpoint")
	}
	if wire.Post == nil {
		return nil, nil, bundleSHA, calls, errors.New("conspectus: missing post checkpoint")
	}
	return wire.Pre, wire.Post, bundleSHA, calls, nil
}

func conspectusVerifyBindings(pre, post *ConspectusCheckpoint, params ConspectusVerifyParams) error {
	if pre.Session != post.Session || pre.SwarmID != post.SwarmID || pre.TaskName != post.TaskName ||
		pre.TaskID != post.TaskID || pre.ProtocolID != post.ProtocolID || pre.WorkerID != post.WorkerID ||
		pre.ReservationID != post.ReservationID || pre.FenceToken != post.FenceToken {
		return errors.New("conspectus: pre and post checkpoint metadata bindings differ")
	}
	checks := [][3]string{
		{"session", params.ExpectedSession, pre.Session},
		{"swarm_id", params.ExpectedSwarmID, pre.SwarmID},
		{"task_name", params.ExpectedTaskName, pre.TaskName},
		{"task_id", params.ExpectedTaskID, pre.TaskID},
		{"protocol_id", params.ExpectedProtocolID, pre.ProtocolID},
		{"worker_id", params.ExpectedWorkerID, pre.WorkerID},
		{"reservation_id", params.ExpectedReservationID, pre.ReservationID},
	}
	if params.Grant != nil {
		checks = append(checks,
			[3]string{"grant.swarm_id", strings.TrimSpace(params.Grant.SwarmID), pre.SwarmID},
			[3]string{"grant.task_name", strings.TrimSpace(params.Grant.TaskName), pre.TaskName},
			[3]string{"grant.task_id", strings.TrimSpace(params.Grant.TaskID), pre.TaskID},
			[3]string{"grant.protocol_id", strings.TrimSpace(params.Grant.ProtocolID), pre.ProtocolID},
			[3]string{"grant.worker_id", strings.TrimSpace(params.Grant.WorkerID), pre.WorkerID},
			[3]string{"grant.reservation_id", strings.TrimSpace(params.Grant.ReservationID), pre.ReservationID},
		)
	}
	for _, c := range checks {
		if c[1] != "" && c[2] != c[1] {
			return fmt.Errorf("conspectus: %s mismatch: got %q want %q", c[0], c[2], c[1])
		}
	}
	if params.ContextSwarmID != "" && pre.SwarmID != "" && pre.SwarmID != params.ContextSwarmID {
		return fmt.Errorf("conspectus: swarm_id mismatch: got %q want %q", pre.SwarmID, params.ContextSwarmID)
	}
	if params.ContextTaskName != "" && pre.TaskName != "" && pre.TaskName != params.ContextTaskName {
		return fmt.Errorf("conspectus: task_name mismatch: got %q want %q", pre.TaskName, params.ContextTaskName)
	}
	if params.ExpectedFenceToken != 0 && pre.FenceToken != params.ExpectedFenceToken {
		return fmt.Errorf("conspectus: fence_token mismatch: got %d want %d", pre.FenceToken, params.ExpectedFenceToken)
	}
	if params.Grant != nil && params.Grant.FenceToken != 0 && pre.FenceToken != params.Grant.FenceToken {
		return fmt.Errorf("conspectus: grant.fence_token mismatch: got %d want %d", pre.FenceToken, params.Grant.FenceToken)
	}
	return nil
}

func conspectusDiffAndCheckScope(pre, post *ConspectusCheckpoint, ownedPaths, readPaths []string, out *ConspectusVerifyResult) error {
	preMap := make(map[string]ConspectusFileEntry, len(pre.Files))
	postMap := make(map[string]ConspectusFileEntry, len(post.Files))
	allPaths := make([]string, 0, len(pre.Files)+len(post.Files))
	for _, f := range pre.Files {
		preMap[f.Path] = f
		allPaths = append(allPaths, f.Path)
	}
	for _, f := range post.Files {
		postMap[f.Path] = f
		if _, exists := preMap[f.Path]; !exists {
			allPaths = append(allPaths, f.Path)
		}
	}
	slices.Sort(allPaths)

	for _, p := range allPaths {
		preF, inPre := preMap[p]
		postF, inPost := postMap[p]
		inOwned, inRead := conspectusPathInScopes(p, ownedPaths), conspectusPathInScopes(p, readPaths)

		var diff ConspectusFileDiff
		switch {
		case !inPre && inPost:
			spans, observed, err := conspectusResolveSpans(postF.ChangedSpans, postF.Size, p)
			if err != nil {
				return err
			}
			diff = ConspectusFileDiff{
				Path: p, Kind: "added", PostSHA256: postF.SHA256, PostSize: postF.Size,
				ChangedSpans: spans, SpansObserved: observed, InOwnedPaths: inOwned, InReadPaths: inRead, DirtyPreexist: postF.DirtyPreexist,
			}
			out.AddedPaths = append(out.AddedPaths, p)
		case inPre && !inPost:
			spans, _, _ := conspectusResolveSpans(nil, preF.Size, p)
			diff = ConspectusFileDiff{
				Path: p, Kind: "deleted", PreSHA256: preF.SHA256, PreSize: preF.Size,
				ChangedSpans: spans, InOwnedPaths: inOwned, InReadPaths: inRead, DirtyPreexist: preF.DirtyPreexist,
			}
			out.DeletedPaths = append(out.DeletedPaths, p)
		default:
			if preF.SHA256 == postF.SHA256 && preF.Size != postF.Size {
				return fmt.Errorf("conspectus: inconsistent sha256/size on %q (%d vs %d)", p, preF.Size, postF.Size)
			}
			if preF.SHA256 == postF.SHA256 && preF.Size == postF.Size && preF.Mode == postF.Mode {
				if len(postF.ChangedSpans) > 0 {
					return fmt.Errorf("conspectus: non-empty changed_spans on unchanged file %q", p)
				}
				out.UntouchedFilesCount++
				if !inOwned || inRead || preF.DirtyPreexist || postF.DirtyPreexist {
					out.UntouchedPeerPaths = append(out.UntouchedPeerPaths, p)
				}
				continue
			}
			spans, observed, err := conspectusResolveSpans(postF.ChangedSpans, max(preF.Size, postF.Size), p)
			if err != nil {
				return err
			}
			diff = ConspectusFileDiff{
				Path: p, Kind: "modified", PreSHA256: preF.SHA256, PostSHA256: postF.SHA256,
				PreSize: preF.Size, PostSize: postF.Size, ChangedSpans: spans, SpansObserved: observed,
				InOwnedPaths: inOwned, InReadPaths: inRead, DirtyPreexist: preF.DirtyPreexist || postF.DirtyPreexist,
			}
			out.ModifiedPaths = append(out.ModifiedPaths, p)
		}
		conspectusRecordScopeViolation(&diff, out)
		out.Diffs = append(out.Diffs, diff)
	}
	return nil
}

func conspectusResolveSpans(observed []ConspectusByteRange, maxSize int64, filePath string) ([]ConspectusByteRange, bool, error) {
	if len(observed) > 0 {
		if err := conspectusValidateSpans(observed, maxSize, filePath); err != nil {
			return nil, false, err
		}
		return slices.Clone(observed), true, nil
	}
	if maxSize > 0 {
		return []ConspectusByteRange{{Offset: 0, Length: maxSize}}, false, nil
	}
	return nil, false, nil
}

func conspectusRecordScopeViolation(diff *ConspectusFileDiff, out *ConspectusVerifyResult) {
	if diff.InReadPaths {
		diff.Violation = "read_path_mutated"
		out.Violations = append(out.Violations, fmt.Sprintf("read_path_mutated: %s %s", diff.Kind, diff.Path))
		return
	}
	if !diff.InOwnedPaths {
		verb := map[string]string{"added": "out_of_scope_add", "modified": "out_of_scope_modify", "deleted": "out_of_scope_delete"}[diff.Kind]
		diff.Violation = verb
		suffix := ""
		if diff.DirtyPreexist {
			suffix = " (pre-existing dirty peer file)"
		}
		out.Violations = append(out.Violations, fmt.Sprintf("%s: %s%s", verb, diff.Path, suffix))
	}
}

func conspectusVerifyDiskState(workspaceRoot string, post *ConspectusCheckpoint, deletedPaths []string) error {
	root, err := os.OpenRoot(workspaceRoot)
	if err != nil {
		return fmt.Errorf("conspectus: open workspace root for disk verification: %w", err)
	}
	defer root.Close()

	for _, f := range post.Files {
		parent, leaf, err := conspectusOpenParent(root, f.Path, false)
		if err != nil {
			return err
		}
		linfo, lerr := parent.Lstat(leaf)
		if lerr != nil {
			parent.Close()
			return fmt.Errorf("conspectus: disk file %q missing or inaccessible: %w", f.Path, lerr)
		}
		data, _, rerr := conspectusReadRegularFile(parent, leaf, f.Path, linfo)
		if err := errors.Join(rerr, parent.Close()); err != nil {
			return err
		}
		if int64(len(data)) != f.Size || sha256Hex(data) != f.SHA256 {
			return fmt.Errorf("conspectus: disk file %q drifted from signed post checkpoint", f.Path)
		}
	}
	for _, rel := range deletedPaths {
		parent, leaf, err := conspectusOpenParent(root, rel, true)
		if err != nil {
			return err
		}
		if parent == nil {
			continue
		}
		linfo, lerr := parent.Lstat(leaf)
		parent.Close()
		if lerr == nil {
			if linfo.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("conspectus: symlink rejected at deleted path %q", rel)
			}
			return fmt.Errorf("conspectus: deleted path %q still exists on disk", rel)
		}
		if !errors.Is(lerr, os.ErrNotExist) {
			return fmt.Errorf("conspectus: lstat deleted path %q: %w", rel, lerr)
		}
	}
	return nil
}

func conspectusValidateCheckpointStructure(c *ConspectusCheckpoint) error {
	switch {
	case c.Schema != ConspectusCheckpointSchema:
		return fmt.Errorf("conspectus: schema must be %q", ConspectusCheckpointSchema)
	case c.Phase != "pre" && c.Phase != "post":
		return fmt.Errorf("conspectus: phase must be \"pre\" or \"post\", got %q", c.Phase)
	case c.LeaseGeneration == 0:
		return errors.New("conspectus: lease_generation must be > 0")
	case !isLowerHex64(c.GrantDigest):
		return errors.New("conspectus: grant_digest must be lowercase 64-hex SHA-256")
	case c.Sequence == 0:
		return errors.New("conspectus: sequence must be > 0")
	case !isLowerHex64(c.PrevHead):
		return errors.New("conspectus: prev_head must be lowercase 64-hex SHA-256")
	case c.ObserverPubKey != "" && !isLowerHex64(c.ObserverPubKey):
		return errors.New("conspectus: observer_pub_key must be lowercase 64-hex")
	case c.Files == nil:
		return errors.New("conspectus: files array is required")
	case len(c.Files) > conspectusMaxFiles:
		return fmt.Errorf("conspectus: file count %d exceeds limit %d", len(c.Files), conspectusMaxFiles)
	}
	if c.ObservedAt != "" {
		if _, err := time.Parse(time.RFC3339Nano, c.ObservedAt); err != nil {
			return fmt.Errorf("conspectus: invalid observed_at timestamp: %w", err)
		}
	}
	prevPath := ""
	for i, f := range c.Files {
		if err := conspectusValidateFilePath(f.Path); err != nil {
			return err
		}
		if i > 0 && f.Path <= prevPath {
			return fmt.Errorf("conspectus: duplicate or unsorted file path %q after %q", f.Path, prevPath)
		}
		prevPath = f.Path
		switch {
		case f.IsSymlink:
			return fmt.Errorf("conspectus: symlink entry rejected at %q", f.Path)
		case f.Mode != 0 && (os.FileMode(f.Mode)&^os.ModePerm) != 0:
			return fmt.Errorf("conspectus: non-regular file mode %#o rejected at %q", f.Mode, f.Path)
		case f.Size < 0:
			return fmt.Errorf("conspectus: negative file size %d at %q", f.Size, f.Path)
		case !isLowerHex64(f.SHA256):
			return fmt.Errorf("conspectus: invalid sha256 at %q", f.Path)
		case f.Size == 0 && f.SHA256 != conspectusEmptySHA256:
			return fmt.Errorf("conspectus: zero-byte file %q has non-empty sha256", f.Path)
		case f.Size > 0 && f.SHA256 == conspectusEmptySHA256:
			return fmt.Errorf("conspectus: non-empty file %q has empty-byte sha256", f.Path)
		}
		if len(f.ChangedSpans) > 0 {
			bound := int64(1 << 62)
			if c.Phase == "pre" {
				bound = f.Size
			}
			if err := conspectusValidateSpans(f.ChangedSpans, bound, f.Path); err != nil {
				return err
			}
		}
	}
	return nil
}

func conspectusValidateSpans(spans []ConspectusByteRange, maxSize int64, filePath string) error {
	if len(spans) > conspectusMaxSpansPerFile {
		return fmt.Errorf("conspectus: changed_spans count %d exceeds limit %d at %q", len(spans), conspectusMaxSpansPerFile, filePath)
	}
	var prevEnd int64
	for i, s := range spans {
		if s.Offset < 0 || s.Length <= 0 {
			return fmt.Errorf("conspectus: invalid changed_span (%d,+%d) at %q", s.Offset, s.Length, filePath)
		}
		if s.Offset > maxSize || s.Length > maxSize-s.Offset {
			return fmt.Errorf("conspectus: changed_span (%d,+%d) exceeds file bound %d at %q", s.Offset, s.Length, maxSize, filePath)
		}
		if i > 0 && s.Offset < prevEnd {
			return fmt.Errorf("conspectus: unsorted or overlapping changed_spans at %q", filePath)
		}
		prevEnd = s.Offset + s.Length
	}
	return nil
}

func conspectusValidateFilePath(p string) error {
	if p == "" || p == "." || !fs.ValidPath(p) || !utf8.ValidString(p) ||
		strings.ContainsAny(p, "\\:") || strings.IndexByte(p, 0) >= 0 ||
		strings.IndexFunc(p, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) >= 0 {
		return fmt.Errorf("conspectus: invalid or escaping file path %q", p)
	}
	return nil
}

func conspectusNormalizeScopePath(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("conspectus: invalid scope path %q", raw)
	}
	p := raw
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimSuffix(p, "/")
	}
	if err := conspectusValidateFilePath(p); err != nil {
		return "", err
	}
	return p, nil
}

func conspectusNormalizeScopeList(paths []string, field string) ([]string, error) {
	out := make([]string, 0, len(paths))
	seen := make(map[string]bool, len(paths))
	for _, raw := range paths {
		norm, err := conspectusNormalizeScopePath(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", field, err)
		}
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	slices.Sort(out)
	return out, nil
}

func conspectusPathInScopes(p string, scopes []string) bool {
	for _, s := range scopes {
		if p == s || strings.HasPrefix(p, s+"/") {
			return true
		}
	}
	return false
}

func conspectusParseObserverPubKey(raw string) (ed25519.PublicKey, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, "", errors.New("conspectus: pinned observer_pub_key is required")
	}
	if isLowerHex64(s) {
		b, err := hex.DecodeString(s)
		if err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), s, nil
		}
	}
	if len(s) == 44 {
		b, err := base64.StdEncoding.DecodeString(s)
		if err == nil && len(b) == ed25519.PublicKeySize && base64.StdEncoding.EncodeToString(b) == s {
			return ed25519.PublicKey(b), hex.EncodeToString(b), nil
		}
	}
	return nil, "", errors.New("conspectus: observer_pub_key must be lowercase 64-hex or canonical 32-byte base64 Ed25519 public key")
}

func conspectusDecodeSignature(sig string) ([]byte, error) {
	if len(sig) != ed25519.SignatureSize*2 {
		return nil, errors.New("conspectus: signature must be lowercase 128-hex Ed25519 signature")
	}
	for i := 0; i < len(sig); i++ {
		if c := sig[i]; !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, errors.New("conspectus: signature must be lowercase 128-hex Ed25519 signature")
		}
	}
	b, err := hex.DecodeString(sig)
	if err != nil || len(b) != ed25519.SignatureSize {
		return nil, errors.New("conspectus: invalid Ed25519 signature encoding")
	}
	return b, nil
}

func conspectusCanonicalUnsignedBytes(c *ConspectusCheckpoint) ([]byte, error) {
	files := c.Files
	if files == nil {
		files = []ConspectusFileEntry{}
	}
	return conspectusMarshalCanonical(conspectusCanonicalPayload{
		Schema: c.Schema, Phase: c.Phase, Session: c.Session, SwarmID: c.SwarmID,
		TaskName: c.TaskName, TaskID: c.TaskID, ProtocolID: c.ProtocolID, WorkerID: c.WorkerID,
		LeaseGeneration: c.LeaseGeneration, GrantDigest: c.GrantDigest, ReservationID: c.ReservationID,
		FenceToken: c.FenceToken, Sequence: c.Sequence, PrevHead: c.PrevHead,
		ObservedAt: c.ObservedAt, Files: files, ObserverPubKey: c.ObserverPubKey,
	})
}

func conspectusMarshalCanonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

func conspectusSigningPreimage(canonical []byte) []byte {
	pre := make([]byte, 0, len(conspectusSignDomain)+len(canonical))
	return append(append(pre, conspectusSignDomain...), canonical...)
}

func conspectusDigestBytes(canonical, sig []byte) string {
	h := sha256.New()
	h.Write([]byte(conspectusDigestDomain))
	h.Write(canonical)
	h.Write(sig)
	return hex.EncodeToString(h.Sum(nil))
}

// conspectusOpenParent descends component-by-component through root using Lstat + OpenRoot + SameFile,
// rejecting both external escapes and internal relative symlinks.
func conspectusOpenParent(root *os.Root, relPath string, allowMissing bool) (*os.Root, string, error) {
	if err := conspectusValidateFilePath(relPath); err != nil {
		return nil, "", err
	}
	cur, err := root.OpenRoot(".")
	if err != nil {
		return nil, "", err
	}
	for rest, prefix := relPath, ""; ; {
		name, nextRest, more := strings.Cut(rest, "/")
		if !more {
			return cur, name, nil
		}
		segPath := name
		if prefix != "" {
			segPath = prefix + "/" + name
		}
		info, err := cur.Lstat(name)
		if err != nil {
			cur.Close()
			if allowMissing && errors.Is(err, os.ErrNotExist) {
				return nil, "", nil
			}
			return nil, "", fmt.Errorf("conspectus: lstat %q: %w", segPath, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			cur.Close()
			return nil, "", fmt.Errorf("conspectus: symlink directory rejected at %q", segPath)
		}
		if !info.IsDir() {
			cur.Close()
			if allowMissing {
				return nil, "", nil
			}
			return nil, "", fmt.Errorf("conspectus: expected directory at %q", segPath)
		}
		next, err := conspectusDescendDir(cur, name, segPath, info)
		cur.Close()
		if err != nil {
			return nil, "", err
		}
		cur, rest, prefix = next, nextRest, segPath
	}
}

func conspectusDescendDir(parent *os.Root, name, relPath string, linfo os.FileInfo) (*os.Root, error) {
	sub, err := parent.OpenRoot(name)
	if err != nil {
		return nil, fmt.Errorf("conspectus: open dir %q: %w", relPath, err)
	}
	if opened, err := sub.Stat("."); err != nil || !opened.IsDir() || !os.SameFile(linfo, opened) {
		sub.Close()
		return nil, fmt.Errorf("conspectus: directory %q changed while opening", relPath)
	}
	return sub, nil
}

func conspectusReadRegularFile(dir *os.Root, name, relPath string, linfo os.FileInfo) ([]byte, os.FileMode, error) {
	switch {
	case linfo.Mode()&os.ModeSymlink != 0:
		return nil, 0, fmt.Errorf("conspectus: symlink rejected at %q", relPath)
	case !linfo.Mode().IsRegular():
		return nil, 0, fmt.Errorf("conspectus: non-regular file rejected at %q", relPath)
	case linfo.Size() > conspectusMaxFileBytes:
		return nil, 0, fmt.Errorf("conspectus: file %q exceeds max size %d bytes", relPath, conspectusMaxFileBytes)
	}
	f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, 0, fmt.Errorf("conspectus: open %q: %w", relPath, err)
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) || finfo.Size() > conspectusMaxFileBytes {
		return nil, 0, fmt.Errorf("conspectus: file %q changed or invalid while opening", relPath)
	}
	data, err := io.ReadAll(io.LimitReader(f, conspectusMaxFileBytes+1))
	if err != nil {
		return nil, 0, fmt.Errorf("conspectus: read %q: %w", relPath, err)
	}
	if int64(len(data)) > conspectusMaxFileBytes || int64(len(data)) != finfo.Size() {
		return nil, 0, fmt.Errorf("conspectus: file %q exceeded limit or changed during read", relPath)
	}
	return data, finfo.Mode(), nil
}

func conspectusDecodeEnvelope(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := validateJSONValue(dec, tok, 0, true, false); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func conspectusHasRawValue(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func formatConspectusAssessment(action, taskName string, out ConspectusVerifyResult, note string) string {
	var b strings.Builder
	verdict := "APPROVE"
	if out.Dissent {
		verdict = "DISSENT"
	}
	fmt.Fprintf(&b, "%s (%s/%s) for %s:", verdict, conspectusAgentName, action, firstNonEmpty(taskName, "target"))
	if out.Dissent {
		fmt.Fprintf(&b, " verification failed: %s", out.Error)
		for _, v := range out.Violations {
			fmt.Fprintf(&b, "\n- violation: %s", v)
		}
	} else {
		fmt.Fprintf(&b, " verified observer=%.12s head=%.12s lease_gen=%d grant=%.12s (added=%d modified=%d deleted=%d untouched=%d).",
			out.ObserverPubKey, out.HistoryHead, out.LeaseGeneration, out.GrantDigest,
			len(out.AddedPaths), len(out.ModifiedPaths), len(out.DeletedPaths), out.UntouchedFilesCount)
		for _, d := range out.Diffs {
			fmt.Fprintf(&b, "\n- [%s] %s%s", d.Kind, d.Path, conspectusFormatSpans(d.ChangedSpans))
		}
	}
	if n := strings.TrimSpace(note); n != "" {
		b.WriteString(" " + n)
	}
	return truncateString(b.String(), 4000)
}

func conspectusFormatSpans(spans []ConspectusByteRange) string {
	if len(spans) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(" spans=[")
	for i, s := range spans {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%d:+%d", s.Offset, s.Length)
	}
	b.WriteByte(']')
	return b.String()
}

func formatConspectusGateAssessment(taskName string, passed, total int, results []GateCheckResult, note string) string {
	var b strings.Builder
	verdict := "APPROVE"
	if slices.ContainsFunc(results, func(r GateCheckResult) bool { return r.Required && !r.Passed }) {
		verdict = "DISSENT"
	}
	fmt.Fprintf(&b, "%s (%s): %d/%d checks passed for %s.", verdict, conspectusAgentName, passed, total, firstNonEmpty(taskName, "target"))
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
