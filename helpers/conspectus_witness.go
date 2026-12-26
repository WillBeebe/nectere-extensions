package helpers

import (
	speculumengine "github.com/WillBeebe/nectere-extensions/cmd/nectere-speculum-witness/engine"
	"github.com/WillBeebe/nectere/sdk/exthelper"
)

// Conspectus checkpoint verification is consolidated into the
// speculum-repro-witness engine (cmd/nectere-speculum-witness/engine) while
// preserving these package-helpers type aliases and constructors for Go callers.
const (
	ConspectusCheckpointSchema = speculumengine.ConspectusCheckpointSchema
	ConspectusBundleSchema     = speculumengine.ConspectusBundleSchema
	ConspectusMethodDomain     = speculumengine.ConspectusMethodDomain
	ConspectusEvidenceSlot     = speculumengine.ConspectusEvidenceSlot
	ConspectusGenesisHead      = speculumengine.ConspectusGenesisHead
	conspectusEmptySHA256      = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

type (
	ConspectusByteRange      = speculumengine.ConspectusByteRange
	ConspectusFileEntry      = speculumengine.ConspectusFileEntry
	ConspectusCheckpoint     = speculumengine.ConspectusCheckpoint
	ConspectusBundle         = speculumengine.ConspectusBundle
	ConspectusGrant          = speculumengine.ConspectusGrant
	ConspectusFileDiff       = speculumengine.ConspectusFileDiff
	ConspectusVerifyParams   = speculumengine.ConspectusVerifyParams
	ConspectusWitnessPayload = speculumengine.ConspectusWitnessPayload
	ConspectusVerifyResult   = speculumengine.ConspectusVerifyResult
	ConspectusWitnessEngine  = speculumengine.ConspectusWitnessEngine
)

var _ exthelper.Engine = (*ConspectusWitnessEngine)(nil)

// NewConspectusWitnessEngine constructs a deterministic Conspectus workspace checkpoint witness engine.
func NewConspectusWitnessEngine() *ConspectusWitnessEngine {
	return speculumengine.NewConspectusWitnessEngine()
}

// ConspectusGrantDigest computes the canonical domain-separated SHA-256 digest of a workspace grant.
func ConspectusGrantDigest(grant ConspectusGrant) (string, error) {
	return speculumengine.ConspectusGrantDigest(grant)
}

// ComputeChangedByteRanges computes the minimal 0-based enclosing byte range [Offset, Offset+Length)
// covering all differences between before and after. Identical slices return nil.
func ComputeChangedByteRanges(before, after []byte) []ConspectusByteRange {
	return speculumengine.ComputeChangedByteRanges(before, after)
}

// CaptureWorkspaceFiles safely snapshots workspace regular files using os.OpenRoot,
// component-by-component Lstat+OpenRoot+SameFile descent, leaf O_NOFOLLOW+SameFile,
// and bounded reads. Any symlink or workspace escape fails closed.
func CaptureWorkspaceFiles(workspaceRoot string, targetPaths []string, prevContents map[string][]byte) ([]ConspectusFileEntry, map[string][]byte, error) {
	return speculumengine.CaptureWorkspaceFiles(workspaceRoot, targetPaths, prevContents)
}

// VerifyConspectusCheckpoints performs full fail-closed cryptographic, history-chain,
// lease/grant binding, exact byte-range diff, and owned_paths/read_paths scope verification
// over a paired pre and post workspace checkpoint.
func VerifyConspectusCheckpoints(pre, post *ConspectusCheckpoint, params ConspectusVerifyParams) (ConspectusVerifyResult, error) {
	return speculumengine.VerifyConspectusCheckpoints(pre, post, params)
}
