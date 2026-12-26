package helpers

import (
	"time"

	speculumengine "github.com/WillBeebe/nectere-extensions/cmd/nectere-speculum-witness/engine"
	"github.com/WillBeebe/nectere/sdk/exthelper"
)

// SpeculumWitnessEngine implements the signed zero-token witness extension
// "speculum-repro-witness".
//
// The core implementation lives in cmd/nectere-speculum-witness/engine so that
// cmd/nectere-speculum-witness never imports package helpers (whose sibling
// gate_witness.go imports os/exec), guaranteeing ZERO os/exec dependencies in
// `go list -deps ./cmd/nectere-speculum-witness`.
type (
	SpeculumWitnessEngine        = speculumengine.SpeculumWitnessEngine
	SpeculumWitnessPayload       = speculumengine.SpeculumWitnessPayload
	SpeculumVerifyResult         = speculumengine.SpeculumVerifyResult
	SpeculumIssue                = speculumengine.SpeculumIssue
	SpeculumCheckSpec            = speculumengine.ArtifactCheckSpec
	SpeculumCheckResult          = speculumengine.ArtifactCheckResult
	SpeculumArtifactWitness      = speculumengine.ArtifactWitnessResult
	SpeculumReproductionEvidence = speculumengine.ReproductionEvidence
	FormaRecipe                  = speculumengine.FormaRecipe
)

const (
	SpeculumAgentName          = speculumengine.AgentName
	SpeculumMethodDomain       = speculumengine.MethodDomain
	SpeculumEvidenceSlot       = speculumengine.DefaultEvidenceSlot
	SpeculumFormaRecipeSchema  = speculumengine.FormaRecipeSchema
	SpeculumVerdictUnavailable = speculumengine.VerdictUnavailable
	SpeculumVerdictPolicyValid = speculumengine.VerdictPolicyValid

	SpeculumReasonPairFingerprintMismatch = speculumengine.ReasonPairFingerprintMismatch
	SpeculumReasonIdentityPinMismatch     = speculumengine.ReasonIdentityPinMismatch
	SpeculumReasonFormaRecipeInvalid      = speculumengine.ReasonFormaRecipeInvalid
	SpeculumReasonChallengeExpired        = speculumengine.ReasonChallengeExpired
	SpeculumReasonChallengeInvalid        = speculumengine.ReasonChallengeInvalid
	SpeculumReasonWitnessUnavailable      = speculumengine.ReasonWitnessUnavailable
	SpeculumReasonSameArtifactFile        = speculumengine.ReasonSameArtifactFile
	SpeculumReasonPathEscape              = speculumengine.ReasonPathEscape
	SpeculumReasonSymlinkRejected         = speculumengine.ReasonSymlinkRejected
)

var _ exthelper.Engine = (*SpeculumWitnessEngine)(nil)

// NewSpeculumWitnessEngine constructs a deterministic Speculum reproduction witness engine.
func NewSpeculumWitnessEngine() *SpeculumWitnessEngine {
	return speculumengine.NewSpeculumWitnessEngine()
}

// NewSpeculumWitnessEngineWithClock constructs a Speculum witness engine using clock for time checks.
func NewSpeculumWitnessEngineWithClock(clock func() time.Time) *SpeculumWitnessEngine {
	return speculumengine.NewSpeculumWitnessEngineWithClock(clock)
}

// VerifyFormaRecipe validates canonical forma.recipe/v1 JSON bytes without executing external tools.
func VerifyFormaRecipe(raw []byte, expectedDigest, expectedSource string) (FormaRecipe, string, error) {
	return speculumengine.VerifyFormaRecipe(raw, expectedDigest, expectedSource)
}
