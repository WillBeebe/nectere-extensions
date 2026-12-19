package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/WillBeebe/catena-kit/speculum"
)

const (
	// FormaRecipeSchema matches github.com/WillBeebe/catena-kit/speculum/forma's recipe schema.
	FormaRecipeSchema = "forma.recipe/v1"
	// MaxFormaRecipeBytes caps canonical forma.recipe/v1 JSON inputs.
	MaxFormaRecipeBytes = 64 << 10
)

var canonicalFormaBuildFlags = []string{"-trimpath", "-buildvcs=false", "-ldflags=-buildid="}

// FormaRecipe mirrors catena-kit/speculum/forma.Recipe without importing
// speculum/forma (which imports os/exec to invoke the local go compiler).
// A recipe is verified purely as a canonical equality check and SHA-256 pin.
type FormaRecipe struct {
	Schema       string   `json:"schema"`
	SourceSHA256 string   `json:"source_sha256"`
	GoVersion    string   `json:"go_version"`
	GOOS         string   `json:"goos"`
	GOARCH       string   `json:"goarch"`
	GOAMD64      string   `json:"goamd64"`
	CGOEnabled   bool     `json:"cgo_enabled"`
	BuildFlags   []string `json:"build_flags"`
}

// Validate enforces all canonical Forma recipe invariants without executing any tool.
func (r FormaRecipe) Validate() error {
	if r.Schema != FormaRecipeSchema {
		return fmt.Errorf("forma recipe: unexpected schema %q (want %q)", r.Schema, FormaRecipeSchema)
	}
	if err := speculum.ValidateSHA256(r.SourceSHA256); err != nil {
		return fmt.Errorf("forma recipe: invalid source_sha256: %w", err)
	}
	if r.GoVersion == "" || strings.TrimSpace(r.GoVersion) != r.GoVersion {
		return errors.New("forma recipe: go_version must be a non-empty trimmed string")
	}
	if r.GOOS != "linux" || r.GOARCH != "amd64" || r.GOAMD64 != "v1" {
		return fmt.Errorf("forma recipe: unsupported target %s/%s (%s), want linux/amd64 (v1)", r.GOOS, r.GOARCH, r.GOAMD64)
	}
	if r.CGOEnabled {
		return errors.New("forma recipe: cgo_enabled must be false")
	}
	if !slices.Equal(r.BuildFlags, canonicalFormaBuildFlags) {
		return fmt.Errorf("forma recipe: non-canonical build_flags %v", r.BuildFlags)
	}
	return nil
}

// Marshal encodes r as canonical compact JSON followed by one LF and returns
// its exact lowercase SHA-256 hex digest (matching forma.Plan and forma.SHA256).
func (r FormaRecipe) Marshal() ([]byte, string, error) {
	if err := r.Validate(); err != nil {
		return nil, "", err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, "", err
	}
	raw = append(raw, '\n')
	return raw, sha256Hex(raw), nil
}

// VerifyFormaRecipe strictly parses canonical forma.recipe/v1 bytes, verifies
// canonical serialization and invariants, checks expectedDigest when provided,
// and cross-checks source_sha256 against expectedSource when expectedSource is
// a lowercase 64-hex SHA-256 digest.
func VerifyFormaRecipe(raw []byte, expectedDigest, expectedSource string) (FormaRecipe, string, error) {
	if len(raw) == 0 {
		return FormaRecipe{}, "", fmt.Errorf("%w: forma recipe is empty", speculum.ErrMissingData)
	}
	if len(raw) > MaxFormaRecipeBytes {
		return FormaRecipe{}, "", fmt.Errorf("%w: forma recipe exceeds %d bytes", errFileTooLarge, MaxFormaRecipeBytes)
	}
	var recipe FormaRecipe
	if err := decodeStrictJSON(raw, &recipe, false); err != nil {
		return FormaRecipe{}, "", fmt.Errorf("forma recipe: invalid JSON: %w", err)
	}
	canonical, digest, err := recipe.Marshal()
	if err != nil {
		return FormaRecipe{}, "", err
	}
	if !bytes.Equal(raw, canonical) {
		return FormaRecipe{}, "", errors.New("forma recipe: noncanonical JSON encoding (must be compact JSON + trailing LF)")
	}
	if expectedDigest != "" {
		if err := speculum.ValidateSHA256(expectedDigest); err != nil {
			return FormaRecipe{}, "", fmt.Errorf("forma recipe: expected_recipe_digest: %w", err)
		}
		if digest != expectedDigest {
			return FormaRecipe{}, "", fmt.Errorf("forma recipe: digest mismatch: got %s want %s", digest, expectedDigest)
		}
	}
	if expectedSource != "" && isLowerHex64(expectedSource) && recipe.SourceSHA256 != expectedSource {
		return FormaRecipe{}, "", fmt.Errorf("forma recipe: source_sha256 %s does not match expected source %s", recipe.SourceSHA256, expectedSource)
	}
	return recipe, digest, nil
}
