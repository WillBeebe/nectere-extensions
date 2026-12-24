package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/WillBeebe/nectere-extensions/cmd/nectere-speculum-witness/engine/internal/speculumw5/formapolicy"
	"github.com/WillBeebe/speculum"
)

const (
	// FormaRecipeSchema matches github.com/WillBeebe/speculum/forma's recipe schema.
	FormaRecipeSchema = "forma.recipe/v1"
	// MaxFormaRecipeBytes caps canonical forma.recipe/v1 JSON inputs.
	MaxFormaRecipeBytes = 64 << 10
)

// FormaRecipe mirrors canonical forma.recipe/v1 JSON locally without importing
// github.com/WillBeebe/speculum/forma (keeping os/exec out of witness builds).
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

func toFariFormaRecipe(r FormaRecipe) formapolicy.FormaRecipeIn {
	schema, schemaEmpty, schemaTooLong, schemaUTF8 := prepBoundedStr(r.Schema, 128)
	src, srcEmpty, srcTooLong, srcUTF8 := prepBoundedStr(r.SourceSHA256, 128)
	gv, gvEmpty, gvTooLong, gvUTF8 := prepBoundedStr(r.GoVersion, 1024)
	goos, goosEmpty, goosTooLong, goosUTF8 := prepBoundedStr(r.GOOS, 64)
	goarch, goarchEmpty, goarchTooLong, goarchUTF8 := prepBoundedStr(r.GOARCH, 64)
	goamd64, goamd64Empty, goamd64TooLong, goamd64UTF8 := prepBoundedStr(r.GOAMD64, 64)
	flags, flagsTooMany, flagsAnyTooLong := prepBoundedStrSlice(r.BuildFlags, 16, 128)
	return formapolicy.FormaRecipeIn{
		Schema: schema, SchemaEmpty: schemaEmpty, SchemaTooLong: schemaTooLong, SchemaUtf8Ok: schemaUTF8,
		SourceSha256: src, SourceEmpty: srcEmpty, SourceTooLong: srcTooLong, SourceUtf8Ok: srcUTF8,
		GoVersion: gv, GoVersionEmpty: gvEmpty, GoVersionTooLong: gvTooLong, GoVersionUtf8Ok: gvUTF8, GoVersionHasTrimWs: strings.TrimSpace(r.GoVersion) != r.GoVersion,
		Goos: goos, GoosEmpty: goosEmpty, GoosTooLong: goosTooLong, GoosUtf8Ok: goosUTF8,
		Goarch: goarch, GoarchEmpty: goarchEmpty, GoarchTooLong: goarchTooLong, GoarchUtf8Ok: goarchUTF8,
		Goamd64: goamd64, Goamd64Empty: goamd64Empty, Goamd64TooLong: goamd64TooLong, Goamd64Utf8Ok: goamd64UTF8,
		CgoEnabled:            r.CGOEnabled,
		BuildFlags:            flags,
		BuildFlagsTooMany:     flagsTooMany,
		BuildFlagsAnyTooLong:  flagsAnyTooLong,
	}
}

// Validate enforces the deterministic Linux amd64/v1 zero-cgo forma.recipe/v1 invariants via Fari 5.
func (r FormaRecipe) Validate() error {
	res, err := formapolicy.TryValidateFormaRecipe(toFariFormaRecipe(r))
	if err != nil {
		return fariInternalError("formapolicy", "ValidateFormaRecipe", err)
	}
	if !res.Ok {
		return errors.New(res.Message)
	}
	return nil
}

// Marshal encodes a validated FormaRecipe to canonical JSON (matching
// forma.Recipe.MarshalBytes byte-for-byte) and returns its SHA-256 hex digest.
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

// VerifyFormaRecipe validates canonical forma.recipe/v1 JSON bytes without executing external tools.
func VerifyFormaRecipe(raw []byte, expectedDigest, expectedSource string) (FormaRecipe, string, error) {
	preErr, err := formapolicy.TryVerifyFormaRecipePre(int64(len(raw)), utf8.Valid(raw))
	if err != nil {
		return FormaRecipe{}, "", fariInternalError("formapolicy", "VerifyFormaRecipePre", err)
	}
	if !preErr.Ok {
		switch preErr.Kind {
		case "missing_data":
			return FormaRecipe{}, "", fmt.Errorf("%w: forma recipe is empty", speculum.ErrMissingData)
		case "too_large":
			return FormaRecipe{}, "", fmt.Errorf("%w: forma recipe exceeds %d bytes", errFileTooLarge, MaxFormaRecipeBytes)
		default:
			return FormaRecipe{}, "", errors.New(preErr.Message)
		}
	}
	var recipe FormaRecipe
	if err := decodeStrictJSON(raw, &recipe, false); err != nil {
		return FormaRecipe{}, "", fmt.Errorf("invalid forma.recipe/v1 JSON: %w", err)
	}
	canonRaw, err := json.Marshal(recipe)
	if err != nil {
		return FormaRecipe{}, "", err
	}
	canonRaw = append(canonRaw, '\n')
	digest := sha256Hex(canonRaw)

	dStr, _, dTooLong, dUTF8 := prepBoundedStr(digest, 128)
	edStr, edEmpty, edTooLong, edUTF8 := prepBoundedStr(expectedDigest, 128)
	esStr, esEmpty, esTooLong, esUTF8 := prepBoundedStr(expectedSource, 128)
	postRes, err := formapolicy.TryVerifyFormaRecipePost(formapolicy.FormaPostIn{
		Recipe:                toFariFormaRecipe(recipe),
		CanonicalMatch:        bytes.Equal(raw, canonRaw),
		ActualDigest:          dStr,
		ActualDigestTooLong:   dTooLong,
		ActualDigestUtf8Ok:    dUTF8,
		ExpectedDigest:        edStr,
		ExpectedDigestEmpty:   edEmpty,
		ExpectedDigestTooLong: edTooLong,
		ExpectedDigestUtf8Ok:  edUTF8,
		ExpectedSource:        esStr,
		ExpectedSourceEmpty:   esEmpty,
		ExpectedSourceTooLong: esTooLong,
		ExpectedSourceUtf8Ok:  esUTF8,
	})
	if err != nil {
		return FormaRecipe{}, "", fariInternalError("formapolicy", "VerifyFormaRecipePost", err)
	}
	if !postRes.Ok {
		switch postRes.Kind {
		case "expected_digest":
			if derr := speculum.ValidateSHA256(expectedDigest); derr != nil {
				return FormaRecipe{}, "", fmt.Errorf("invalid expected recipe digest: %w", derr)
			}
			return FormaRecipe{}, "", errors.New(postRes.Message)
		case "digest_mismatch":
			return FormaRecipe{}, "", fmt.Errorf("forma recipe digest mismatch: got %s want %s", digest, expectedDigest)
		case "source_mismatch":
			return FormaRecipe{}, "", fmt.Errorf("forma recipe source_sha256 %s does not match pinned %s", recipe.SourceSHA256, expectedSource)
		default:
			return FormaRecipe{}, "", errors.New(postRes.Message)
		}
	}
	return recipe, digest, nil
}
