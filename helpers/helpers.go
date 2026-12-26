// Package helpers implements Nectere's first-party zero-token extensions.
package helpers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/WillBeebe/nectere-extensions/helpers/internal/gatesw5"
	"github.com/WillBeebe/nectere/sdk/exthelper"
)

func gatesStrMeta(s string, maxBytes int) (val string, empty, tooLong, validUTF8 bool) {
	empty = s == ""
	validUTF8 = utf8.ValidString(s)
	tooLong = len(s) > maxBytes
	if validUTF8 && !tooLong {
		val = s
	}
	return val, empty, tooLong, validUTF8
}

func gatesOutcomeErr(out gatesw5.GateOutcome, ferr error, fallbackMsg string) error {
	if ferr != nil {
		return ferr
	}
	if !out.Ok {
		if out.Message != "" {
			return errors.New(out.Message)
		}
		return errors.New(fallbackMsg)
	}
	return nil
}

func posOr[T ~int | ~int64 | ~float64](v, def T) T {
	if v <= 0 {
		return def
	}
	return v
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func readVerifiedMCPArtifact(ctx context.Context, client exthelper.SidecarClient, swarmID, taskName, slot string) ([]byte, int, error) {
	if client == nil || taskName == "" {
		return nil, 0, errors.New("artifact read requires sidecar client and task_name")
	}
	args := map[string]any{"task_name": taskName, "max_bytes": exthelper.MaxProtocolLineBytes}
	setIfNonEmpty(args, "swarm_id", swarmID)
	setIfNonEmpty(args, "slot", slot)
	callRes, err := client.CallMCP(ctx, "nex_artifact_read", args)
	if err != nil {
		return nil, 1, fmt.Errorf("nex_artifact_read(%s): %w", firstNonEmpty(slot, "default"), err)
	}
	if callRes == nil {
		return nil, 1, errors.New("missing artifact response")
	}
	item, _ := callRes.StructuredContent.(map[string]any)
	content, hasContent := item["content"].(string)
	truncated, hasTruncation := item["truncated"].(bool)
	digest, _ := item["digest"].(string)
	actual := sha256Hex([]byte(content))
	dVal, dEmpty, dTooLong, dUTF8 := gatesStrMeta(digest, 128)
	aVal, aEmpty, aTooLong, aUTF8 := gatesStrMeta(actual, 128)
	out, verr := gatesw5.TryVerifyMcpArtifactResponse(hasContent, hasTruncation, truncated, dVal, dEmpty, dTooLong, dUTF8, aVal, aEmpty, aTooLong, aUTF8)
	if err := gatesOutcomeErr(out, verr, "artifact response lacks complete digest-verified content"); err != nil {
		return nil, 1, err
	}
	return []byte(content), 1, nil
}

// strictDecode rejects duplicate/case-variant keys, unknown fields, invalid
// UTF-8, nulls, excess nesting, and trailing JSON before typed decoding.
func strictDecode(data []byte, dst any) error {
	out, err := gatesw5.TryCheckJsonDecodeState(utf8.Valid(data), 0, 64, false, true, false)
	if err := gatesOutcomeErr(out, err, "invalid UTF-8"); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := validateJSONValue(dec, tok, 0, false, false); err != nil {
		return err
	}
	_, trailErr := dec.Token()
	tOut, tErr := gatesw5.TryCheckJsonDecodeState(true, 0, 64, false, true, trailErr != io.EOF)
	if err := gatesOutcomeErr(tOut, tErr, "unexpected trailing JSON"); err != nil {
		return err
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

// decodeStrictEnvelope rejects invalid UTF-8, duplicate/non-lowercase keys,
// unknown fields, excess nesting, and trailing JSON on the outer turn payload.
func decodeStrictEnvelope(data []byte, dst any) error {
	out, err := gatesw5.TryCheckJsonDecodeState(utf8.Valid(data), 0, 64, false, true, false)
	if err := gatesOutcomeErr(out, err, "invalid UTF-8"); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := validateJSONValue(dec, tok, 0, true, true); err != nil {
		return err
	}
	_, trailErr := dec.Token()
	tOut, tErr := gatesw5.TryCheckJsonDecodeState(true, 0, 64, false, true, trailErr != io.EOF)
	if err := gatesOutcomeErr(tOut, tErr, "unexpected trailing JSON"); err != nil {
		return err
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func validateJSONValue(dec *json.Decoder, tok json.Token, depth int, allowNull, skipRawPayloadFields bool) error {
	out, err := gatesw5.TryCheckJsonDecodeState(true, int64(depth), 64, tok == nil, allowNull, false)
	if err := gatesOutcomeErr(out, err, "invalid JSON state"); err != nil {
		return err
	}
	if tok == nil {
		return nil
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
			lower := strings.ToLower(key)
			kOut, kErr := gatesw5.TryCheckJsonKeyPolicy(ok, key == lower, seen[lower], true)
			if !ok {
				return gatesOutcomeErr(kOut, kErr, "object key must be a string")
			}
			if kErr != nil {
				return kErr
			}
			if !kOut.Ok {
				return fmt.Errorf("duplicate or non-lowercase JSON key %q", key)
			}
			seen[lower] = true
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if skipRawPayloadFields && depth == 0 && (key == "input" || key == "expected_output") {
				if err := skipJSONValue(dec, vt, depth+1); err != nil {
					return err
				}
				continue
			}
			if err := validateJSONValue(dec, vt, depth+1, allowNull, false); err != nil {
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
			if err := validateJSONValue(dec, vt, depth+1, allowNull, false); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return nil
}

func skipJSONValue(dec *json.Decoder, tok json.Token, depth int) error {
	out, err := gatesw5.TryCheckJsonDecodeState(true, int64(depth), 64, false, true, false)
	if err := gatesOutcomeErr(out, err, "JSON nesting exceeds 64 levels"); err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		for dec.More() {
			if _, err := dec.Token(); err != nil {
				return err
			}
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := skipJSONValue(dec, vt, depth+1); err != nil {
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
			if err := skipJSONValue(dec, vt, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func isLowerHex64(s string) bool {
	val, empty, tooLong, validUTF8 := gatesStrMeta(s, 128)
	ok, err := gatesw5.TryIsLowerHex64(val, empty, tooLong, validUTF8)
	return err == nil && ok
}
