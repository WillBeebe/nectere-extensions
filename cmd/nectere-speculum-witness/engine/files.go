package engine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/WillBeebe/nectere-extensions/cmd/nectere-speculum-witness/engine/internal/speculumw5/filespolicy"
	"github.com/WillBeebe/speculum"
)

const (
	streamChunkSize = 64 * 1024
	maxJSONDepth    = 64
)

var (
	errPathEscape      = errors.New("path escapes workspace root")
	errSymlinkRejected = errors.New("refusing to follow symlink")
	errNotRegularFile  = errors.New("path is not a regular file")
	errFileChanged     = errors.New("file identity changed during open")
	errFileTooLarge    = errors.New("file exceeds maximum allowed size")
)

// openConfinedRegularFile opens filePath strictly inside workspaceRoot using
// os.OpenRoot component-by-component traversal, Lstat symlink rejection on
// every component, O_NOFOLLOW|O_NONBLOCK on leaf open, and os.SameFile identity
// verification between Lstat and the opened file descriptor.
func openConfinedRegularFile(workspaceRoot, filePath string) (*os.File, os.FileInfo, string, error) {
	ws := strings.TrimSpace(workspaceRoot)
	if ws == "" {
		return nil, nil, "", fmt.Errorf("%w: workspace_root is required for local file verification", speculum.ErrInvalidInput)
	}
	rawPath := strings.TrimSpace(filePath)
	if rawPath == "" {
		return nil, nil, "", fmt.Errorf("%w: file path is required", speculum.ErrMissingData)
	}
	if strings.ContainsRune(rawPath, 0) {
		return nil, nil, "", fmt.Errorf("%w: file path contains NUL byte", speculum.ErrInvalidInput)
	}

	absRoot, err := filepath.Abs(ws)
	if err != nil {
		return nil, nil, "", fmt.Errorf("%w: invalid workspace_root: %v", speculum.ErrInvalidInput, err)
	}
	evalRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, nil, "", fmt.Errorf("%w: resolve workspace_root: %v", speculum.ErrInvalidInput, err)
	}

	rel, err := normalizeRelativePath(absRoot, evalRoot, rawPath)
	if err != nil {
		return nil, nil, "", err
	}

	root, err := os.OpenRoot(evalRoot)
	if err != nil {
		return nil, nil, "", fmt.Errorf("open workspace root: %w", err)
	}
	defer root.Close()

	parts := strings.Split(filepath.ToSlash(rel), "/")
	cur := root
	var openedRoots []*os.Root
	defer func() {
		for i := len(openedRoots) - 1; i >= 0; i-- {
			_ = openedRoots[i].Close()
		}
	}()

	for i := 0; i < len(parts)-1; i++ {
		part := parts[i]
		if part == "" || part == "." || part == ".." {
			return nil, nil, "", fmt.Errorf("%w: invalid path segment %q", errPathEscape, filePath)
		}
		dinfo, lerr := cur.Lstat(part)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				return nil, nil, "", fmt.Errorf("%w: %s", speculum.ErrMissingData, filePath)
			}
			return nil, nil, "", fmt.Errorf("%w: %v", errPathEscape, lerr)
		}
		if dinfo.Mode()&os.ModeSymlink != 0 {
			return nil, nil, "", fmt.Errorf("%w: %s", errSymlinkRejected, filePath)
		}
		if !dinfo.IsDir() {
			return nil, nil, "", fmt.Errorf("%w: parent component of %s is not a directory", errNotRegularFile, filePath)
		}
		next, oerr := cur.OpenRoot(part)
		if oerr != nil {
			return nil, nil, "", fmt.Errorf("%w: %v", errPathEscape, oerr)
		}
		openedRoots = append(openedRoots, next)
		cur = next
	}

	leaf := parts[len(parts)-1]
	if leaf == "" || leaf == "." || leaf == ".." {
		return nil, nil, "", fmt.Errorf("%w: invalid filename %q", errPathEscape, filePath)
	}

	linfo, err := cur.Lstat(leaf)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, "", fmt.Errorf("%w: file not found: %s", speculum.ErrMissingData, filePath)
		}
		return nil, nil, "", fmt.Errorf("%w: stat %s: %v", errPathEscape, filePath, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, nil, "", fmt.Errorf("%w: %s", errSymlinkRejected, filePath)
	}
	if !linfo.Mode().IsRegular() {
		return nil, nil, "", fmt.Errorf("%w: %s", errNotRegularFile, filePath)
	}

	f, err := cur.OpenFile(leaf, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, nil, "", fmt.Errorf("%w: %s", errSymlinkRejected, filePath)
		}
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, "", fmt.Errorf("%w: file not found: %s", speculum.ErrMissingData, filePath)
		}
		return nil, nil, "", err
	}

	finfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, "", err
	}
	if !finfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, "", fmt.Errorf("%w: %s", errNotRegularFile, filePath)
	}
	if !os.SameFile(linfo, finfo) {
		_ = f.Close()
		return nil, nil, "", fmt.Errorf("%w: %s", errFileChanged, filePath)
	}

	return f, finfo, rel, nil
}

func normalizeRelativePath(absRoot, evalRoot, rawPath string) (string, error) {
	cleaned := filepath.Clean(rawPath)
	rawIsAbs := filepath.IsAbs(cleaned)
	cStr, cEmpty, cTooLong, cUTF8 := prepBoundedStr(cleaned, 4096)
	rawIsLocal := !rawIsAbs && filepath.IsLocal(cleaned)
	sepPrefix := ".." + string(filepath.Separator)

	var relEval, relAbs string
	var relEvalErr, relAbsErr bool
	if rawIsAbs {
		var err error
		relEval, err = filepath.Rel(evalRoot, cleaned)
		relEvalErr = err != nil
		if absRoot != evalRoot {
			var altErr error
			relAbs, altErr = filepath.Rel(absRoot, cleaned)
			relAbsErr = altErr != nil
		}
	}
	eStr, eEmpty, eTooLong, eUTF8 := prepBoundedStr(relEval, 4096)
	aStr, aEmpty, aTooLong, aUTF8 := prepBoundedStr(relAbs, 4096)
	out, ferr := filespolicy.TryEvalNormPathPolicy(filespolicy.NormPathIn{
		RawCleaned: cStr, RawEmpty: cEmpty, RawTooLong: cTooLong, RawUtf8Ok: cUTF8,
		RawIsAbs: rawIsAbs, RawIsLocal: rawIsLocal, RawHasParentPrefix: strings.HasPrefix(cleaned, sepPrefix),
		RelEval: eStr, RelEvalEmpty: eEmpty, RelEvalTooLong: eTooLong, RelEvalUtf8Ok: eUTF8,
		RelEvalErr: relEvalErr, RelEvalIsLocal: !relEvalErr && filepath.IsLocal(relEval), RelEvalHasParentPrefix: strings.HasPrefix(relEval, sepPrefix),
		HasAltRoot: absRoot != evalRoot,
		RelAbs:     aStr, RelAbsEmpty: aEmpty, RelAbsTooLong: aTooLong, RelAbsUtf8Ok: aUTF8,
		RelAbsErr:  relAbsErr, RelAbsIsLocal: !relAbsErr && filepath.IsLocal(relAbs), RelAbsHasParentPrefix: strings.HasPrefix(relAbs, sepPrefix),
	})
	if ferr != nil {
		return "", fmt.Errorf("%w: %v", errPathEscape, ferr)
	}
	if !out.Ok {
		return "", fmt.Errorf("%w: %q %s", errPathEscape, rawPath, out.Message)
	}
	if out.UseAbsRoot {
		return relAbs, nil
	}
	if rawIsAbs {
		return relEval, nil
	}
	return cleaned, nil
}

func isStrictLocalRel(rel string) bool {
	sepPrefix := ".." + string(filepath.Separator)
	s, empty, tooLong, utf8OK := prepBoundedStr(rel, 4096)
	res, err := filespolicy.TryIsStrictLocalRel(s, empty, tooLong, utf8OK, filepath.IsLocal(rel), strings.HasPrefix(rel, sepPrefix))
	return err == nil && res
}

func boundedFileErr(filePath string, reportedSize, maxBytes int64, isReadLen bool) error {
	dec, err := filespolicy.TryCheckBoundedFileSize(reportedSize, maxBytes, isReadLen)
	if err != nil {
		return fariInternalError("filespolicy", "CheckBoundedFileSize", err)
	}
	if dec.Ok {
		return nil
	}
	switch dec.Kind {
	case "missing_data":
		return fmt.Errorf("%w: file is empty: %s", speculum.ErrMissingData, filePath)
	case "too_large":
		return fmt.Errorf("%w: %s exceeds %d bytes", errFileTooLarge, filePath, maxBytes)
	default:
		return errors.New(dec.Message)
	}
}

func readConfinedFileBounded(workspaceRoot, filePath string, maxBytes int64) ([]byte, error) {
	f, info, _, err := openConfinedRegularFile(workspaceRoot, filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := boundedFileErr(filePath, info.Size(), maxBytes, false); err != nil {
		return nil, err
	}
	var r io.Reader = f
	if maxBytes > 0 {
		r = io.LimitReader(f, maxBytes+1)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	if err := boundedFileErr(filePath, int64(len(data)), maxBytes, true); err != nil {
		return nil, err
	}
	return data, nil
}

// compareOpenFilesStreaming streams two already-opened regular file descriptors
// in fixed-size chunks, computing both SHA-256 digests, sizes, byte equality,
// and exact zero-based first differing byte offset without reopening paths.
func compareOpenFilesStreaming(fa, fb *os.File, labelA, labelB string) (speculum.FileComparison, error) {
	ha := sha256.New()
	hb := sha256.New()
	bufA := make([]byte, streamChunkSize)
	bufB := make([]byte, streamChunkSize)

	var sizeA, sizeB int64
	var firstDiff *int64
	var offset int64

	for {
		nA, errA := readChunk(fa, bufA)
		if errA != nil {
			return speculum.FileComparison{}, errA
		}
		nB, errB := readChunk(fb, bufB)
		if errB != nil {
			return speculum.FileComparison{}, errB
		}
		if nA > 0 {
			ha.Write(bufA[:nA])
			sizeA += int64(nA)
		}
		if nB > 0 {
			hb.Write(bufB[:nB])
			sizeB += int64(nB)
		}
		priorOff := int64(0)
		if firstDiff != nil {
			priorOff = *firstDiff
		}
		diffOut, cerr := filespolicy.TryCompareChunkBytes(bufA[:nA], bufB[:nB], firstDiff != nil, priorOff, offset)
		if cerr != nil {
			return speculum.FileComparison{}, fariInternalError("filespolicy", "CompareChunkBytes", cerr)
		}
		if firstDiff == nil && diffOut.HasDiff {
			d := diffOut.DiffOffset
			firstDiff = &d
		}
		if nA == 0 && nB == 0 {
			break
		}
		offset = diffOut.NextOffset
	}

	return speculum.FileComparison{
		PathA:           labelA,
		PathB:           labelB,
		ByteEqual:       firstDiff == nil && sizeA == sizeB,
		SizeA:           sizeA,
		SizeB:           sizeB,
		SHA256A:         hex.EncodeToString(ha.Sum(nil)),
		SHA256B:         hex.EncodeToString(hb.Sum(nil)),
		FirstDiffOffset: firstDiff,
	}, nil
}

func readChunk(r io.Reader, buf []byte) (int, error) {
	n, err := io.ReadFull(r, buf)
	if errors.Is(err, io.EOF) {
		return 0, nil
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return n, nil
	}
	return n, err
}

// peekStrictAction validates raw JSON structure (UTF-8, lowercase unique keys,
// max nesting, no trailing tokens) and extracts a top-level string "action" if present.
func peekStrictAction(data []byte) (string, error) {
	if err := validateStrictJSONBytes(data, true); err != nil {
		return "", err
	}
	var probe struct {
		Action any `json:"action"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return "", err
	}
	if s, ok := probe.Action.(string); ok {
		aStr, _, aTooLong, aUTF8 := prepBoundedStr(s, 256)
		res, err := filespolicy.TryPeekActionNormalize(aStr, aTooLong, aUTF8)
		if err != nil {
			return "", fariInternalError("filespolicy", "PeekActionNormalize", err)
		}
		if !res.Ok {
			if aTooLong {
				return strings.ToLower(strings.TrimSpace(s)), nil
			}
			return "", errors.New(res.Err)
		}
		return res.Val, nil
	}
	return "", nil
}

func validateStrictJSONBytes(data []byte, allowNull bool) error {
	utf8OK := utf8.Valid(data)
	topCheck, err := filespolicy.TryCheckStrictJsonNode(filespolicy.StrictJsonCheckIn{
		ValidUtf8: utf8OK, HasTopToken: true, HasTrailing: false,
		Depth: 0, IsNull: false, AllowNull: allowNull,
		HasKey: false, KeyIsString: true, KeyIsLower: true, KeyDuplicate: false,
	})
	if err != nil {
		return fariInternalError("filespolicy", "CheckStrictJsonNode", err)
	}
	if !topCheck.Ok {
		return errors.New(topCheck.Message)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := validateJSONValue(dec, tok, 0, allowNull); err != nil {
		return err
	}
	_, trailErr := dec.Token()
	trailCheck, err := filespolicy.TryCheckStrictJsonNode(filespolicy.StrictJsonCheckIn{
		ValidUtf8: true, HasTopToken: true, HasTrailing: trailErr != io.EOF,
		Depth: 0, IsNull: false, AllowNull: allowNull,
		HasKey: false, KeyIsString: true, KeyIsLower: true, KeyDuplicate: false,
	})
	if err != nil {
		return fariInternalError("filespolicy", "CheckStrictJsonNode", err)
	}
	if !trailCheck.Ok {
		return errors.New(trailCheck.Message)
	}
	return nil
}

// decodeStrictJSON rejects invalid UTF-8, duplicate or non-lowercase object keys,
// unknown fields, excess nesting (>64), trailing JSON, and optionally null values.
func decodeStrictJSON(data []byte, dst any, allowNull bool) error {
	if err := validateStrictJSONBytes(data, allowNull); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func validateJSONValue(dec *json.Decoder, tok json.Token, depth int, allowNull bool) error {
	nodeCheck, err := filespolicy.TryCheckStrictJsonNode(filespolicy.StrictJsonCheckIn{
		ValidUtf8: true, HasTopToken: true, HasTrailing: false,
		Depth: int64(depth), IsNull: tok == nil, AllowNull: allowNull,
		HasKey: false, KeyIsString: true, KeyIsLower: true, KeyDuplicate: false,
	})
	if err != nil {
		return fariInternalError("filespolicy", "CheckStrictJsonNode", err)
	}
	if !nodeCheck.Ok {
		return errors.New(nodeCheck.Message)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := make(map[string]bool)
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, isStr := kt.(string)
			lower := strings.ToLower(key)
			keyCheck, kerr := filespolicy.TryCheckStrictJsonNode(filespolicy.StrictJsonCheckIn{
				ValidUtf8: true, HasTopToken: true, HasTrailing: false,
				Depth: int64(depth), IsNull: false, AllowNull: allowNull,
				HasKey: true, KeyIsString: isStr, KeyIsLower: key == lower, KeyDuplicate: seen[lower],
			})
			if kerr != nil {
				return fariInternalError("filespolicy", "CheckStrictJsonNode", kerr)
			}
			if !keyCheck.Ok {
				if isStr && (key != lower || seen[lower]) {
					return fmt.Errorf("duplicate or non-lowercase JSON key %q", key)
				}
				return errors.New(keyCheck.Message)
			}
			seen[lower] = true
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := validateJSONValue(dec, vt, depth+1, allowNull); err != nil {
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
			if err := validateJSONValue(dec, vt, depth+1, allowNull); err != nil {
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
	bStr, _, tooLong, utf8OK := prepBoundedStr(s, 128)
	res, err := filespolicy.TryIsLowerHex64(bStr, s == "", tooLong, utf8OK)
	return err == nil && res
}
