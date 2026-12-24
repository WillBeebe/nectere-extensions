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
	if filepath.IsAbs(cleaned) {
		rel, err := filepath.Rel(evalRoot, cleaned)
		if err != nil || !isStrictLocalRel(rel) {
			if absRoot != evalRoot {
				if altRel, altErr := filepath.Rel(absRoot, cleaned); altErr == nil && isStrictLocalRel(altRel) {
					return altRel, nil
				}
			}
			return "", fmt.Errorf("%w: %q is outside workspace root", errPathEscape, rawPath)
		}
		return rel, nil
	}
	if !isStrictLocalRel(cleaned) {
		return "", fmt.Errorf("%w: %q escapes workspace root", errPathEscape, rawPath)
	}
	return cleaned, nil
}

func isStrictLocalRel(rel string) bool {
	if rel == "" || rel == "." || rel == ".." {
		return false
	}
	if !filepath.IsLocal(rel) {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func readConfinedFileBounded(workspaceRoot, filePath string, maxBytes int64) ([]byte, error) {
	f, info, _, err := openConfinedRegularFile(workspaceRoot, filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info.Size() == 0 {
		return nil, fmt.Errorf("%w: file is empty: %s", speculum.ErrMissingData, filePath)
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", errFileTooLarge, filePath, maxBytes)
	}
	var r io.Reader = f
	if maxBytes > 0 {
		r = io.LimitReader(f, maxBytes+1)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: file is empty: %s", speculum.ErrMissingData, filePath)
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", errFileTooLarge, filePath, maxBytes)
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
		if firstDiff == nil {
			minN := min(nA, nB)
			for i := 0; i < minN; i++ {
				if bufA[i] != bufB[i] {
					d := offset + int64(i)
					firstDiff = &d
					break
				}
			}
			if firstDiff == nil && nA != nB {
				d := offset + int64(minN)
				firstDiff = &d
			}
		}
		if nA == 0 && nB == 0 {
			break
		}
		offset += int64(min(nA, nB))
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
	if !utf8.Valid(data) {
		return "", errors.New("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return "", err
	}
	if err := validateJSONValue(dec, tok, 0, true); err != nil {
		return "", err
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", errors.New("unexpected trailing JSON")
	}
	var probe struct {
		Action any `json:"action"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return "", err
	}
	if s, ok := probe.Action.(string); ok {
		return strings.ToLower(strings.TrimSpace(s)), nil
	}
	return "", nil
}

// decodeStrictJSON rejects invalid UTF-8, duplicate or non-lowercase object keys,
// unknown fields, excess nesting (>64), trailing JSON, and optionally null values.
func decodeStrictJSON(data []byte, dst any, allowNull bool) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := validateJSONValue(dec, tok, 0, allowNull); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func validateJSONValue(dec *json.Decoder, tok json.Token, depth int, allowNull bool) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("JSON nesting exceeds %d levels", maxJSONDepth)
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
		seen := make(map[string]bool)
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kt.(string)
			if !ok {
				return errors.New("object key must be a string")
			}
			lower := strings.ToLower(key)
			if key != lower || seen[lower] {
				return fmt.Errorf("duplicate or non-lowercase JSON key %q", key)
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
