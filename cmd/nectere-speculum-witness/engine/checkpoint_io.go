package engine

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

	"github.com/WillBeebe/nectere/v2/exthelper"
)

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
	if err := decodeStrictJSON(preRaw, &pre, false); err != nil {
		return nil, nil, fmt.Errorf("conspectus: invalid pre checkpoint JSON: %w", err)
	}
	if err := decodeStrictJSON(postRaw, &post, false); err != nil {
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
	if err := decodeStrictJSON(raw, &wire, false); err != nil {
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

func conspectusHasRawValue(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func formatConspectusAssessment(agentLabel, action, taskName string, out ConspectusVerifyResult, note string) string {
	var b strings.Builder
	verdict := "APPROVE"
	if out.Dissent {
		verdict = "DISSENT"
	}
	fmt.Fprintf(&b, "%s (%s/%s) for %s:", verdict, agentLabel, action, firstNonEmpty(taskName, "target"))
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
	return truncateString(b.String(), MaxAssessmentBytes)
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

func formatConspectusGateAssessment(taskName string, passed, total int, results []ArtifactCheckResult, note string) string {
	var b strings.Builder
	verdict := "APPROVE"
	if slices.ContainsFunc(results, func(r ArtifactCheckResult) bool { return r.Required && !r.Passed }) {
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
	return truncateString(b.String(), MaxAssessmentBytes)
}
