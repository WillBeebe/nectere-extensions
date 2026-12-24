// Package portusgrant implements wire-compatible Ed25519-signed Portus v2
// transfer grants ("portus/grant/v2") and path/digest validation helpers on top
// of github.com/WillBeebe/nexum/v3/portus and github.com/WillBeebe/nexum/v3/nex
// backed by the Fari 5 grantw5 policy core without depending on retired
// github.com/WillBeebe/catena-kit/portus.
package portusgrant

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/WillBeebe/nectere-extensions/internal/portusgrant/internal/grantw5"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/portus"
)

const (
	// SignDomain namespaces Ed25519 SignedGrant signatures in nexum/v3.
	SignDomain = "portus/grant/v2"
	// DefaultSlot is the default artifact output slot name.
	DefaultSlot = "output"

	maxScopeTokenLen = 256
	maxPeerLen       = 256
	maxFenceTokenLen = 256
)

var (
	ErrInvalidGrant     = errors.New("portus/grant: invalid grant")
	ErrInvalidSignature = errors.New("portus/grant: invalid signature")
	ErrExpired          = errors.New("portus/grant: grant expired")
	ErrLeaseEvicted     = errors.New("portus/grant: lease generation or fence evicted")
	ErrUnauthorized     = errors.New("portus/grant: unauthorized grant")
	ErrGrantNotFound    = errors.New("portus/grant: grant not found")
)

// Grant binds a single artifact transfer authorization to its exact peer,
// swarm/task/slot scope, Nexum lease generation, fence token, content digest,
// exact byte size, and expiration time.
type Grant struct {
	Peer            string    `json:"peer"`
	SwarmID         string    `json:"swarm_id"`
	TaskName        string    `json:"task_name"`
	Slot            string    `json:"slot"`
	LeaseGeneration uint64    `json:"lease_generation"`
	FenceToken      string    `json:"fence_token"`
	SHA256          string    `json:"sha256"`
	Size            int64     `json:"size"`
	ExpiresAt       time.Time `json:"expires_at"`
}

// SignedGrant carries a Grant along with its issuer's Nexum public ID and
// Ed25519 signature over the canonical representation.
type SignedGrant struct {
	Grant
	IssuerID  string `json:"issuer_id"`
	Signature []byte `json:"signature"`
}

// Scope constrains verification of a SignedGrant against expected caller context.
type Scope struct {
	Peer               string
	SwarmID            string
	TaskName           string
	Slot               string
	MinLeaseGeneration uint64
	FenceToken         string
	SHA256             string
	MaxSize            int64
}

// Key uniquely identifies a grant record.
type Key struct {
	Peer            string
	SwarmID         string
	TaskName        string
	Slot            string
	LeaseGeneration uint64
	FenceToken      string
	SHA256          string
}

type canonicalGrant struct {
	Peer              string `json:"peer"`
	SwarmID           string `json:"swarm_id"`
	TaskName          string `json:"task_name"`
	Slot              string `json:"slot"`
	LeaseGeneration   uint64 `json:"lease_generation"`
	FenceToken        string `json:"fence_token"`
	SHA256            string `json:"sha256"`
	Size              int64  `json:"size"`
	ExpiresAtUnixNano int64  `json:"expires_at_unix_nano"`
}

func (g Grant) canonical() canonicalGrant {
	return canonicalGrant{
		Peer:              g.Peer,
		SwarmID:           g.SwarmID,
		TaskName:          g.TaskName,
		Slot:              g.Slot,
		LeaseGeneration:   g.LeaseGeneration,
		FenceToken:        g.FenceToken,
		SHA256:            g.SHA256,
		Size:              g.Size,
		ExpiresAtUnixNano: g.ExpiresAt.UTC().UnixNano(),
	}
}

// Key returns the lookup key for g.
func (g Grant) Key() Key {
	return Key{
		Peer:            g.Peer,
		SwarmID:         g.SwarmID,
		TaskName:        g.TaskName,
		Slot:            g.Slot,
		LeaseGeneration: g.LeaseGeneration,
		FenceToken:      g.FenceToken,
		SHA256:          g.SHA256,
	}
}

// Approval extracts the pinned content approval for portus.Transfer.
func (g Grant) Approval() portus.Approval {
	return portus.Approval{
		SHA256: g.SHA256,
		Size:   g.Size,
	}
}

// Clone returns an independent deep copy of sg.
func (sg SignedGrant) Clone() SignedGrant {
	out := sg
	out.ExpiresAt = sg.ExpiresAt.UTC().Round(0)
	out.Signature = slices.Clone(sg.Signature)
	return out
}

// NormalizeSlot returns DefaultSlot when slot is empty/whitespace.
func NormalizeSlot(slot string) string {
	s := strings.TrimSpace(slot)
	useDefault, err := grantw5.TryNormalizeSlotUseDefault(s == "")
	if err == nil && useDefault {
		return DefaultSlot
	}
	return s
}

// IsStrictLowerHex64 reports whether s is exactly 64 lowercase hexadecimal ASCII characters.
func IsStrictLowerHex64(s string) bool {
	valid := utf8.ValidString(s)
	tooLong := len(s) > 128
	val := ""
	if valid && !tooLong {
		val = s
	}
	ok, err := grantw5.TryCheckStrictLowerHex64(val, int64(len(s)), valid, tooLong)
	if err != nil {
		return false
	}
	return ok
}

// DigestEqual performs a constant-time equality check on two digest strings.
func DigestEqual(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// PartialFilename computes the exact Portus staging partial filename matching
// github.com/WillBeebe/nexum/v3/portus.Transfer.
func PartialFilename(destBase string, approved portus.Approval) string {
	key := sha256.Sum256(fmt.Appendf(nil, "%s/%d/%s", approved.SHA256, approved.Size, destBase))
	return fmt.Sprintf(".portus-%x.part", key)
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// ValidateDestFilePath checks that destPath is a clean, UTF-8, forward-slash
// file path with no control characters, NUL bytes, '..' segments, or reserved
// '.portus-' filename prefix.
func ValidateDestFilePath(destPath string) error {
	validUTF8 := utf8.ValidString(destPath)
	tooLong := len(destPath) > 4096
	pathVal := ""
	if validUTF8 && !tooLong {
		pathVal = destPath
	}
	hasCtrl := hasControlRune(destPath)
	var hasBackslashExt, endsSlashExt, hasDotDotExt bool
	if tooLong && validUTF8 {
		hasBackslashExt = strings.ContainsRune(destPath, '\\')
		endsSlashExt = strings.HasSuffix(destPath, "/")
		for _, seg := range strings.Split(destPath, "/") {
			if seg == ".." {
				hasDotDotExt = true
				break
			}
		}
	}
	clean := filepath.Clean(destPath)
	base := filepath.Base(clean)
	baseTooLong := len(base) > 512
	baseVal := ""
	if validUTF8 && !baseTooLong {
		baseVal = base
	}
	basePortusExt := false
	if baseTooLong {
		basePortusExt = base == "" || base == "." || base == ".." || strings.HasPrefix(strings.ToLower(base), ".portus-")
	}
	res, err := grantw5.TryValidateDestFilePath(grantw5.DestPathReq{
		Path:                pathVal,
		PathEmpty:           destPath == "",
		TrimEmpty:           strings.TrimSpace(destPath) == "",
		ValidUtf8:           validUTF8,
		TooLong:             tooLong,
		HasUnicodeCtrl:      hasCtrl,
		HasBackslashExt:     hasBackslashExt,
		EndsSlashExt:        endsSlashExt,
		HasDotdotSegExt:     hasDotDotExt,
		CleanMismatch:       clean != destPath,
		CleanRootOrDot:      clean == "/" || clean == ".",
		Base:                baseVal,
		BaseEmpty:           base == "",
		BaseTooLong:         baseTooLong,
		BasePortusPrefixExt: basePortusExt,
	})
	if err != nil {
		return fmt.Errorf("portus: destination validation failed: %w", err)
	}
	if !res.Ok {
		return mapDestPathErr(res.ReasonCode, destPath, base)
	}
	return nil
}

func mapDestPathErr(reason int64, destPath, base string) error {
	switch reason {
	case 21:
		return errors.New("portus: destination path is required")
	case 22:
		return errors.New("portus: destination path contains invalid UTF-8")
	case 23:
		return errors.New("portus: destination path contains control characters")
	case 24:
		return fmt.Errorf("portus: destination path %q must use forward slashes", destPath)
	case 25:
		return fmt.Errorf("portus: destination path %q must name a file", destPath)
	case 26:
		return fmt.Errorf("portus: destination path %q must not contain '..' segments", destPath)
	case 27:
		return fmt.Errorf("portus: destination path %q must be clean", destPath)
	default:
		return fmt.Errorf("portus: destination filename %q is invalid", base)
	}
}

// CanonicalizeDarwinAlias translates only the two SIP-sealed macOS root aliases
// (/var -> /private/var and /tmp -> /private/tmp).
func CanonicalizeDarwinAlias(p string) string {
	return CanonicalizeDarwinAliasForOS(runtime.GOOS, p)
}

// CanonicalizeDarwinAliasForOS applies CanonicalizeDarwinAlias for the specified GOOS.
func CanonicalizeDarwinAliasForOS(goos, p string) string {
	validGOOS := utf8.ValidString(goos)
	tooLongGOOS := len(goos) > 64
	goosVal := ""
	if validGOOS && !tooLongGOOS {
		goosVal = goos
	}
	head := p
	if len(head) > 6 {
		head = head[:6]
	}
	match, err := grantw5.TryIsDarwinAlias(goosVal, validGOOS, tooLongGOOS, []byte(head), int64(len(p)))
	if err == nil && match {
		return "/private" + p
	}
	return p
}

func toTokenIn(s string, maxLen int) grantw5.GrantTokenIn {
	validUTF8 := utf8.ValidString(s)
	tooLong := len(s) > maxLen
	val := ""
	if validUTF8 && !tooLong {
		val = s
	}
	return grantw5.GrantTokenIn{
		Val:            val,
		IsEmpty:        s == "",
		TooLong:        tooLong,
		ValidUtf8:      validUTF8,
		TrimmedEq:      strings.TrimSpace(s) == s,
		HasUnicodeCtrl: hasControlRune(s),
		ByteLen:        int64(len(s)),
	}
}

func toGrantValidateReq(g Grant) grantw5.GrantValidateReq {
	validSHA := utf8.ValidString(g.SHA256)
	tooLongSHA := len(g.SHA256) > 128
	shaVal := ""
	if validSHA && !tooLongSHA {
		shaVal = g.SHA256
	}
	return grantw5.GrantValidateReq{
		Peer:            toTokenIn(g.Peer, maxPeerLen),
		SwarmId:         toTokenIn(g.SwarmID, maxScopeTokenLen),
		TaskName:        toTokenIn(g.TaskName, maxScopeTokenLen),
		Slot:            toTokenIn(g.Slot, maxScopeTokenLen),
		LeaseGeneration: g.LeaseGeneration,
		FenceToken:      toTokenIn(g.FenceToken, maxFenceTokenLen),
		Sha256:          shaVal,
		Sha256Empty:     g.SHA256 == "",
		Sha256TooLong:   tooLongSHA,
		Sha256ValidUtf8: validSHA,
		Sha256Len:       int64(len(g.SHA256)),
		Size:            g.Size,
		ExpiresAtZero:   g.ExpiresAt.IsZero(),
	}
}

func mapGrantErr(res grantw5.GrantResult, g Grant, scope Scope) error {
	fieldLabel := func(code int64) string {
		switch code {
		case 1:
			return "peer"
		case 2:
			return "swarm_id"
		case 3:
			return "task_name"
		case 4:
			return "slot"
		case 6:
			return "fence_token"
		default:
			return "token"
		}
	}
	switch res.ReasonCode {
	case 1:
		return fmt.Errorf("%w: invalid %s", ErrInvalidGrant, fieldLabel(res.FieldCode))
	case 2:
		return fmt.Errorf("%w: invalid UTF-8 in %s", ErrInvalidGrant, fieldLabel(res.FieldCode))
	case 3:
		return fmt.Errorf("%w: unsafe characters in %s", ErrInvalidGrant, fieldLabel(res.FieldCode))
	case 4:
		return fmt.Errorf("%w: control character in %s", ErrInvalidGrant, fieldLabel(res.FieldCode))
	case 5:
		return fmt.Errorf("%w: lease_generation must be >= 1", ErrInvalidGrant)
	case 6:
		return fmt.Errorf("%w: invalid sha256 %q", ErrInvalidGrant, g.SHA256)
	case 7:
		return fmt.Errorf("%w: negative size %d", ErrInvalidGrant, g.Size)
	case 8:
		return fmt.Errorf("%w: expires_at is required", ErrInvalidGrant)
	case 9:
		return fmt.Errorf("%w: invalid issuer public key", ErrInvalidSignature)
	case 10:
		return fmt.Errorf("%w: issuer mismatch", ErrInvalidSignature)
	case 11:
		return fmt.Errorf("%w: malformed signature length", ErrInvalidSignature)
	case 12:
		return fmt.Errorf("%w: expired at %s", ErrExpired, g.ExpiresAt.UTC().Format(time.RFC3339Nano))
	case 13:
		return fmt.Errorf("%w: peer mismatch", ErrUnauthorized)
	case 14:
		return fmt.Errorf("%w: swarm_id mismatch", ErrUnauthorized)
	case 15:
		return fmt.Errorf("%w: task_name mismatch", ErrUnauthorized)
	case 16:
		return fmt.Errorf("%w: slot mismatch", ErrUnauthorized)
	case 17:
		return fmt.Errorf("%w: lease generation %d < minimum %d", ErrLeaseEvicted, g.LeaseGeneration, scope.MinLeaseGeneration)
	case 18:
		return fmt.Errorf("%w: fence_token mismatch", ErrUnauthorized)
	case 19:
		return fmt.Errorf("%w: sha256 mismatch", ErrUnauthorized)
	case 20:
		return fmt.Errorf("%w: size %d exceeds max %d", ErrUnauthorized, g.Size, scope.MaxSize)
	default:
		switch res.Sentinel {
		case 1:
			return ErrInvalidGrant
		case 2:
			return ErrInvalidSignature
		case 3:
			return ErrExpired
		case 4:
			return ErrLeaseEvicted
		case 5:
			return ErrUnauthorized
		default:
			return ErrInvalidGrant
		}
	}
}

// Validate checks all structural invariants on g.
func (g Grant) Validate() error {
	res, err := grantw5.TryValidateGrant(toGrantValidateReq(g))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidGrant, err)
	}
	if !res.Ok {
		return mapGrantErr(res, g, Scope{})
	}
	return nil
}

// Sign validates g, normalizes Slot (defaulting empty to "output") and
// ExpiresAt (UTC without monotonic clock), and signs it with issuer's Ed25519
// signing key via nexum/v3.
func Sign(issuer nex.Identity, g Grant) (SignedGrant, error) {
	pub, err := issuer.Public()
	if err != nil || len(issuer.Signing) != ed25519.PrivateKeySize {
		return SignedGrant{}, fmt.Errorf("%w: invalid issuer identity", ErrInvalidGrant)
	}
	if g.Slot == "" {
		g.Slot = DefaultSlot
	}
	g.ExpiresAt = g.ExpiresAt.UTC().Round(0)
	if err := g.Validate(); err != nil {
		return SignedGrant{}, err
	}
	sig := nex.Sign(issuer, SignDomain, g.canonical())
	return SignedGrant{
		Grant:     g,
		IssuerID:  pub.ID(),
		Signature: sig,
	}, nil
}

// Verify checks sg's structure, issuer public key binding, expiration against
// now (defaulting to time.Now().UTC() when zero), and Ed25519 signature.
func Verify(sg SignedGrant, issuerPub nex.Public, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	pubErr := issuerPub.Validate()
	res, err := grantw5.TryVerifyGrantPreSig(grantw5.VerifyGrantReq{
		IssuerPubValid:   pubErr == nil,
		IssuerPubLen:     int64(len(issuerPub.Signing)),
		IssuerIdEmpty:    sg.IssuerID == "",
		IssuerIdMatch:    sg.IssuerID != "" && sg.IssuerID == issuerPub.ID(),
		SigLen:           int64(len(sg.Signature)),
		Grant:            toGrantValidateReq(sg.Grant),
		NowBeforeExpires: now.UTC().Before(sg.ExpiresAt.UTC()),
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidGrant, err)
	}
	if !res.Ok {
		return mapGrantErr(res, sg.Grant, Scope{})
	}
	if err := nex.Verify(issuerPub, SignDomain, sg.Grant.canonical(), sg.Signature); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	return nil
}

// VerifyForScope verifies sg cryptographically and enforces every non-zero
// constraint in scope.
func VerifyForScope(sg SignedGrant, issuerPub nex.Public, scope Scope, now time.Time) error {
	if err := Verify(sg, issuerPub, now); err != nil {
		return err
	}
	res, err := grantw5.TryVerifyScope(grantw5.VerifyScopeReq{
		ScopePeerSet:       scope.Peer != "",
		PeerMatch:          sg.Peer == scope.Peer,
		ScopeSwarmSet:      scope.SwarmID != "",
		SwarmMatch:         sg.SwarmID == scope.SwarmID,
		ScopeTaskSet:       scope.TaskName != "",
		TaskMatch:          sg.TaskName == scope.TaskName,
		ScopeSlotSet:       scope.Slot != "",
		SlotMatch:          sg.Slot == NormalizeSlot(scope.Slot),
		MinLeaseGeneration: scope.MinLeaseGeneration,
		LeaseGeneration:    sg.LeaseGeneration,
		ScopeFenceSet:      scope.FenceToken != "",
		FenceMatch:         subtle.ConstantTimeCompare([]byte(sg.FenceToken), []byte(scope.FenceToken)) == 1,
		ScopeSha256Set:     scope.SHA256 != "",
		Sha256Match:        DigestEqual(sg.SHA256, scope.SHA256),
		MaxSize:            scope.MaxSize,
		Size:               sg.Size,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnauthorized, err)
	}
	if !res.Ok {
		return mapGrantErr(res, sg.Grant, scope)
	}
	return nil
}
