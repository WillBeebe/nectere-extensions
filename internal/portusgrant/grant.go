// Package portusgrant implements wire-compatible Ed25519-signed Portus v2
// transfer grants ("portus/grant/v2") and path/digest validation helpers on top
// of github.com/WillBeebe/nexum/v3/portus and github.com/WillBeebe/nexum/v3/nex
// without depending on retired github.com/WillBeebe/catena-kit/portus.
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
	if s == "" {
		return DefaultSlot
	}
	return s
}

// IsStrictLowerHex64 reports whether s is exactly 64 lowercase hexadecimal ASCII characters.
func IsStrictLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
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

// ValidateDestFilePath checks that destPath is a clean, UTF-8, forward-slash
// file path with no control characters, NUL bytes, '..' segments, or reserved
// '.portus-' filename prefix.
func ValidateDestFilePath(destPath string) error {
	if strings.TrimSpace(destPath) == "" {
		return errors.New("portus: destination path is required")
	}
	if !utf8.ValidString(destPath) {
		return errors.New("portus: destination path contains invalid UTF-8")
	}
	for _, r := range destPath {
		if r == 0 || unicode.IsControl(r) {
			return errors.New("portus: destination path contains control characters")
		}
	}
	if strings.ContainsRune(destPath, '\\') {
		return fmt.Errorf("portus: destination path %q must use forward slashes", destPath)
	}
	if strings.HasSuffix(destPath, "/") {
		return fmt.Errorf("portus: destination path %q must name a file", destPath)
	}
	for _, seg := range strings.Split(destPath, "/") {
		if seg == ".." {
			return fmt.Errorf("portus: destination path %q must not contain '..' segments", destPath)
		}
	}
	clean := filepath.Clean(destPath)
	if clean != destPath || clean == "/" || clean == "." {
		return fmt.Errorf("portus: destination path %q must be clean", destPath)
	}
	base := filepath.Base(clean)
	if base == "" || base == "." || base == ".." || strings.HasPrefix(strings.ToLower(base), ".portus-") {
		return fmt.Errorf("portus: destination filename %q is invalid", base)
	}
	return nil
}

// CanonicalizeDarwinAlias translates only the two SIP-sealed macOS root aliases
// (/var -> /private/var and /tmp -> /private/tmp).
func CanonicalizeDarwinAlias(p string) string {
	return CanonicalizeDarwinAliasForOS(runtime.GOOS, p)
}

// CanonicalizeDarwinAliasForOS applies CanonicalizeDarwinAlias for the specified GOOS.
func CanonicalizeDarwinAliasForOS(goos, p string) string {
	if goos == "darwin" {
		if p == "/var" || strings.HasPrefix(p, "/var/") ||
			p == "/tmp" || strings.HasPrefix(p, "/tmp/") {
			return "/private" + p
		}
	}
	return p
}

func validateToken(label, s string, maxLen int, allowSlash bool) error {
	if s == "" || len(s) > maxLen || strings.TrimSpace(s) != s {
		return fmt.Errorf("%w: invalid %s", ErrInvalidGrant, label)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: invalid UTF-8 in %s", ErrInvalidGrant, label)
	}
	if !allowSlash {
		if s == "." || s == ".." || strings.ContainsAny(s, `/\`+"\x00") || strings.Contains(s, "..") {
			return fmt.Errorf("%w: unsafe characters in %s", ErrInvalidGrant, label)
		}
	}
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) {
			return fmt.Errorf("%w: control character in %s", ErrInvalidGrant, label)
		}
	}
	return nil
}

// Validate checks all structural invariants on g.
func (g Grant) Validate() error {
	if err := validateToken("peer", g.Peer, maxPeerLen, false); err != nil {
		return err
	}
	if err := validateToken("swarm_id", g.SwarmID, maxScopeTokenLen, false); err != nil {
		return err
	}
	if err := validateToken("task_name", g.TaskName, maxScopeTokenLen, false); err != nil {
		return err
	}
	if err := validateToken("slot", g.Slot, maxScopeTokenLen, false); err != nil {
		return err
	}
	if g.LeaseGeneration == 0 {
		return fmt.Errorf("%w: lease_generation must be >= 1", ErrInvalidGrant)
	}
	if err := validateToken("fence_token", g.FenceToken, maxFenceTokenLen, false); err != nil {
		return err
	}
	if !IsStrictLowerHex64(g.SHA256) {
		return fmt.Errorf("%w: invalid sha256 %q", ErrInvalidGrant, g.SHA256)
	}
	if g.Size < 0 {
		return fmt.Errorf("%w: negative size %d", ErrInvalidGrant, g.Size)
	}
	if g.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: expires_at is required", ErrInvalidGrant)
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
	if err := issuerPub.Validate(); err != nil || len(issuerPub.Signing) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid issuer public key", ErrInvalidSignature)
	}
	if sg.IssuerID == "" || sg.IssuerID != issuerPub.ID() {
		return fmt.Errorf("%w: issuer mismatch", ErrInvalidSignature)
	}
	if len(sg.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed signature length", ErrInvalidSignature)
	}
	if err := sg.Grant.Validate(); err != nil {
		return err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !now.UTC().Before(sg.ExpiresAt.UTC()) {
		return fmt.Errorf("%w: expired at %s", ErrExpired, sg.ExpiresAt.UTC().Format(time.RFC3339Nano))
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
	if scope.Peer != "" && sg.Peer != scope.Peer {
		return fmt.Errorf("%w: peer mismatch", ErrUnauthorized)
	}
	if scope.SwarmID != "" && sg.SwarmID != scope.SwarmID {
		return fmt.Errorf("%w: swarm_id mismatch", ErrUnauthorized)
	}
	if scope.TaskName != "" && sg.TaskName != scope.TaskName {
		return fmt.Errorf("%w: task_name mismatch", ErrUnauthorized)
	}
	if scope.Slot != "" && sg.Slot != NormalizeSlot(scope.Slot) {
		return fmt.Errorf("%w: slot mismatch", ErrUnauthorized)
	}
	if scope.MinLeaseGeneration > 0 && sg.LeaseGeneration < scope.MinLeaseGeneration {
		return fmt.Errorf("%w: lease generation %d < minimum %d", ErrLeaseEvicted, sg.LeaseGeneration, scope.MinLeaseGeneration)
	}
	if scope.FenceToken != "" && subtle.ConstantTimeCompare([]byte(sg.FenceToken), []byte(scope.FenceToken)) != 1 {
		return fmt.Errorf("%w: fence_token mismatch", ErrUnauthorized)
	}
	if scope.SHA256 != "" && !DigestEqual(sg.SHA256, scope.SHA256) {
		return fmt.Errorf("%w: sha256 mismatch", ErrUnauthorized)
	}
	if scope.MaxSize > 0 && sg.Size > scope.MaxSize {
		return fmt.Errorf("%w: size %d exceeds max %d", ErrUnauthorized, sg.Size, scope.MaxSize)
	}
	return nil
}
