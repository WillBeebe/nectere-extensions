package portusgrant

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/portus"
)

func testSHA256(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

func TestPortusGrantW5ValidateSignVerifyScope(t *testing.T) {
	issuer, err := nex.NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	pub, err := issuer.Public()
	if err != nil {
		t.Fatalf("Public: %v", err)
	}
	other, err := nex.NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity other: %v", err)
	}
	otherPub, _ := other.Public()

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	digest := testSHA256("grantw5-payload")
	baseGrant := Grant{
		Peer:            "peer-1",
		SwarmID:         "swm-1",
		TaskName:        "task-1",
		Slot:            "",
		LeaseGeneration: 2,
		FenceToken:      "fence-1",
		SHA256:          digest,
		Size:            15,
		ExpiresAt:       now.Add(time.Minute),
	}

	sg, err := Sign(issuer, baseGrant)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if sg.Slot != DefaultSlot {
		t.Fatalf("Slot = %q, want %q", sg.Slot, DefaultSlot)
	}
	if err := VerifyForScope(sg, pub, Scope{
		Peer:               "peer-1",
		SwarmID:            "swm-1",
		TaskName:           "task-1",
		Slot:               "  ",
		MinLeaseGeneration: 2,
		FenceToken:         "fence-1",
		SHA256:             digest,
		MaxSize:            15,
	}, sg.ExpiresAt.Add(-time.Nanosecond)); err != nil {
		t.Fatalf("VerifyForScope valid 1ns before expiry: %v", err)
	}

	// Exact expiry fails closed.
	if err := Verify(sg, pub, sg.ExpiresAt); !errors.Is(err, ErrExpired) {
		t.Fatalf("Verify at exact expiry = %v, want ErrExpired", err)
	}
	// Wrong issuer fails closed.
	if err := Verify(sg, otherPub, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Verify wrong issuer = %v, want ErrInvalidSignature", err)
	}
	// Lease eviction & unauthorized scope mismatches.
	if err := VerifyForScope(sg, pub, Scope{MinLeaseGeneration: 3}, now); !errors.Is(err, ErrLeaseEvicted) {
		t.Fatalf("VerifyForScope evicted = %v, want ErrLeaseEvicted", err)
	}
	if err := VerifyForScope(sg, pub, Scope{MaxSize: 14}, now); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("VerifyForScope max_size = %v, want ErrUnauthorized", err)
	}

	// Exact 256-byte token limit accepted; 257-byte rejected.
	tok256 := strings.Repeat("a", 256)
	tok257 := strings.Repeat("a", 257)
	g256 := baseGrant
	g256.Slot = DefaultSlot
	g256.Peer = tok256
	if err := g256.Validate(); err != nil {
		t.Fatalf("Validate 256-byte peer failed: %v", err)
	}
	g257 := g256
	g257.Peer = tok257
	if err := g257.Validate(); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("Validate 257-byte peer = %v, want ErrInvalidGrant", err)
	}
	for _, badTok := range []string{"", " peer", "peer ", ".", "..", "a/b", `a\b`, "a..b", "a\x00b", "a\nb", "\xff"} {
		gBad := g256
		gBad.FenceToken = badTok
		if err := gBad.Validate(); !errors.Is(err, ErrInvalidGrant) {
			t.Fatalf("Validate bad token %q = %v, want ErrInvalidGrant", badTok, err)
		}
	}
}

func TestPortusGrantW5HelpersAndPaths(t *testing.T) {
	if got := NormalizeSlot(" \t "); got != DefaultSlot {
		t.Fatalf("NormalizeSlot spaces = %q", got)
	}
	longSlot := strings.Repeat("s", 300)
	if got := NormalizeSlot(" " + longSlot + " "); got != longSlot {
		t.Fatalf("NormalizeSlot >256 lost content: len=%d", len(got))
	}

	validHex := testSHA256("abc")
	if !IsStrictLowerHex64(validHex) || !DigestEqual(validHex, validHex) {
		t.Fatalf("expected valid hex64")
	}
	for _, bad := range []string{"", validHex[:63], validHex + "0", strings.ToUpper(validHex), strings.Repeat("g", 64), strings.Repeat("0", 140), strings.Repeat("0", 63) + "\xff"} {
		if IsStrictLowerHex64(bad) {
			t.Fatalf("IsStrictLowerHex64 accepted %q", bad)
		}
	}

	for _, okPath := range []string{"out.bin", "dir/sub/out.bin", "dir/" + strings.Repeat("a", 4100) + ".bin"} {
		if err := ValidateDestFilePath(okPath); err != nil {
			t.Fatalf("ValidateDestFilePath(%q) unexpected err: %v", okPath, err)
		}
	}
	for _, badPath := range []string{"", "   ", "a\xffb", "a\x00b", "a\nb", `a\b`, "dir/", "../x", "a/../b", "a//b", ".", "/", ".portus-part", "dir/.PORTUS-part", strings.Repeat("a/", 2100) + `b\c`} {
		if err := ValidateDestFilePath(badPath); err == nil {
			t.Fatalf("ValidateDestFilePath(%q) succeeded, want error", badPath)
		}
	}

	if got := CanonicalizeDarwinAliasForOS("darwin", "/tmp"); got != "/private/tmp" {
		t.Fatalf("darwin /tmp = %q", got)
	}
	if got := CanonicalizeDarwinAliasForOS("darwin", "/var/log/x"); got != "/private/var/log/x" {
		t.Fatalf("darwin /var/log/x = %q", got)
	}
	if got := CanonicalizeDarwinAliasForOS("darwin", "/tmp2/x"); got != "/tmp2/x" {
		t.Fatalf("darwin /tmp2/x = %q", got)
	}
	if got := CanonicalizeDarwinAliasForOS("linux", "/tmp/x"); got != "/tmp/x" {
		t.Fatalf("linux /tmp/x = %q", got)
	}
	longTmp := "/tmp/" + strings.Repeat("x", 4100)
	if got := CanonicalizeDarwinAliasForOS("darwin", longTmp); got != "/private"+longTmp {
		t.Fatalf("darwin long /tmp len = %d, want %d", len(got), len("/private"+longTmp))
	}
	if pf := PartialFilename("out.bin", portus.Approval{SHA256: validHex, Size: 7}); !strings.HasPrefix(pf, ".portus-") || !strings.HasSuffix(pf, ".part") {
		t.Fatalf("PartialFilename = %q", pf)
	}
}
