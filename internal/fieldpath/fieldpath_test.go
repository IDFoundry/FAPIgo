package fieldpath

import (
	"errors"
	"testing"
)

var errCause = errors.New("the cause")

func TestErrorfFormatsPathsAsWritten(t *testing.T) {
	err := Errorf("resource", "%v must be positive when %v is set", Path("Config.Limits.DPoPNonceLifetime"), Path("Dependencies.Nonces"))
	if got, want := err.Error(), "resource: Config.Limits.DPoPNonceLifetime must be positive when Dependencies.Nonces is set"; got != want {
		t.Errorf("Error = %q, want %q", got, want)
	}
	if wrapped := err.(*Error).Unwrap(); wrapped != nil {
		t.Errorf("Unwrap = %v, want nil: nothing is wrapped", wrapped)
	}
}

func TestErrorfWrapsLikeFmtErrorf(t *testing.T) {
	other := errors.New("other")
	err := Errorf("federation", "%v: %w (%w)", Path("Config.TrustAnchors[0]"), errCause, other)
	if got, want := err.Error(), "federation: Config.TrustAnchors[0]: the cause (other)"; got != want {
		t.Errorf("Error = %q, want %q", got, want)
	}
	if !errors.Is(err, errCause) || !errors.Is(err, other) {
		t.Errorf("errors.Is(%v, each wrapped) = false, want true", err)
	}
}

// TestErrorfUnwrapsOneWrappedErrorLikeFmtErrorf: with a single %w,
// errors.Unwrap returns its operand, as for fmt.Errorf's error, and a
// renamed error still does.
func TestErrorfUnwrapsOneWrappedErrorLikeFmtErrorf(t *testing.T) {
	err := Errorf("resource", "%v must be at least 2048: %w", Path("Config.Limits.MinRSAModulusBits"), errCause)
	if got := errors.Unwrap(err); got != errCause {
		t.Errorf("errors.Unwrap = %v, want %v", got, errCause)
	}
	renamed := Rename(err, "serverresource", Renames(map[Path]Path{"Config": "Options"}))
	if got, want := renamed.Error(), "serverresource: Options.Limits.MinRSAModulusBits must be at least 2048: the cause"; got != want {
		t.Errorf("Error = %q, want %q", got, want)
	}
	if got := errors.Unwrap(renamed); got != errCause {
		t.Errorf("errors.Unwrap(renamed) = %v, want %v", got, errCause)
	}
}

// TestRenameNamesTheCallersFields: each Path renamed, the package name
// replaced, and the wrapped errors kept.
func TestRenameNamesTheCallersFields(t *testing.T) {
	err := Errorf("resource", "%v must be positive when %v is set: %w", Path("Config.Limits.DPoPNonceLifetime"), Path("Dependencies.Nonces"), errCause)
	renamed := Rename(err, "serverresource", Renames(map[Path]Path{
		"Config.Limits.DPoPNonceLifetime": "Options.NonceLifetime",
		"Dependencies":                    "Options",
	}))
	if got, want := renamed.Error(), "serverresource: Options.NonceLifetime must be positive when Options.Nonces is set: the cause"; got != want {
		t.Errorf("Error = %q, want %q", got, want)
	}
	if !errors.Is(renamed, errCause) {
		t.Errorf("errors.Is(%v, errCause) = false, want true", renamed)
	}
	if got, want := err.Error(), "resource: Config.Limits.DPoPNonceLifetime must be positive when Dependencies.Nonces is set: the cause"; got != want {
		t.Errorf("the original's Error = %q, want it unchanged, %q", got, want)
	}
}

// TestRenameKeepsWhatItCantName: an Error naming a field rename can't
// name, or any other error, keeps its own package's name and paths,
// after the new package's.
func TestRenameKeepsWhatItCantName(t *testing.T) {
	renames := Renames(map[Path]Path{"Config.Limits.MaxPathLength": "Config.AutomaticRegistration.MaxPathLength"})
	for _, tc := range []struct {
		err  error
		want string
	}{
		{Errorf("federation", "%v must not be negative", Path("Config.Limits.MaxTrustMarkStatusAge")), "server: federation: Config.Limits.MaxTrustMarkStatusAge must not be negative"},
		{Errorf("federation", "%v exceeds %v", Path("Config.Limits.MaxPathLength"), Path("Config.Limits.MaxTrustMarkStatusAge")), "server: federation: Config.Limits.MaxPathLength exceeds Config.Limits.MaxTrustMarkStatusAge"},
		{errCause, "server: the cause"},
	} {
		renamed := Rename(tc.err, "server", renames)
		if got := renamed.Error(); got != tc.want {
			t.Errorf("Rename(%q) = %q, want %q", tc.err, got, tc.want)
		}
		if !errors.Is(renamed, tc.err) {
			t.Errorf("errors.Is(Rename(%q), it) = false, want true", tc.err)
		}
	}
}

// TestRenameKeepsJoinedErrorsJoined: errors.Join's errors are each
// renamed, and stay joined.
func TestRenameKeepsJoinedErrorsJoined(t *testing.T) {
	err := errors.Join(
		Errorf("resource", "%v must declare Durable capability", Path("Dependencies.Nonces")),
		errCause,
		Errorf("resource", "%v must be at most 15m0s", Path("Config.Limits.DPoPNonceLifetime")),
	)
	renamed := Rename(err, "serverresource", Renames(map[Path]Path{"Dependencies.Nonces": "Options.Nonces", "Config.Limits": "Config.Limits"}))
	want := "serverresource: Options.Nonces must declare Durable capability\nserverresource: the cause\nserverresource: Config.Limits.DPoPNonceLifetime must be at most 15m0s"
	if got := renamed.Error(); got != want {
		t.Errorf("Error = %q, want %q", got, want)
	}
	joined, ok := renamed.(interface{ Unwrap() []error })
	if !ok || len(joined.Unwrap()) != 3 {
		t.Fatalf("Rename(joined) = %T, want 3 joined errors", renamed)
	}
	if !errors.Is(renamed, errCause) {
		t.Errorf("errors.Is(%v, errCause) = false, want true", renamed)
	}
}

func TestRenameOfNilIsNil(t *testing.T) {
	if err := Rename(nil, "server", Renames(nil)); err != nil {
		t.Errorf("Rename(nil) = %v, want nil", err)
	}
}

// TestRenamesMatchesWholeSegments: a key renames itself and the paths
// within it, at ".", "[" or ": ", the longest key matching, and not a
// field whose name merely starts with it.
func TestRenamesMatchesWholeSegments(t *testing.T) {
	rename := Renames(map[Path]Path{
		"Config.ResourceURLs":         "Options.ResourceURLs",
		"Config.Limits":               "Config.Limits",
		"Config.Limits.MaxClockSkew":  "Config.AutomaticRegistration.MaxClockSkew",
		"Dependencies.AccessTokens":   "Dependencies.AccessTokens",
		"JWTAccessTokens.Issuer":      "Config.Issuer",
		"Config.TrustAnchors":         "Config.AutomaticRegistration.TrustAnchors",
		"Dependencies.Revocation: No": "unused",
	})
	for _, tc := range []struct {
		path Path
		want Path
		ok   bool
	}{
		{"Config.ResourceURLs", "Options.ResourceURLs", true},
		{"Config.ResourceURLs[2]", "Options.ResourceURLs[2]", true},
		{"Config.Limits.MaxDPoPProofAge", "Config.Limits.MaxDPoPProofAge", true},
		{"Config.Limits.MaxClockSkew", "Config.AutomaticRegistration.MaxClockSkew", true},
		{"Config.TrustAnchors[0].JWKS", "Config.AutomaticRegistration.TrustAnchors[0].JWKS", true},
		{"Dependencies.AccessTokens: JWTAccessTokens.Keys", "Dependencies.AccessTokens: JWTAccessTokens.Keys", true},
		{"JWTAccessTokens.IssuerKeys", "", false},
		{"Dependencies.Revocation: NoRevocationUntilExpiry.MaxTokenLifetime", "", false},
		{"Config.LimitsExtra", "", false},
		{"Dependencies.Replay", "", false},
	} {
		got, ok := rename(tc.path)
		if got != tc.want || ok != tc.ok {
			t.Errorf("rename(%q) = %q, %v; want %q, %v", tc.path, got, ok, tc.want, tc.ok)
		}
	}
}

// TestAnnotateNotesEachPath: a note follows each Path note gives one
// for, and only a Path, never the same text in another operand; the
// package, the wrapped error and the other paths stay as they were.
func TestAnnotateNotesEachPath(t *testing.T) {
	note := func(p Path) string {
		if p == "Config.Endpoint" {
			return "endpoint"
		}
		return ""
	}
	err := Errorf("storage", "client %q: %v is required when %v is set: %w", "Config.Endpoint", Path("Config.Endpoint"), Path("Config.Mode"), errCause)
	annotated := Annotate(err, note)
	if got, want := annotated.Error(), `storage: client "Config.Endpoint": Config.Endpoint (endpoint) is required when Config.Mode is set: the cause`; got != want {
		t.Errorf("Error = %q, want %q", got, want)
	}
	if errors.Unwrap(annotated) != errCause {
		t.Errorf("errors.Unwrap(%v) isn't errCause", annotated)
	}
	if got, want := err.Error(), `storage: client "Config.Endpoint": Config.Endpoint is required when Config.Mode is set: the cause`; got != want {
		t.Errorf("Annotate changed err to %q, want %q", got, want)
	}
	if got := Annotate(errCause, note); got != errCause {
		t.Errorf("Annotate(%v) = %v, want it unchanged", errCause, got)
	}
}
