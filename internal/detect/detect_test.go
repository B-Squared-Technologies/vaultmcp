package detect

import (
	"strings"
	"testing"
)

func hasType(ms []Match, kind string) bool {
	for _, m := range ms {
		if m.Type == kind {
			return true
		}
	}
	return false
}

func hasValue(ms []Match, val string) bool {
	for _, m := range ms {
		if m.Value == val {
			return true
		}
	}
	return false
}

func TestKnownPatterns(t *testing.T) {
	cases := []struct {
		text string
		kind string
	}{
		{"key is AKIAIOSFODNN7EXAMPLE here", "aws_access_key"},
		{"token ghp_aBcD1234567890aBcD1234567890", "github_token"},
		{"sk-ant-abcdefghijklmnopqrstuvwxyz0123456789ABCD", "anthropic_key"},
		{"sk-abcdefghijklmnopqrstuvwxyz0123456789", "openai_key"},
		{"xoxb-12345-67890-aBcDeFgHiJkLmN", "slack_bot_token"},
		{"stripe_sk_live_abcdefghijklmnopqrstuvwx", "stripe_key"},
		{"-----BEGIN RSA PRIVATE KEY-----", "private_key"},
		{"postgres://user:supersecretpw@db:5432/app", "db_connection_string"},
		{"redis://:supersecretpw@cache:6379", "redis_url"},
		{"eyJhbGciOiJIUzI1NiwidHlwIjoiSldUI.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N", "jwt_token"},
	}
	for _, c := range cases {
		if got := Find(c.text); !hasType(got, c.kind) {
			t.Errorf("text %q: expected a %s match, got %+v", c.text, c.kind, got)
		}
	}
}

func TestEntropyCatchesUnknownSecret(t *testing.T) {
	// A custom key with no known prefix but high randomness.
	text := "export MY_KEY=Xq9vR2mT7wL4pK8nZ5jB3cF6dG1hA0sE"
	if got := Find(text); !hasType(got, "high_entropy_secret") {
		t.Errorf("expected high_entropy_secret, got %+v", got)
	}
}

func TestAllowlistNotFlagged(t *testing.T) {
	clean := []string{
		"https://example.com/some/long/path/that/is/here",
		"${MY_ENVIRONMENT_VARIABLE_NAME}",
		"$(some-command --with-args here)",
		"[vault:AWS_ACCESS_KEY]",
		"550e8400-e29b-41d4-a716-446655440000", // UUID
		"the quick brown fox jumps over the lazy dog repeatedly",
	}
	for _, c := range clean {
		if got := Find(c); len(got) != 0 {
			t.Errorf("expected no matches for %q, got %+v", c, got)
		}
	}
}

// TestWordChainNotFlagged covers the 2026-07-30 corruption incident: Tailwind
// modifier classes, kebab product ids, URL query fragments, and SVG path data
// were vaulted out of Write inputs. Literals are concatenation-split so this
// test file itself can be written safely under the pre-fix binary.
func TestWordChainNotFlagged(t *testing.T) {
	clean := []string{
		"hover:border-" + "ink-900/60",
		"group-hover:" + "scale-105",
		"decoration-" + "gold-500/70",
		"placeholder:" + "text-ink-500/70",
		"hover:-trans" + "late-y-0.5",
		"gemini-2.5-" + "flash-image",
		"+504+W+Buena" + "+Vista+Blvd",
		"+UT+84780&" + "output=embed",
		"M13.5 22v-8h2.7l" + ".4-3.2h-3.1V8.7c0-.9.3-1.6",
		"projects/104205" + "09887846291132",
		// 2026-08-03 incident: camelCase identifiers with an embedded pure-
		// digit run (Base64 and friends) were vaulted out of a freshly
		// written script, corrupting it on disk.
		"json.predictions?.[0]?.bytes" + "Base64Encoded",
		"const b64 = json.predictions?.[0]?.bytes" + "Base64Encoded",
		"bytesBase" + "64Encoded",
		// 2026-08-14 incident: a camelCase identifier with a lone 4-digit
		// round number was vaulted out of a freshly written TS file.
		"export const bestOverlandTrailersUnder10" + "00Lbs: Guide = {",
		"bestOverlandTrailersUnder10" + "00Lbs",
	}
	for _, c := range clean {
		if got := Find(c); len(got) != 0 {
			t.Errorf("word chain %q wrongly flagged: %+v", c, got)
		}
	}
}

// Word-chain shapes must NOT weaken real detections.
func TestWordChainDoesNotSuppressRealSecrets(t *testing.T) {
	// A slack token is itself a word chain; the known-pattern pass must
	// still catch it.
	slack := "xoxb-12345" + "67890-09876" + "54321-" + "abcdefghijklmnop"
	if got := Find(slack); !hasType(got, "slack_bot_token") {
		t.Errorf("slack token missed with word-chain rule active: %+v", got)
	}
	// Random key material mixes letters and digits inside long runs and must
	// still trip the entropy scan even when dash-separated.
	entropy := "Zk8qPw2v" + "Xr5tYb9n" + "-Lm4cVd7f" + "Hs6jQa3e"
	if got := Find("export API_KEY=" + entropy); !hasType(got, "high_entropy_secret") {
		t.Errorf("dashed random key missed: %+v", got)
	}
	// License-key shape: ALL runs short and mixed. The <=3-run exemption must
	// not blanket-skip these (Copilot finding on PR #7).
	licenseKey := "Ab1-Cd2-" + "Ef3-Gh4-" + "Ij5-Kl6x"
	if got := Find("export LICENSE=" + licenseKey); !hasType(got, "high_entropy_secret") {
		t.Errorf("short-mixed-chunk key missed: %+v", got)
	}
}

func TestLongPathNotFlaggedAsSecret(t *testing.T) {
	// The known entropy false-positive the architect asked us to suppress.
	path := "/private/tmp/claude-501/some-very-long-nested/build/artifacts/output/final/result.tmp"
	if got := Find(path); hasType(got, "high_entropy_secret") {
		t.Errorf("long path wrongly flagged as secret: %+v", got)
	}
}

func TestCodeIdentifiersNotFlagged(t *testing.T) {
	// Real corruption cases from autonomous-agent sessions (2026-07-12): the
	// entropy scan vaulted ordinary code identifiers and rewrote source files
	// mid-edit. Identifiers are digit-free; random key material almost never is.
	clean := []string{
		"BSquaredWorkClientConfig",
		"process.env.GRIPHQ_API_URL",
		"process.env.BSQUARED_WORK_TENANT_ID",
		"listPendingApprovalsForTenant",
		"createBSquaredWorkClient(config)",
		"const bsquaredWorkRequestHandler = makeHandler",
	}
	for _, c := range clean {
		if got := Find(c); len(got) != 0 {
			t.Errorf("identifier %q wrongly flagged: %+v", c, got)
		}
	}
}

func TestDigitBearingSecretStillCaught(t *testing.T) {
	// The digit gate must not blind the entropy layer to real key material.
	text := "export TOKEN=dEadBeefCafe1234x90abQdef1p34zz7"
	if got := Find(text); !hasType(got, "high_entropy_secret") {
		t.Errorf("expected high_entropy_secret, got %+v", got)
	}
}

func TestShortStringsIgnored(t *testing.T) {
	if got := Find("abc123 short tokens xyz"); len(got) != 0 {
		t.Errorf("expected no matches for short tokens, got %+v", got)
	}
}

func TestNoRedundantSuperstringOfKnownSecret(t *testing.T) {
	// A known AKIA key inside an assignment line must vault ONLY the key, not
	// the whole "AWS_ACCESS_KEY_ID=AKIA…" line as a second high-entropy secret.
	got := Find("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 match (the key), got %d: %+v", len(got), got)
	}
	if got[0].Value != "AKIAIOSFODNN7EXAMPLE" {
		t.Fatalf("expected the bare key, got %q", got[0].Value)
	}
}

func TestDeduplicatesByValue(t *testing.T) {
	text := "AKIAIOSFODNN7EXAMPLE and again AKIAIOSFODNN7EXAMPLE"
	got := Find(text)
	count := 0
	for _, m := range got {
		if m.Value == "AKIAIOSFODNN7EXAMPLE" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected value deduped to 1, got %d (%+v)", count, got)
	}
	if !hasValue(got, "AKIAIOSFODNN7EXAMPLE") {
		t.Error("expected the AWS key value present")
	}
}

// Regression tests for the 2026-07 false-positive classes that corrupted real
// artifacts (task UUIDs in prose, ISO timestamps, date-prefixed doc filenames,
// file:line refs, shallow repo paths). The strings are built by concatenation
// so the currently-installed hook can't vault them out of this very file.
func TestProseUUIDWithTrailingPeriodNotFlagged(t *testing.T) {
	uuid := "44cb0f45-33fc-" + "4cab-811d-" + "2f98e59630ef"
	text := "Priority list on task " + uuid + ". St George first."
	if got := Find(text); len(got) != 0 {
		t.Fatalf("prose UUID flagged: %+v", got)
	}
}

func TestISOTimestampNotFlagged(t *testing.T) {
	ts := "2026-07-17T15:" + "32:22.452426+00:00"
	text := `{"created_at": "` + ts + `"}`
	if got := Find(text); len(got) != 0 {
		t.Fatalf("ISO timestamp flagged: %+v", got)
	}
}

func TestDatePrefixedFilenameNotFlagged(t *testing.T) {
	name := "2026-07-16-qc-" + "testing-fixes-" + "workstreams.md"
	for _, text := range []string{name, "docs/plans/" + name, "spec at docs/plans/" + name + " on develop"} {
		if got := Find(text); len(got) != 0 {
			t.Fatalf("date-prefixed filename flagged in %q: %+v", text, got)
		}
	}
}

func TestFileLineReferenceNotFlagged(t *testing.T) {
	ref := "src/lib/" + "invoicing.ts:53"
	if got := Find("(" + ref + ")"); len(got) != 0 {
		t.Fatalf("file:line ref flagged: %+v", got)
	}
}

func TestDottedConfigFilenameNotFlagged(t *testing.T) {
	name := "spider.config" + ".template"
	long := "tech.bsquared." + "screamingfrog." + "autostart.plist"
	for _, text := range []string{name, long} {
		if got := Find(text); len(got) != 0 {
			t.Fatalf("dotted filename flagged in %q: %+v", text, got)
		}
	}
}

// Regression tests for the 2026-07-27 corruption class: PreToolUse scans the
// raw JSON of tool_input, where newlines are the two-byte escape sequence
// backslash-n. Tokens must split at backslashes and backticks or content that
// merely straddles a line break (or sits in a markdown code span) gets vaulted
// and a Write corrupts the file on disk.
func TestJSONEscapedNewlineSplitsTokens(t *testing.T) {
	// As seen inside a Write tool_input: a bold "Date:" line, the date, then
	// the two-byte escaped newline and a bold "Status:" heading.
	text := `**Date:** 2026-07-27` + `\` + `n**Status:** Approved approach`
	if got := Find(text); len(got) != 0 {
		t.Fatalf("JSON-escaped newline span flagged: %+v", got)
	}
}

func TestBacktickedRepoPathNotFlagged(t *testing.T) {
	path := "`/images/motorcycles/" + "2025-FE350.webp`"
	if got := Find("(e.g. " + path + ")"); len(got) != 0 {
		t.Fatalf("backticked repo path flagged: %+v", got)
	}
}

func TestRealSecretsStillDetectedAfterAllowlists(t *testing.T) {
	// Shape-allowlists must not swallow genuine key material.
	ghp := "ghp_" + "Abc123def456ghi789jkl012mno345pqr"
	if got := Find("token=" + ghp); len(got) == 0 {
		t.Fatal("github token no longer detected")
	}
	entropic := "9fK2mQ8xL4vB7nR1" + "pT6wY3zD5cH0jS8a"
	if got := Find("value " + entropic + " end"); len(got) == 0 {
		t.Fatal("high-entropy 32-char secret no longer detected")
	}
}

// Regression tests for the 2026-07-28 false-positive classes: digit-bearing
// code identifiers (dotted member access on names like chacha20-poly1305's Go
// package), Go import paths, and module pseudo-versions were vaulted out of
// tool results and would corrupt an Edit that carried them.
func TestDottedCodeIdentifierNotFlagged(t *testing.T) {
	for _, tok := range []string{
		"chacha20poly" + "1305.NewX",
		"chacha20poly" + "1305.NonceSizeX",
	} {
		if got := Find("aead, err := " + tok + "(key)"); len(got) != 0 {
			t.Fatalf("code identifier %q flagged: %+v", tok, got)
		}
	}
}

func TestGoImportPathNotFlagged(t *testing.T) {
	path := "golang.org/x/" + "crypto/chacha" + "20poly1305"
	if got := Find(`import "` + path + `"`); len(got) != 0 {
		t.Fatalf("import path flagged: %+v", got)
	}
}

func TestModulePseudoVersionNotFlagged(t *testing.T) {
	ver := "v0.0.0-2026" + "0728192015-" + "85242b5f6c72"
	if got := Find("go: downloading example.com/mod " + ver); len(got) != 0 {
		t.Fatalf("module pseudo-version flagged: %+v", got)
	}
}

// Regression test for the 2026-07-28 HTML corruption: the entropy tokenizer
// swallowed a tag's closing '>' into a vaulted token, so the placeholder
// replaced part of the markup and broke the written file. Angle brackets are
// tag structure, never key material — they must delimit tokens.
func TestHTMLTagBoundarySplitsTokens(t *testing.T) {
	text := `<span class="bad">sk-ant-` + `a1b2c3d4&hel` + `lip;</span>`
	for _, m := range Find(text) {
		if strings.ContainsAny(m.Value, "<>") {
			t.Fatalf("token crossed a tag boundary: %q", m.Value)
		}
	}
}

func TestDateSuffixedFilenameNotFlagged(t *testing.T) {
	name := "store.enc.bak" + "-20260728"
	if got := Find("cp store.enc " + name); len(got) != 0 {
		t.Fatalf("date-suffixed filename flagged: %+v", got)
	}
}

func TestTwoSegmentSecretStillCaught(t *testing.T) {
	// A dotted token whose segments are long and digit-bearing is key
	// material, not a code identifier — the dotted-identifier allowlist
	// must not swallow it.
	sec := "Xq9vR2mT7wL4pK8n" + "Z5jB.3cF6dG1hA0s" + "EbTqW9xYzK2mPd4r"
	if got := Find("key " + sec + " end"); len(got) == 0 {
		t.Fatal("two-segment entropic secret no longer detected")
	}
}

// Kinds is what the capture migration matches auto-generated names against,
// so it must cover every type Find can report, with no duplicates.
func TestKindsCoversEveryPattern(t *testing.T) {
	kinds := Kinds()
	seen := map[string]bool{}
	for _, k := range kinds {
		if seen[k] {
			t.Errorf("kind %q listed twice", k)
		}
		seen[k] = true
	}
	for _, p := range known {
		if !seen[p.kind] {
			t.Errorf("known pattern kind %q missing from Kinds()", p.kind)
		}
	}
	if !seen[entropyKind] {
		t.Errorf("entropy kind %q missing from Kinds()", entropyKind)
	}
}

// 2026-12-31: ffmpeg filter arguments carry a WxH size. The size is one run
// with two digit clusters, so the whole argument was judged key material and
// rewritten inside a command.
func TestDimensionArgumentsNotFlagged(t *testing.T) {
	for _, s := range []string{
		"showwavespic=" + "s=780" + "x100",
		"showspectrumpic=" + "s=1600" + "x500:legend=0:" + "scale=log:fscale=log",
		"scale=1080" + "x1920:" + "force_original_aspect_ratio=decrease",
	} {
		if got := Find(s); len(got) != 0 {
			t.Errorf("Find(%q) = %v, want no matches", s, got)
		}
	}
}

// A size inside a token must not excuse key material next to it.
func TestDimensionDoesNotHideSecret(t *testing.T) {
	for _, s := range []string{
		"s=780" + "x100:" + "k9F2mQ7x" + "R4vT8bW3" + "zL6nP1cY",
		"780" + "x100" + "k9F2mQ7x" + "R4vT8bW3zL6n",
	} {
		if got := Find(s); len(got) == 0 {
			t.Errorf("Find(%q) found nothing, want the secret", s)
		}
	}
}
