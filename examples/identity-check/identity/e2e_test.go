package identity_test

import (
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/examples/identity-check/identity"
	"go.idfoundry.dev/fapigo/examples/internal/demokit"
)

// demo is the whole demo running on a free local port, and a browser.
type demo struct {
	t     *testing.T
	world *identity.World
	http  *http.Client
	// interaction is the last consent form's interactioncookie tag.
	interaction string
	// userInfo is what the bank's successful UserInfo responses were
	// seen to be on their way out.
	userInfo *userInfoChecks
}

func start(t *testing.T) *demo {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	n, err := demokit.New(listener.Addr().String(), identity.Hosts(), "", "Test CA")
	if err != nil {
		t.Fatalf("demokit.New: %v", err)
	}
	world, err := identity.New(listener.Addr().(*net.TCPAddr).Port, n)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	checks := &userInfoChecks{}
	// Registered before the server's own cleanup, so that it runs after
	// it: a response that could be cached fails the test from the test's
	// goroutine, once no handler is left to see another.
	t.Cleanup(func() { checks.report(t) })
	srv := &http.Server{Handler: checkUserInfoCaching(checks, world.Handler()), TLSConfig: n.ServerTLS(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.ServeTLS(listener, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &demo{t: t, world: world, http: n.Browser(jar), userInfo: checks}
}

// userInfoChecks is what checkUserInfoCaching saw of the bank's
// successful UserInfo responses: how many of each form, and the
// Cache-Control of any a cache could keep. A test that reaches UserInfo
// asks for the count of the form it expects, since a check that never
// ran, the route renamed or the flow stopping short of it, would pass
// as one that found nothing wrong.
type userInfoChecks struct {
	mu        sync.Mutex
	signed    int // compact JWS: three parts
	encrypted int // compact JWE: five parts
	cacheable []string
}

func (c *userInfoChecks) record(body, cacheControl string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch strings.Count(body, ".") {
	case 2:
		c.signed++
	case 4:
		c.encrypted++
	}
	if cacheControl != "no-store" {
		c.cacheable = append(c.cacheable, cacheControl)
	}
}

func (c *userInfoChecks) report(t *testing.T) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, cacheControl := range c.cacheable {
		t.Errorf("UserInfo returned Cache-Control %q, want no-store", cacheControl)
	}
}

// counts returns how many signed and how many encrypted UserInfo
// responses have been checked so far.
func (c *userInfoChecks) counts() (signed, encrypted int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.signed, c.encrypted
}

// checkUserInfoCaching records, in checks, the headers the bank commits
// for each successful UserInfo response, signed or encrypted, which the
// sign-in tests cause it to send.
func checkUserInfoCaching(checks *userInfoChecks, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/userinfo" {
			next.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, r)
		res := rec.Result()
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode == http.StatusOK {
			checks.record(rec.Body.String(), res.Header.Get("Cache-Control"))
		}
		maps.Copy(w.Header(), res.Header)
		w.WriteHeader(res.StatusCode)
		_, _ = io.Copy(w, res.Body)
	})
}

func (d *demo) get(host, path string) string {
	d.t.Helper()
	res, err := d.http.Get(d.world.URL(host, path))
	if err != nil {
		d.t.Fatalf("GET %s%s: %v", host, path, err)
	}
	return d.page(res)
}

func (d *demo) post(host, path string, form url.Values) (string, string) {
	d.t.Helper()
	res, err := d.http.PostForm(d.world.URL(host, path), withInteraction(path, d.interaction, form))
	if err != nil {
		d.t.Fatalf("POST %s%s: %v", host, path, err)
	}
	return d.page(res), res.Request.URL.String()
}

// interactionField finds the consent form's interactioncookie tag.
var interactionField = regexp.MustCompile(`name="interaction" value="([^"]*)"`)

// page reads res's body, remembering any consent form's tag in it.
func (d *demo) page(res *http.Response) string {
	body := readBody(d.t, res)
	if m := interactionField.FindStringSubmatch(body); m != nil {
		d.interaction = m[1]
	}
	return body
}

// withInteraction adds the last consent form's tag to a submission of
// it, as a browser submitting that form would.
func withInteraction(path, interaction string, form url.Values) url.Values {
	if path != "/authorize" || form.Has("interaction") || interaction == "" {
		return form
	}
	out := url.Values{"interaction": {interaction}}
	for k, v := range form {
		out[k] = v
	}
	return out
}

func readBody(t *testing.T, res *http.Response) string {
	t.Helper()
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func mustContain(t *testing.T, where, body string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("%s doesn't show %q", where, want)
		}
	}
}

var allClaims = []string{"given_name", "family_name", "birthdate", "address", "email", "phone_number"}

// verify starts an identity check at host and answers the bank's page:
// sign in by method, sharing claims. It returns the check page.
func (d *demo) verify(host, method string, claims []string) (string, string) {
	d.t.Helper()
	consent, at := d.post(host, "/start", url.Values{"scenario": {"normal"}})
	if !strings.Contains(at, "bank.localhost") {
		d.t.Fatalf("the check landed on %s, want Alder Bank; page:\n%s", at, consent)
	}
	return d.post("bank.localhost", "/authorize", url.Values{
		"decision": {"approve"}, "username": {"sam"}, "pin": {"2468"}, "method": {method}, "claim": claims,
	})
}

func TestVerifyWithFernway(t *testing.T) {
	d := start(t)
	consent, _ := d.post("fernway.localhost", "/start", url.Values{"scenario": {"normal"}})
	mustContain(t, "the consent page", consent, "Fernway", "Date of birth", "Home address", "approved in the Alder Bank app", "10m0s")

	page, at := d.post("bank.localhost", "/authorize", url.Values{
		"decision": {"approve"}, "username": {"sam"}, "pin": {"2468"}, "method": {"app"}, "claim": allClaims,
	})
	if !strings.Contains(at, "fernway.localhost") || !strings.Contains(at, "/check?id=") {
		t.Fatalf("approval landed on %s:\n%s", at, page)
	}
	mustContain(t, "the verified check", page, `pill ok">verified`,
		"Rivera", "1991-04-12", "14 Quay Street", "sam.rivera@example.com", "urn:alder-bank:acr:app",
		"Pushed authorization request (PAR)", "max_age: 600", "acr_values: urn:alder-bank:acr:app",
		"encrypted (JWE, 5 parts)", "UserInfo request",
		// DPoP server nonces: the bank and its UserInfo endpoint each
		// challenge the first proof, and the retry carries the nonce.
		"use_dpop_nonce", "DPoP-Nonce: ")
	if _, encrypted := d.userInfo.counts(); encrypted == 0 {
		t.Error("no encrypted UserInfo response was checked for Cache-Control: no-store")
	}
}

func TestWithheldClaimsStayWithheld(t *testing.T) {
	d := start(t)
	page, _ := d.verify("fernway.localhost", "app", []string{"given_name", "family_name", "birthdate", "email"})
	mustContain(t, "the verified check", page, `pill ok">verified`, "sam.rivera@example.com")
	if strings.Contains(page, "Quay Street") || strings.Contains(page, "+44") {
		t.Fatalf("the check shows a withheld claim:\n%s", page)
	}
	id := regexp.MustCompile(`name="id" value="([A-Z0-9]+)"`).FindStringSubmatch(page)
	if id == nil {
		t.Fatalf("no check ID:\n%s", page)
	}
	page, _ = d.post("fernway.localhost", "/attack", url.Values{"id": {id[1]}, "kind": {"withheld"}})
	mustContain(t, "asking again", page, `pill ok">refused`, "still withheld: address, phone_number")
}

func TestWeakOrOldSignInIsRefused(t *testing.T) {
	for _, tc := range []struct{ method, want string }{
		{"pin", "acr urn:alder-bank:acr:pin"},
		{"remembered", "login_required"},
	} {
		t.Run(tc.method, func(t *testing.T) {
			d := start(t)
			page, _ := d.verify("fernway.localhost", tc.method, allClaims)
			mustContain(t, "the check", page, `pill bad">not verified`, tc.want)
		})
	}
}

func TestAttacks(t *testing.T) {
	d := start(t)
	page, _ := d.verify("fernway.localhost", "app", allClaims)
	id := regexp.MustCompile(`name="id" value="([A-Z0-9]+)"`).FindStringSubmatch(page)
	if id == nil {
		t.Fatalf("no check ID:\n%s", page)
	}
	kinds := []string{"eavesdrop", "swap-alex", "swap-brightline", "other-userinfo", "tamper-userinfo", "stolen", "hint-other-rp", "sub-from-other-rp", "forge-sub"}
	for _, kind := range kinds {
		d.post("fernway.localhost", "/attack", url.Values{"id": {id[1]}, "kind": {kind}})
	}
	page = d.get("fernway.localhost", "/check?id="+id[1])
	if refused, allowed := strings.Count(page, `pill ok">refused`), strings.Count(page, `pill bad">allowed`); refused != len(kinds) || allowed != 0 {
		t.Errorf("attacks: %d refused, %d allowed; want all %d refused\n%s", refused, allowed, len(kinds), page)
	}
	// Refused for the reason each attack is about, not because the lab
	// couldn't set it up.
	mustContain(t, "the attack lab", page,
		"encrypted (JWE, 5 parts)",
		"nonce does not match",
		"ID token is not encrypted",
		"UserInfo response sub does not match the ID token&#39;s sub",
		"decryption failed",
		"invalid_token: access token is invalid",
		"id_token_hint is not an ID token this server issued to the client",
		"a pairwise subject this server issued to the client",
		"invalid_dpop_proof")
	if strings.Contains(page, "replayed sign-in") || strings.Contains(page, "didn&#39;t reach") {
		t.Errorf("an attack failed to set up:\n%s", page)
	}
	t.Log(page[strings.Index(page, `id="attempts"`):strings.Index(page, "Protocol trace")])
}

func TestVerifyWithBrightline(t *testing.T) {
	d := start(t)
	page, _ := d.verify("brightline.localhost", "pin", []string{"given_name", "family_name", "birthdate"})
	mustContain(t, "Brightline's check", page, `pill ok">verified`, "Rivera", "signed (JWS)")
	if strings.Contains(page, "Quay Street") {
		t.Error("Brightline shows the address Sam withheld")
	}
	if signed, _ := d.userInfo.counts(); signed == 0 {
		t.Error("no signed UserInfo response was checked for Cache-Control: no-store")
	}
}

// TestBrightlineAcceptsTheEarlierSignIn pins down the demo's shortcut:
// "Use my earlier sign-in" signs in the username typed, with no PIN, in
// place of a session the bank would keep. Fernway's max_age refuses it
// (TestWeakOrOldSignInIsRefused); Brightline asks for no max_age or acr,
// so its check completes.
func TestBrightlineAcceptsTheEarlierSignIn(t *testing.T) {
	d := start(t)
	consent, at := d.post("brightline.localhost", "/start", url.Values{"scenario": {"normal"}})
	if !strings.Contains(at, "bank.localhost") {
		t.Fatalf("the check landed on %s, want Alder Bank; page:\n%s", at, consent)
	}
	page, _ := d.post("bank.localhost", "/authorize", url.Values{
		"decision": {"approve"}, "username": {"sam"}, "method": {"remembered"},
		"claim": {"given_name", "family_name", "birthdate", "address", "email"},
	})
	mustContain(t, "Brightline's check", page, `pill ok">verified`,
		"Rivera", "1991-04-12", "14 Quay Street", "sam.rivera@example.com", "acr urn:alder-bank:acr:app")
}

// subOn is the pairwise sub a verified check page shows.
var subOn = regexp.MustCompile(`knows you here as <code>(ppid:[^<]+)</code>`)

func (d *demo) sub(where, page string) string {
	d.t.Helper()
	m := subOn.FindStringSubmatch(page)
	if m == nil {
		d.t.Fatalf("%s shows no pairwise sub:\n%s", where, page)
	}
	return m[1]
}

func TestPairwiseSubjectsPerRelyingParty(t *testing.T) {
	d := start(t)
	page, _ := d.verify("fernway.localhost", "app", allClaims)
	fernway := d.sub("Fernway's check", page)
	page, _ = d.verify("fernway.localhost", "app", allClaims)
	if again := d.sub("Fernway's second check", page); again != fernway {
		t.Errorf("Fernway's sub changed between sign-ins: %s, then %s", fernway, again)
	}
	page, _ = d.verify("brightline.localhost", "pin", []string{"given_name", "family_name", "birthdate", "email"})
	brightline := d.sub("Brightline's check", page)
	if brightline == fernway {
		t.Fatalf("Fernway and Brightline got the same sub, %s", fernway)
	}
	if showsUsername(fernway, "sam") || showsUsername(brightline, "sam") {
		t.Errorf("a pairwise sub shows the username: %s, %s", fernway, brightline)
	}

	console := d.get("console.localhost", "/")
	mustContain(t, "the console", console,
		"<code>"+fernway+"</code>", "<code>"+brightline+"</code>",
		"Joined on sub: no customer in common",
		"Joined on email: <strong>sam.rivera@example.com</strong>",
		// The UserInfo endpoint: each relying party's sub, mapped back to sam.
		"<td>fernway</td><td><code>"+fernway+"</code></td><td>sam</td>",
		"<td>brightline-rentals</td><td><code>"+brightline+"</code></td><td>sam</td>")
	if !strings.Contains(console, "<td>2</td>") {
		t.Errorf("the console doesn't count Fernway's two sign-ins under one sub")
	}
}

func TestPairwiseSubjectsDontLinkWithoutASharedClaim(t *testing.T) {
	d := start(t)
	d.verify("fernway.localhost", "app", []string{"given_name", "family_name", "birthdate", "address", "phone_number"})
	d.verify("brightline.localhost", "pin", []string{"given_name", "family_name", "birthdate", "email"})
	console := d.get("console.localhost", "/")
	mustContain(t, "the console", console, "Joined on sub: no customer in common", "Joined on email: nothing")
}

// showsUsername reports whether sub is username, or names it as one of
// its ":"-separated parts. A substring search would be the wrong test: a
// pairwise sub is random-looking text, which contains any short string
// now and then by chance.
func showsUsername(sub, username string) bool {
	return slices.Contains(strings.Split(sub, ":"), username)
}
