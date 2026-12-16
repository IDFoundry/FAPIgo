package union_test

import (
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/examples/federated-union/union"
	"go.idfoundry.dev/fapigo/examples/internal/demokit"
)

// startUnion runs the whole federation on a free local port.
func startUnion(t *testing.T) (*union.World, *demokit.Net) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	n, err := demokit.New(listener.Addr().String(), union.Hosts(), "", "Test CA")
	if err != nil {
		t.Fatalf("demokit.New: %v", err)
	}
	w, err := union.New(port, n)
	if err != nil {
		t.Fatalf("union.New: %v", err)
	}
	srv := &http.Server{Handler: w.Handler()}
	go func() { _ = srv.Serve(tls.NewListener(listener, n.ServerTLS())) }()
	t.Cleanup(func() { _ = srv.Close() })
	return w, n
}

type browser struct {
	t *testing.T
	c *http.Client
	// interaction is the last consent form's interactioncookie tag.
	interaction *string
}

func newBrowser(t *testing.T, n *demokit.Net) browser {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	return browser{t: t, c: n.Browser(jar), interaction: new(string)}
}

func (b browser) get(u string) (int, string, *url.URL) {
	b.t.Helper()
	res, err := b.c.Get(u)
	if err != nil {
		b.t.Fatalf("GET %s: %v", u, err)
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	if m := interactionField.FindSubmatch(body); m != nil {
		*b.interaction = string(m[1])
	}
	return res.StatusCode, string(body), res.Request.URL
}

func (b browser) post(u string, form url.Values) (int, string, *url.URL) {
	b.t.Helper()
	res, err := b.c.PostForm(u, b.withInteraction(u, form))
	if err != nil {
		b.t.Fatalf("POST %s: %v", u, err)
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	if m := interactionField.FindSubmatch(body); m != nil {
		*b.interaction = string(m[1])
	}
	return res.StatusCode, string(body), res.Request.URL
}

// interactionField finds the consent form's interactioncookie tag.
var interactionField = regexp.MustCompile(`name="interaction" value="([^"]*)"`)

// withInteraction adds the last consent form's tag to a submission of
// it, as a browser submitting that form would.
func (b browser) withInteraction(u string, form url.Values) url.Values {
	if !strings.HasSuffix(u, "/authorize") || form.Has("interaction") || *b.interaction == "" {
		return form
	}
	out := url.Values{"interaction": {*b.interaction}}
	for k, v := range form {
		out[k] = v
	}
	return out
}

func mustContain(t *testing.T, body string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(body, w) {
			t.Fatalf("page is missing %q:\n%s", w, body)
		}
	}
}

// signIn runs a sign-in from service with provider, sharing only share.
func signIn(t *testing.T, w *union.World, b browser, service, provider, citizen string, share ...string) (int, string) {
	t.Helper()
	status, body, at := b.get(w.URL(service, "/login?provider="+url.QueryEscape(w.URL(provider, ""))))
	if status != http.StatusOK || at.Hostname() != provider {
		return status, body
	}
	mustContain(t, body, "What may")
	form := url.Values{"citizen": {citizen}, "decision": {"approve"}, "claim": share}
	status, body, _ = b.post(w.URL(provider, "/authorize"), form)
	return status, body
}

func TestCrossBorderSignInSharesOnlyApprovedClaims(t *testing.T) {
	w, n := startUnion(t)
	b := newBrowser(t, n)

	status, body, _ := b.get(w.URL("bank.southport.localhost", "/"))
	if status != http.StatusOK {
		t.Fatalf("bank home = %d:\n%s", status, body)
	}
	if strings.Count(body, "high assurance") < 3 {
		t.Fatalf("bank home doesn't show all three providers as accredited:\n%s", body)
	}

	status, body = signIn(t, w, b, "bank.southport.localhost", "id.eastmark.localhost", "em-3306", "given_name", "family_name", "nationality")
	if status != http.StatusOK {
		t.Fatalf("sign-in = %d:\n%s", status, body)
	}
	mustContain(t, body, "signed in", "cross-border", "Tomas", "Novak", "Eastmark", "not shared")
	if strings.Contains(body, "Linden Square") {
		t.Fatalf("the unshared address reached the bank:\n%s", body)
	}
}

func TestDomesticSignIn(t *testing.T) {
	w, n := startUnion(t)
	status, body := signIn(t, w, newBrowser(t, n), "telco.eastmark.localhost", "id.eastmark.localhost", "em-5512", "given_name")
	if status != http.StatusOK {
		t.Fatalf("sign-in = %d:\n%s", status, body)
	}
	mustContain(t, body, "signed in", "Ilse")
}

// signedInSub is the sub a service's welcome page says it was given.
func signedInSub(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`as <code>([^<]+)</code>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no sub on the welcome page:\n%s", body)
	}
	return m[1]
}

func TestServicesGetDifferentPairwiseSubs(t *testing.T) {
	w, n := startUnion(t)
	b := newBrowser(t, n)

	subAt := func(service string) string {
		t.Helper()
		status, body := signIn(t, w, b, service, "id.eastmark.localhost", "em-3306", "given_name")
		if status != http.StatusOK {
			t.Fatalf("sign-in at %s = %d:\n%s", service, status, body)
		}
		return signedInSub(t, body)
	}
	bank, telco := subAt("bank.southport.localhost"), subAt("telco.eastmark.localhost")
	if bank == telco {
		t.Fatalf("the bank and the telecom were given the same sub %q", bank)
	}
	for _, sub := range []string{bank, telco} {
		if !strings.HasPrefix(sub, "ppid:") || strings.Contains(sub, "em-3306") {
			t.Fatalf("sub %q isn't a pairwise sub", sub)
		}
	}
	if again := subAt("bank.southport.localhost"); again != bank {
		t.Fatalf("the bank's sub changed between sign-ins: %q, then %q", bank, again)
	}

	_, body, _ := b.get(w.URL("console.localhost", "/"))
	mustContain(t, body, "Pairwise subjects", "Tomas Novak", bank, telco)
}

func TestServiceCantClaimAnothersSector(t *testing.T) {
	// The reason a registration is refused reaches only the identity
	// provider's log: capture it, to check the refusal is the sector rule's.
	var logged strings.Builder
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	w, n := startUnion(t)
	w.Scenes().ClaimBankSector.Store(true)

	status, body := signIn(t, w, newBrowser(t, n), "telco.eastmark.localhost", "id.eastmark.localhost", "em-3306", "given_name")
	if status == http.StatusOK {
		t.Fatalf("the telecom signed in with the bank's redirect URI:\n%s", body)
	}
	mustContain(t, body, "invalid_client")
	if !strings.Contains(logged.String(), "redirect_uris must all be https on the Entity Identifier's host") {
		t.Fatalf("the telecom wasn't refused for its sector; log:\n%s", logged.String())
	}
	// The bank itself is unaffected.
	status, body = signIn(t, w, newBrowser(t, n), "bank.southport.localhost", "id.eastmark.localhost", "em-3306", "given_name")
	if status != http.StatusOK {
		t.Fatalf("bank sign-in = %d:\n%s", status, body)
	}
}

// signedInWith is the algorithm a service's welcome page says its ID
// token was signed with.
func signedInWith(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`From an <strong>([^<]+)</strong> ID token`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no ID token algorithm on the welcome page:\n%s", body)
	}
	return m[1]
}

// TestEastIDHoldsTheBankToES512 covers an identity provider's
// requirement for one service: EastID registers the bank, which lists
// ES256 and ES512, with ES512, and the telecom, which lists none, with
// its first choice, ES256. NorthID, which signs with ES256 alone, signs
// the bank in with ES256.
func TestEastIDHoldsTheBankToES512(t *testing.T) {
	w, n := startUnion(t)
	b := newBrowser(t, n)
	for _, tc := range []struct{ service, provider, citizen, want string }{
		{"bank.southport.localhost", "id.eastmark.localhost", "em-3306", "ES512"},
		{"telco.eastmark.localhost", "id.eastmark.localhost", "em-3306", "ES256"},
		{"bank.southport.localhost", "id.northland.localhost", "nl-4417", "ES256"},
	} {
		status, body := signIn(t, w, b, tc.service, tc.provider, tc.citizen, "given_name")
		if status != http.StatusOK {
			t.Fatalf("sign-in at %s with %s = %d:\n%s", tc.service, tc.provider, status, body)
		}
		if got := signedInWith(t, body); got != tc.want {
			t.Errorf("%s signed %s's ID token with %s, want %s", tc.provider, tc.service, got, tc.want)
		}
	}

	_, body, _ := b.get(w.URL("console.localhost", "/"))
	mustContain(t, body, "Automatic registrations",
		"<td>EastID</td><td>Southport Savings Bank</td><td>ES256, ES512</td><td>ES512</td><td><strong>ES512</strong></td><td>ES256 / ES256</td>",
		"<td>EastID</td><td>Eastmark Telecom</td><td>none</td><td>—</td><td><strong>ES256</strong></td>",
		"<td>NorthID</td><td>Southport Savings Bank</td><td>ES256, ES512</td><td>—</td><td><strong>ES256</strong></td>")
}

// TestBankDroppingES512IsRefusedNotDowngraded covers the requirement
// holding when the service's metadata stops meeting it: EastID refuses
// to register the bank rather than give it ES256, while NorthID, which
// holds it to nothing, still signs it in.
func TestBankDroppingES512IsRefusedNotDowngraded(t *testing.T) {
	var logged strings.Builder
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	w, n := startUnion(t)
	w.Scenes().BankDropsES512.Store(true)

	status, body := signIn(t, w, newBrowser(t, n), "bank.southport.localhost", "id.eastmark.localhost", "em-3306", "given_name")
	if status == http.StatusOK {
		t.Fatalf("EastID signed the bank in with an algorithm it doesn't hold it to:\n%s", body)
	}
	mustContain(t, body, "invalid_client")
	if !strings.Contains(logged.String(), "permitted by the entity's requirements") {
		t.Fatalf("the bank wasn't refused for EastID's requirement; log:\n%s", logged.String())
	}

	b := newBrowser(t, n)
	status, body = signIn(t, w, b, "bank.southport.localhost", "id.northland.localhost", "nl-4417", "given_name")
	if status != http.StatusOK {
		t.Fatalf("sign-in with NorthID = %d:\n%s", status, body)
	}
	if got := signedInWith(t, body); got != "ES256" {
		t.Errorf("NorthID signed the bank's ID token with %s, want ES256", got)
	}

	_, body, _ = b.get(w.URL("console.localhost", "/"))
	mustContain(t, body, "<td>EastID</td><td>Southport Savings Bank</td><td>ES256</td><td>ES512</td><td colspan=\"2\"><span class=\"pill bad\">refused</span>")
}

func TestForgedAssuranceMarkIsRejected(t *testing.T) {
	w, n := startUnion(t)
	w.Scenes().ForgeEastmarkMark.Store(true)
	b := newBrowser(t, n)

	_, body, _ := b.get(w.URL("bank.southport.localhost", "/"))
	mustContain(t, body, "does not accredit")
	status, body := signIn(t, w, b, "bank.southport.localhost", "id.eastmark.localhost", "em-3306", "given_name")
	if status != http.StatusForbidden {
		t.Fatalf("sign-in with a forged mark = %d, want 403:\n%s", status, body)
	}
	// Refused for its mark, not because EastID can't be reached.
	mustContain(t, body, "EastID is not accredited at a high level of assurance")
}

func TestSuspensionCutsOffCrossBorderOnly(t *testing.T) {
	w, n := startUnion(t)
	w.Scenes().SuspendEastmark.Store(true)

	status, body := signIn(t, w, newBrowser(t, n), "bank.southport.localhost", "id.eastmark.localhost", "em-3306", "given_name")
	if status != http.StatusForbidden {
		t.Fatalf("cross-border sign-in while suspended = %d, want 403", status)
	}
	// Refused because the Union no longer vouches for Eastmark, not for EastID's mark.
	mustContain(t, body, "EastID is not trusted")
	status, body = signIn(t, w, newBrowser(t, n), "telco.eastmark.localhost", "id.eastmark.localhost", "em-3306", "given_name")
	if status != http.StatusOK {
		t.Fatalf("domestic sign-in while suspended = %d:\n%s", status, body)
	}
	mustContain(t, body, "signed in")
}

func TestNamingConstraintsContainACompromisedAuthority(t *testing.T) {
	w, n := startUnion(t)
	w.Scenes().CompromiseEastmark.Store(true)
	b := newBrowser(t, n)
	impostor := url.QueryEscape(w.URL("bank.northland.localhost", ""))

	_, body, _ := b.get(w.URL("console.localhost", "/resolve?via=union&subject="+impostor))
	mustContain(t, body, "not trusted", "naming_constraints")
	_, body, _ = b.get(w.URL("console.localhost", "/resolve?via=eastmark&subject="+impostor))
	mustContain(t, body, "Trust Chain, trusting")
}

func TestConsolePagesRender(t *testing.T) {
	w, n := startUnion(t)
	b := newBrowser(t, n)
	for _, path := range []string{"/", "/entity?id=" + url.QueryEscape(w.URL("union.localhost", "")), "/resolve?via=union&subject=" + url.QueryEscape(w.URL("bank.southport.localhost", ""))} {
		status, body, _ := b.get(w.URL("console.localhost", path))
		if status != http.StatusOK {
			t.Fatalf("console %s = %d:\n%s", path, status, body)
		}
	}
	// The resolved bank metadata shows the Union's policy narrowing its
	// grant types.
	_, body, _ := b.get(w.URL("console.localhost", "/resolve?via=union&subject="+url.QueryEscape(w.URL("bank.southport.localhost", ""))))
	mustContain(t, body, "client_credentials", "Metadata after every superior")
}

func TestTourAndSceneReset(t *testing.T) {
	w, n := startUnion(t)
	b := newBrowser(t, n)
	console := w.URL("console.localhost", "/")

	_, body, _ := b.get(console)
	mustContain(t, body, "Start here", "Sign in across a border", "Contain a compromised authority")
	if strings.Contains(body, "Scene on:") {
		t.Fatalf("console warns of a scene with none on:\n%s", body)
	}

	for _, key := range []string{"forge", "suspend"} {
		if status, body, _ := b.post(console+"scene", url.Values{"scene": {key}, "on": {"true"}}); status != http.StatusOK {
			t.Fatalf("turn on %s = %d:\n%s", key, status, body)
		}
	}
	if !w.Scenes().ForgeEastmarkMark.Load() || !w.Scenes().SuspendEastmark.Load() {
		t.Fatal("scene form didn't turn the scenes on")
	}
	// Every page, not just the console, says a scene is on.
	_, body, _ = b.get(w.URL("bank.southport.localhost", "/"))
	mustContain(t, body, "Scene on:", "EastID forges its assurance mark", "Suspend Eastmark", "Turn every scene off")

	if status, body, _ := b.post(console+"scene/reset", nil); status != http.StatusOK {
		t.Fatalf("reset = %d:\n%s", status, body)
	}
	s := w.Scenes()
	if s.ForgeEastmarkMark.Load() || s.SuspendEastmark.Load() || s.CompromiseEastmark.Load() || s.ClaimBankSector.Load() || s.BankDropsES512.Load() {
		t.Fatal("reset left a scene on")
	}
	_, body, _ = b.get(w.URL("bank.southport.localhost", "/"))
	if strings.Contains(body, "Scene on:") {
		t.Fatalf("bank still warns of a scene after reset:\n%s", body)
	}
}

// postFrom is post as a browser would send it from a page at origin.
func (b browser) postFrom(origin, u string, form url.Values) int {
	b.t.Helper()
	req, err := http.NewRequest(http.MethodPost, u, strings.NewReader(b.withInteraction(u, form).Encode()))
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", origin)
	res, err := b.c.Do(req)
	if err != nil {
		b.t.Fatalf("POST %s: %v", u, err)
	}
	_ = res.Body.Close()
	return res.StatusCode
}

// startConsent opens service's sign-in with provider, stopping at the
// consent page.
func startConsent(t *testing.T, w *union.World, b browser, service, provider string) {
	t.Helper()
	status, body, at := b.get(w.URL(service, "/login?provider="+url.QueryEscape(w.URL(provider, ""))))
	if status != http.StatusOK || at.Hostname() != provider {
		t.Fatalf("sign-in didn't reach %s's consent page (%d at %s):\n%s", provider, status, at, body)
	}
	// The page names where the service's pushed redirect URI goes.
	mustContain(t, body, "be sent back to <code>"+service)
}

func TestDeclinedSignIn(t *testing.T) {
	w, n := startUnion(t)
	b := newBrowser(t, n)
	startConsent(t, w, b, "bank.southport.localhost", "id.eastmark.localhost")
	status, body, at := b.post(w.URL("id.eastmark.localhost", "/authorize"), url.Values{"citizen": {"em-3306"}, "decision": {"deny"}})
	if status != http.StatusForbidden {
		t.Fatalf("declined sign-in = %d, want 403:\n%s", status, body)
	}
	// Cancelled before signing in: no redirect to the service (RFC 9700
	// §4.11.2), so the citizen stays at the provider.
	if at.Hostname() != "id.eastmark.localhost" {
		t.Fatalf("declined sign-in landed on %s, want to stay at the identity provider", at)
	}
	mustContain(t, body, "Sign-in declined", "sent nothing back")
}

func TestConsentRefusesCrossOriginSubmission(t *testing.T) {
	w, n := startUnion(t)
	b := newBrowser(t, n)
	startConsent(t, w, b, "bank.southport.localhost", "id.southport.localhost")
	// A page on a sibling host: same site, so the SameSite cookie is sent.
	form := url.Values{"citizen": {"sp-1180"}, "decision": {"approve"}, "claim": {"given_name"}}
	if status := b.postFrom(w.URL("bank.southport.localhost", ""), w.URL("id.southport.localhost", "/authorize"), form); status != http.StatusForbidden {
		t.Fatalf("consent submitted from a sibling origin = %d, want 403", status)
	}
	// The browser's own sign-in is still pending, and completes.
	status, body, _ := b.post(w.URL("id.southport.localhost", "/authorize"), form)
	if status != http.StatusOK {
		t.Fatalf("same-origin consent = %d:\n%s", status, body)
	}
	mustContain(t, body, "signed in")
}

func TestConsentRejectsUnknownCitizen(t *testing.T) {
	w, n := startUnion(t)
	b := newBrowser(t, n)
	startConsent(t, w, b, "telco.eastmark.localhost", "id.eastmark.localhost")
	status, body, _ := b.post(w.URL("id.eastmark.localhost", "/authorize"), url.Values{"citizen": {"nl-4417"}, "decision": {"approve"}})
	if status != http.StatusBadRequest {
		t.Fatalf("another country's citizen = %d, want 400:\n%s", status, body)
	}
}

func TestSceneSwitchesRefuseOtherSites(t *testing.T) {
	w, n := startUnion(t)
	b := newBrowser(t, n)
	console := w.URL("console.localhost", "/scene")
	on := url.Values{"scene": {"suspend"}, "on": {"true"}}
	if status := b.postFrom("https://attacker.example", console, on); status != http.StatusForbidden {
		t.Fatalf("scene switched from another site = %d, want 403", status)
	}
	if w.Scenes().SuspendEastmark.Load() {
		t.Fatal("another site turned a scene on")
	}
	// The demo's own pages (the reset button on every page) still can.
	if status := b.postFrom(w.URL("bank.southport.localhost", ""), console, on); status != http.StatusOK {
		t.Fatalf("scene switched from a demo page = %d, want 200", status)
	}
}

func TestConsentShowsTheServicesPublishedName(t *testing.T) {
	w, n := startUnion(t)
	b := newBrowser(t, n)
	_, body, at := b.get(w.URL("bank.southport.localhost", "/login?provider="+url.QueryEscape(w.URL("id.eastmark.localhost", ""))))
	if at.Hostname() != "id.eastmark.localhost" {
		t.Fatalf("sign-in didn't reach EastID's consent page:\n%s", body)
	}
	// From the bank's own openid_relying_party metadata, resolved by EastID.
	mustContain(t, body, "<strong>Southport Savings Bank</strong> wants you to sign in", w.URL("bank.southport.localhost", ""))
}

// TestSignInResolvesTheProviderOnce covers discovery keeping the Trust
// Chain it resolved: starting a sign-in fetches the provider's Entity
// Configuration once, not once for the assurance check and again for
// discovery.
func TestSignInResolvesTheProviderOnce(t *testing.T) {
	w, n := startUnion(t)
	b := newBrowser(t, n)
	eastID := w.URL("id.eastmark.localhost", "/.well-known/openid-federation")
	count := func() int {
		c := 0
		for _, e := range n.Log().Recent(300) {
			if e.From == "bank.southport.localhost" && e.URL == eastID {
				c++
			}
		}
		return c
	}
	before := count()
	_, body, at := b.get(w.URL("bank.southport.localhost", "/login?provider="+url.QueryEscape(w.URL("id.eastmark.localhost", ""))))
	if at.Hostname() != "id.eastmark.localhost" {
		t.Fatalf("sign-in didn't reach EastID:\n%s", body)
	}
	if got := count() - before; got != 1 {
		t.Errorf("bank fetched EastID's Entity Configuration %d times to start one sign-in, want 1", got)
	}
}
