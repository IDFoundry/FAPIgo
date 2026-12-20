package sessioncookie_test

import (
	"log"
	"net/http"
	"time"

	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/client/sessioncookie"
)

// A Cookie binds an authorization to the browser that began it: Set seals
// the session's handle, and the callback recovers it with Read. The value
// sealed beside the handle is the application's own: here, which of two
// authorization servers the flow went to, each with its own
// client.Client. The callback is routed by that value, never by the
// callback's own iss or path, which whoever sends the callback chooses.
func ExampleCookie() {
	providers := map[string]*client.Client{
		"bank":   nil, // from client.NewFromDiscovery, one per issuer
		"wallet": nil,
	}
	// 32 random bytes, from a secrets manager, shared by every instance
	// and used for nothing else.
	var cookieKey []byte
	browserSessions, err := sessioncookie.New([][]byte{cookieKey}, sessioncookie.Options{})
	if err != nil {
		log.Fatal(err)
	}

	signIn := func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("provider")
		c, ok := providers[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		session, err := c.BeginAuthorization(r.Context(), client.BeginAuthorizationRequest{Scope: []string{"openid"}})
		if err != nil {
			http.Error(w, "couldn't start signing in", http.StatusBadGateway)
			return
		}
		// The cookie expires with the session.
		if err := browserSessions.Set(w, session, name, time.Now()); err != nil {
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, session.URL().String(), http.StatusSeeOther)
	}
	callback := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Referrer-Policy", "no-referrer")
		handle, name, err := browserSessions.Read(r, time.Now())
		browserSessions.Clear(w)
		if err != nil { // sessioncookie.ErrNoSession
			http.Error(w, "no sign-in was started in this browser", http.StatusBadRequest)
			return
		}
		c, ok := providers[name] // the provider this browser's flow went to
		if !ok {
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		result, err := c.CompleteAuthorization(r.Context(), client.AuthorizationCallback{RawQuery: r.URL.RawQuery, Session: handle})
		if err != nil {
			http.Error(w, "sign-in failed", http.StatusBadRequest)
			return
		}
		exampleSignedIn(w, r, name, result)
	}

	mux := http.NewServeMux()
	// Begin only from a request the user made on purpose, protected
	// against cross-site request forgery.
	mux.Handle("POST /sign-in/{provider}", http.NewCrossOriginProtection().Handler(http.HandlerFunc(signIn)))
	mux.HandleFunc("GET /callback", callback)
}

// exampleSignedIn stands in for the application's handling of the
// result: client.CompletionSuccess or client.CompletionDenied.
func exampleSignedIn(http.ResponseWriter, *http.Request, string, client.CompletionResult) {}
