package interactioncookie_test

import (
	"errors"
	"html/template"
	"log"
	"net/http"
	"time"

	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/server/interactioncookie"
)

// A Cookie carries an interaction from the authorization endpoint to the
// consent form's submission, bound to the browser that began it. With
// Options.Lookup it seals only the interaction's handle, and Read gets
// the request back from the server's store, so the browser holds none of
// its personal data. The form carries the tag Set returns: a second
// authorization in the same browser replaces the cookie, and Read then
// refuses the first page's form rather than complete the second.
//
// server's ExampleServer_BeginAuthorization and
// ExampleServer_CompleteAuthorization show the rest of the two handlers.
func ExampleCookie() {
	var srv *server.Server // from server.New, with Dependencies.InteractionLookup set
	// 32 random bytes each, from a secrets manager, shared by every
	// instance and used for nothing else. The first seals and all open:
	// rotate by putting a new key first, and drop the old one once the
	// cookies it sealed have expired.
	var currentKey, previousKey []byte
	cookie, err := interactioncookie.New([][]byte{currentKey, previousKey}, interactioncookie.Options{
		Lookup: srv.LookupInteraction,
	})
	if err != nil {
		log.Fatal(err)
	}
	consent := template.Must(template.New("consent").Parse(`<form method="post" action="/authorize">
<p>{{.Client}} asks for {{.Scope}}.</p>
<input type="hidden" name="` + interactioncookie.FormField + `" value="{{.Tag}}">
<button name="decision" value="approve">Allow</button>
<button name="decision" value="deny">Deny</button>
</form>`))

	authorize := func(w http.ResponseWriter, r *http.Request) {
		a, ok := exampleBegin(w, r) // BeginAuthorization's InteractionRequired
		if !ok {
			return
		}
		// The cookie expires with the handle: pass the time by the
		// server's own clock (Dependencies.Clock).
		tag, err := cookie.Set(w, a, time.Now())
		if err != nil {
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		_ = consent.Execute(w, map[string]any{"Client": a.Interaction.ClientID, "Scope": a.Interaction.Scope, "Tag": tag})
	}
	decide := func(w http.ResponseWriter, r *http.Request) {
		handle, interaction, err := cookie.Read(r, time.Now(), r.PostFormValue(interactioncookie.FormField))
		if errors.Is(err, interactioncookie.ErrNoInteraction) {
			// Expired, completed, begun in another browser, or replaced
			// by a later authorization: the user starts again.
			http.Error(w, "this sign-in has ended: start again", http.StatusBadRequest)
			return
		}
		if err != nil {
			// The server's store couldn't answer.
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		cookie.Clear(w)
		exampleComplete(w, r, handle, interaction) // CompleteAuthorization
	}

	mux := http.NewServeMux()
	mux.Handle("GET /authorize", server.AuthorizationPageHeaders(http.HandlerFunc(authorize)))
	// The cookie is no CSRF defence: the form needs one of its own.
	mux.Handle("POST /authorize", server.AuthorizationPageHeaders(
		http.NewCrossOriginProtection().Handler(http.HandlerFunc(decide))))
}

// exampleBegin and exampleComplete stand in for the authorization
// endpoint's BeginAuthorization and the form's CompleteAuthorization.
func exampleBegin(http.ResponseWriter, *http.Request) (server.InteractionRequired, bool) {
	return server.InteractionRequired{}, false
}

func exampleComplete(http.ResponseWriter, *http.Request, server.InteractionHandle, server.InteractionRequest) {
}
