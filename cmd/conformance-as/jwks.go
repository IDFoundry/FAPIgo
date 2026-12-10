package main

import (
	"encoding/json"
	"net/http"

	"go.idfoundry.dev/fapigo/server"
)

// jwksHandler serves this authorization server's own published keys,
// followed by extra, keys it publishes but never signs with
// (InteropConfig.UnusedAKPKey).
func jwksHandler(srv *server.Server, extra []json.RawMessage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		set, err := srv.PublicJWKS(r.Context())
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if len(extra) == 0 {
			set.WriteJSON(w)
			return
		}
		body, err := withExtraKeys(set, extra)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}
}

// withExtraKeys is set's JSON with extra appended to its keys.
func withExtraKeys(set server.PublicKeySet, extra []json.RawMessage) ([]byte, error) {
	body, err := json.Marshal(set)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	doc.Keys = append(doc.Keys, extra...)
	return json.Marshal(doc)
}
