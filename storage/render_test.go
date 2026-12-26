package storage_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/storage"
)

// TestBackchannelRecordsPrintNoAuthReqID: neither CIBA record that
// carries the auth_req_id in the clear prints it, however it is printed or
// logged, and both still print the rest. A poll request has none to hide.
func TestBackchannelRecordsPrintNoAuthReqID(t *testing.T) {
	const secret = "AuThReQiD-raw-value"
	created := storage.NewBackchannelAuthentication{AuthReqID: secret, ClientID: "client-1", DeliveryMode: "ping"}
	decided := storage.DecidedBackchannelAuthentication{AuthReqID: secret, ClientID: "client-1", DeliveryMode: "ping"}
	for name, record := range map[string]any{
		"NewBackchannelAuthentication": created, "*NewBackchannelAuthentication": &created,
		"DecidedBackchannelAuthentication": decided, "*DecidedBackchannelAuthentication": &decided,
	} {
		t.Run(name, func(t *testing.T) {
			var logged bytes.Buffer
			slog.New(slog.NewTextHandler(&logged, nil)).Info("record", "text", record)
			slog.New(slog.NewJSONHandler(&logged, nil)).Info("record", "json", record)
			for _, printed := range []string{
				fmt.Sprint(record), fmt.Sprintf("%v", record), fmt.Sprintf("%+v", record), fmt.Sprintf("%#v", record), fmt.Sprintf("%s", record), fmt.Sprintf("%q", record), logged.String(),
			} {
				if strings.Contains(printed, secret) {
					t.Errorf("the auth_req_id is printed: %s", printed)
				}
				if !strings.Contains(printed, "client-1") {
					t.Errorf("%s, want the client ID", printed)
				}
			}
		})
	}
	for want, record := range map[string]storage.DecidedBackchannelAuthentication{"AuthReqID:[REDACTED]": decided, "AuthReqID:}": {DeliveryMode: "poll"}} {
		if printed := fmt.Sprintf("%+v", record); !strings.Contains(printed, want) {
			t.Errorf("%s, want %s", printed, want)
		}
	}
}

// TestAccessTokenRevocationKey: the key names the issuer and the token,
// so two issuers' tokens with one jti don't share it.
func TestAccessTokenRevocationKey(t *testing.T) {
	if got, want := storage.AccessTokenRevocationKey("https://as.example", "j1"), "access-token:18:https://as.example"+"j1"; got != want {
		t.Errorf("AccessTokenRevocationKey = %q, want %q", got, want)
	}
	if storage.AccessTokenRevocationKey("https://a.example", "j1") == storage.AccessTokenRevocationKey("https://b.example", "j1") {
		t.Error("two issuers' tokens share a key")
	}
}
