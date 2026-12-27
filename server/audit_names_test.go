package server_test

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/server"
)

// auditConstants lists audit.go's constants with prefix, in the order
// they're declared, which is their value's: iota from 1.
func auditConstants(t *testing.T, prefix string) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "audit.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if ok && strings.HasPrefix(spec.Names[0].Name, prefix) {
			names = append(names, strings.TrimPrefix(spec.Names[0].Name, prefix))
		}
		return true
	})
	if len(names) == 0 {
		t.Fatalf("no %s constants in audit.go", prefix)
	}
	return names
}

var wordStart = regexp.MustCompile(`([a-z])([A-Z])`)

// snakeCase is name's words in lower case, joined with underscores.
func snakeCase(name string) string {
	name = strings.ReplaceAll(name, "DPoP", "Dpop") // one word
	return strings.ToLower(wordStart.ReplaceAllString(name, "${1}_${2}"))
}

// TestAuditNamesAreTheConstants: every event type and outcome has a name,
// the constant's own in snake case, one added later included.
func TestAuditNamesAreTheConstants(t *testing.T) {
	for i, constant := range auditConstants(t, "AuditEvent") {
		if got, want := server.AuditEventType(i+1).String(), snakeCase(constant); got != want {
			t.Errorf("AuditEvent%s is named %q, want %q", constant, got, want)
		}
	}
	for i, constant := range auditConstants(t, "AuditOutcome") {
		if got, want := server.AuditOutcome(i+1).String(), snakeCase(constant); got != want {
			t.Errorf("AuditOutcome%s is named %q, want %q", constant, got, want)
		}
	}
	if got := server.AuditEventExchangeAuthorizationCode.String(); got != "exchange_authorization_code" {
		t.Errorf("AuditEventExchangeAuthorizationCode is named %q", got)
	}
	for _, unknown := range []string{server.AuditEventType(0).String(), server.AuditEventType(255).String(), server.AuditOutcome(0).String(), server.AuditOutcome(3).String()} {
		if unknown != "" {
			t.Errorf("a value that is no constant is named %q, want none", unknown)
		}
	}
}

// TestAuditEventIsReadableInALog: an event's type, outcome and algorithms
// are written by name as JSON and by log/slog's handlers, whole or a
// field at a time.
func TestAuditEventIsReadableInALog(t *testing.T) {
	event := server.AuditEvent{Type: server.AuditEventRevokeToken, Outcome: server.AuditOutcomeFailure, Algorithm: fapi.PS256, ClientAlgorithm: fapi.MLDSA65}
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	slog.New(slog.NewJSONHandler(&out, nil)).Info("audit", "type", event.Type, "outcome", event.Outcome, "event", event)
	slog.New(slog.NewTextHandler(&out, nil)).Info("audit", "type", event.Type, "outcome", event.Outcome)
	written := string(encoded) + out.String()
	for _, want := range []string{
		`"Type":"revoke_token"`, `"Outcome":"failure"`, `"type":"revoke_token"`, `"outcome":"failure"`, "type=revoke_token outcome=failure",
		`"Algorithm":"PS256"`, `"ClientAlgorithm":"ML-DSA-65"`,
	} {
		if !strings.Contains(written, want) {
			t.Errorf("written %s\nwant it to contain %s", written, want)
		}
	}
}

// TestAuditEventDecodes: an event decodes from the JSON it encodes to, and
// from what a release before v0.102.0 encoded, whose type, outcome and
// algorithms are numbers.
func TestAuditEventDecodes(t *testing.T) {
	want := server.AuditEvent{
		Type: server.AuditEventExchangeAuthorizationCode, Outcome: server.AuditOutcomeSuccess,
		Time: time.Unix(1_700_000_000, 0).UTC(), ClientID: "client-1", ClientAlgorithm: fapi.ES256,
	}
	encoded, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	earlier := strings.NewReplacer(`"exchange_authorization_code"`, "4", `"success"`, "1",
		`"Algorithm":""`, `"Algorithm":0`, `"ClientAlgorithm":"ES256"`, `"ClientAlgorithm":1`).Replace(string(encoded))
	for _, data := range []string{string(encoded), earlier} {
		var got server.AuditEvent
		if err := json.Unmarshal([]byte(data), &got); err != nil || got != want {
			t.Errorf("decoding %s = %+v, %v, want %+v", data, got, err, want)
		}
	}
	if !strings.Contains(earlier, `"Type":4`) || !strings.Contains(earlier, `"Outcome":1`) || !strings.Contains(earlier, `"Algorithm":0,`) || !strings.Contains(earlier, `"ClientAlgorithm":1`) {
		t.Fatalf("the earlier encoding %s has no numbers", earlier)
	}
	counts := map[server.AuditEventType]map[server.AuditOutcome]int{server.AuditEventRevokeToken: {server.AuditOutcomeFailure: 2}}
	encoded, err = json.Marshal(counts)
	if err != nil || string(encoded) != `{"revoke_token":{"failure":2}}` {
		t.Fatalf("a map by type and outcome encodes as %s, %v", encoded, err)
	}
	clear(counts)
	if err := json.Unmarshal(encoded, &counts); err != nil || counts[server.AuditEventRevokeToken][server.AuditOutcomeFailure] != 2 {
		t.Errorf("the map decodes as %v, %v", counts, err)
	}
}

// TestAuditNamesRefuseOthers: what names no event type or outcome is an
// error, never the zero value or another one.
func TestAuditNamesRefuseOthers(t *testing.T) {
	for _, data := range []string{`"revoke"`, `"REVOKE_TOKEN"`, `17`, `-1`, `256`, `1.5`, `true`, `{}`, `["revoke_token"]`} {
		typ, outcome := server.AuditEventRevokeToken, server.AuditOutcomeSuccess
		if err := json.Unmarshal([]byte(data), &typ); err == nil || typ != server.AuditEventRevokeToken {
			t.Errorf("an AuditEventType from %s = %v, %v, want an error", data, typ, err)
		}
		if err := json.Unmarshal([]byte(data), &outcome); err == nil || outcome != server.AuditOutcomeSuccess {
			t.Errorf("an AuditOutcome from %s = %v, %v, want an error", data, outcome, err)
		}
	}
}

// TestAuditNamesDecodeNothing: "" and 0 are the zero value, which is
// written as "", and null leaves a value as it is.
func TestAuditNamesDecodeNothing(t *testing.T) {
	for _, data := range []string{`""`, `0`} {
		typ, outcome := server.AuditEventRevokeToken, server.AuditOutcomeSuccess
		if err := json.Unmarshal([]byte(data), &typ); err != nil || typ != 0 {
			t.Errorf("an AuditEventType from %s = %v, %v, want zero", data, typ, err)
		}
		if err := json.Unmarshal([]byte(data), &outcome); err != nil || outcome != 0 {
			t.Errorf("an AuditOutcome from %s = %v, %v, want zero", data, outcome, err)
		}
	}
	typ := server.AuditEventRevokeToken
	if err := json.Unmarshal([]byte(`null`), &typ); err != nil || typ != server.AuditEventRevokeToken {
		t.Errorf("an AuditEventType from null = %v, %v, want it unchanged", typ, err)
	}
}
