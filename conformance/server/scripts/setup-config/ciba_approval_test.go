package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalCIBAApprovalUsesDedicatedStableCertificate(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "ciba-mtls.config.json")
	plan := filepath.Join(dir, "ciba-ping-plan.json")
	if err := os.WriteFile(config, []byte(`{"clients":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(plan, []byte(`{"alias":"test","client":{"client_id":"same"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	var firstPin string
	for i := 0; i < 2; i++ {
		if err := configureCIBAApprovers(dir, "ciba-mtls", []string{"ciba-ping"}); err != nil {
			t.Fatal(err)
		}
		top, _, err := readConfigClients(config)
		if err != nil {
			t.Fatal(err)
		}
		var pins []string
		if err := json.Unmarshal(top["ciba_approval_certificate_thumbprints"], &pins); err != nil || len(pins) != 1 {
			t.Fatalf("configured pins = %v, err %v", pins, err)
		}
		if i == 1 && pins[0] != firstPin {
			t.Fatal("setup rotated the approver identity on rerun")
		}
		firstPin = pins[0]
	}
	cfg, _, err := loadExistingPlan[struct {
		AutomatedURL string `json:"automated_ciba_approval_url"`
		Client       struct {
			ID string `json:"client_id"`
		} `json:"client"`
	}](plan)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AutomatedURL != "http://127.0.0.1:18769/ciba-mtls/backchannel-approve?auth_req_id={auth_req_id}&action={action}" || cfg.Client.ID != "same" {
		t.Fatalf("upgraded plan = %+v", cfg)
	}
	identity, err := os.Stat(filepath.Join(dir, "ciba-approver", "approver.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if identity.Mode().Perm()&0077 != 0 {
		t.Fatalf("approver key mode = %s", identity.Mode().Perm())
	}
}
