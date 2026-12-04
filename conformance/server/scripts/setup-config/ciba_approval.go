package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/idfoundry/fapigo/internal/mtls"
)

func localApprovalURL(issuerHost string) string {
	return "http://127.0.0.1:18769/" + strings.TrimPrefix(issuerHost, "conformance-as-") + backchannelApprovalPath + cibaApprovalQuery
}

// The loopback relay owns this identity even when a suite module removes its
// OAuth client's certificate. Reuse it across runs and concurrent setup calls.
func relayCertificatePin(dir string) (string, error) {
	dir = filepath.Join(dir, "ciba-approver")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "approver.pem")
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		cert, key, err := generateMTLSCertKeyPEM("local CIBA approval relay")
		if err != nil {
			return "", err
		}
		tmp, err := os.CreateTemp(dir, ".approver-")
		if err != nil {
			return "", err
		}
		_, writeErr := tmp.WriteString(cert + key)
		err = errors.Join(writeErr, tmp.Close())
		if err == nil {
			err = os.Link(tmp.Name(), path)
			if errors.Is(err, os.ErrExist) {
				err = nil // A concurrent setup installed the identity first.
			}
		}
		if err := errors.Join(err, os.Remove(tmp.Name())); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}
	pair, err := tls.LoadX509KeyPair(path, path)
	if err != nil {
		return "", err
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return "", err
	}
	return mtls.Thumbprint(cert), nil
}

// Update previously generated plans as well as fresh ones, preserving their keys.
func configureCIBAApprovers(dir, service string, plans []string) error {
	pin, err := relayCertificatePin(dir)
	if err != nil {
		return err
	}
	for _, name := range plans {
		path := filepath.Join(dir, name+"-plan.json")
		plan, _, err := loadExistingPlan[map[string]json.RawMessage](path)
		if err != nil {
			return err
		}
		if plan == nil {
			return &os.PathError{Op: "load CIBA plan", Path: path, Err: os.ErrNotExist}
		}
		url := localApprovalURL("conformance-as-" + service)
		var current string
		if json.Unmarshal(plan["automated_ciba_approval_url"], &current) == nil && current == url {
			continue
		}
		plan["automated_ciba_approval_url"], _ = json.Marshal(url)
		data, err := marshalIndentNoEscape(plan)
		if err != nil {
			return err
		}
		if err := os.WriteFile(path, append(data, '\n'), 0600); err != nil {
			return err
		}
	}
	path := filepath.Join(dir, service+".config.json")
	top, clients, err := readConfigClients(path)
	if err != nil {
		return err
	}
	top["ciba_approval_certificate_thumbprints"], _ = json.Marshal([]string{pin})
	return writeCIBAConfigClients(path, top, clients)
}
