// Command fapigo-client is the interop suite's driver for FAPIgo's
// client package: it runs complete FAPI 2.0 flows, one named leg each,
// against an independent authorization server, using the client
// package's public API the way an integrator would.
//
//	fapigo-client -config driver.json [-leg name]
//
// The configuration (see runConfig) names the issuer, the CA its TLS
// certificate chains to, and each leg's client registration; the
// suite's runner writes it (interop/run-oidc-provider.sh,
// interop/run-keycloak.sh). It exits
// non-zero if any leg fails.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"go.idfoundry.dev/fapigo/client"
)

// legTimeout bounds one leg, CIBA polling included.
const legTimeout = 60 * time.Second

// cibaPingLeg and cibaPingDeniedLeg are the legs that need the
// notification endpoint served.
const (
	cibaPingLeg       = "ciba-ping"
	cibaPingDeniedLeg = "ciba-ping-denied"
)

type leg struct {
	name        string
	description string
	run         func(context.Context, run) error
}

var legs = []leg{
	{"code-pkjwt-dpop", "authorization code + PAR + PKCE + private_key_jwt + DPoP; ID token, UserInfo, refresh", codeDPoP},
	{"code-mtls-mtls", "authorization code + PAR + PKCE + mutual-TLS client authentication + certificate-bound tokens (mTLS aliases); UserInfo, refresh", codeMTLS},
	{"message-signing", "JAR via PAR + JARM + private_key_jwt + DPoP; UserInfo, refresh", messageSigning},
	{"client-credentials", "client_credentials + private_key_jwt + DPoP (+ resource indicator where configured)", clientCredentials},
	{"ciba-poll", "CIBA poll + private_key_jwt + certificate-bound tokens; UserInfo", cibaPoll},
	{cibaPingLeg, "CIBA ping + private_key_jwt + certificate-bound tokens; UserInfo", cibaPing},
	{"code-pkjwt-dpop-es384", "as code-pkjwt-dpop, with a client registered for ES384 ID tokens", codeDPoP},
	{"code-pkjwt-dpop-es512", "as code-pkjwt-dpop, with a client registered for ES512 ID tokens", codeDPoP},
	{"code-pkjwt-dpop-mldsa65", "as code-pkjwt-dpop, with a client registered for ML-DSA-65 ID tokens", codeDPoP},
	{"message-signing-mldsa65", "as message-signing, with the client signing its client assertions and request object with ML-DSA-65", messageSigning},
	{"code-pkjwt-dpop-mldsa87", "as code-pkjwt-dpop, with a client registered for ML-DSA-87 ID tokens", codeDPoP},
	{"message-signing-mldsa87", "as message-signing, with the client signing its client assertions and request object with ML-DSA-87", messageSigning},
	{"code-pkjwt-dpop-eddsa", "as code-pkjwt-dpop, with a client registered for EdDSA ID tokens", codeDPoP},
	{"code-pkjwt-dpop-ed25519", "as code-pkjwt-dpop, with a client registered for Ed25519 ID tokens", codeDPoP},
	{"message-signing-ps256", "as message-signing, with the client signing its client assertions, request object and DPoP proofs with PS256", messageSigning},
	{"message-signing-eddsa", "as message-signing, with the client signing its client assertions, request object and DPoP proofs with EdDSA", messageSigning},
	{"message-signing-ed25519", "as message-signing, with the client signing its client assertions, request object and DPoP proofs with Ed25519", messageSigning},
	{"revocation", "authorization code, then token revocation: a refresh with the revoked token is refused", revocation},
	{"consent-denied", "authorization code + private_key_jwt + DPoP: the user denies consent", consentDenied},
	{"message-signing-denied", "JAR via PAR + JARM: the user denies consent, the error in a JARM response", messageSigningDenied},
	{"ciba-poll-denied", "CIBA poll: the user denies the request", cibaPollDenied},
	{cibaPingDeniedLeg, "CIBA ping: the user denies the request, and the server pings", cibaPingDenied},
	{"revocation-mtls", "as revocation, with mutual-TLS client authentication and certificate-bound tokens", revocation},
	{"code-pkjwt-dpop-rar", "authorization code + PAR with authorization_details (RFC 9396): the details granted, from the code exchange and a refresh", richAuthorization},
	{"message-signing-rar", "as code-pkjwt-dpop-rar, with the authorization_details in a signed request object", richAuthorizationSigned},
}

// needsNotifications reports whether a run of only, or of every leg
// when only is empty, has a ping leg to serve the notification endpoint
// for.
func needsNotifications(cfg runConfig, only string) bool {
	for _, name := range []string{cibaPingLeg, cibaPingDeniedLeg} {
		if _, ok := cfg.Legs[name]; ok && (only == "" || only == name) {
			return true
		}
	}
	return false
}

func main() {
	configPath := flag.String("config", "", "the driver configuration the runner wrote")
	only := flag.String("leg", "", "run only this leg")
	flag.Parse()
	log.SetFlags(0)
	if *configPath == "" {
		log.Fatal("usage: fapigo-client -config driver.json [-leg name]")
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Fatal(err)
	}
	if !runLegs(cfg, *only) {
		os.Exit(1)
	}
}

func runLegs(cfg runConfig, only string) bool {
	notifications := make(chan client.BackchannelNotification, 1)
	if needsNotifications(cfg, only) {
		stop, err := serveNotifications(cfg.Notification, notifications)
		if err != nil {
			log.Printf("FAIL %s: notification endpoint: %v", cibaPingLeg, err)
			return false
		}
		defer stop()
	}

	passed, ran := true, 0
	for i, l := range legs {
		if only != "" && l.name != only {
			continue
		}
		ran++
		label := fmt.Sprintf("%d %s (%s)", i+1, l.name, l.description)
		if !runLeg(l, label, cfg, notifications) {
			passed = false
		}
	}
	if ran == 0 {
		log.Printf("FAIL: no leg named %q", only)
		return false
	}
	return passed
}

// runLeg runs one leg and reports it: PASS, FAIL, SKIP for a leg the
// configuration says this server can't run, or XFAIL for one it says
// this server refuses, which failed as it said. It returns whether the
// run still stands.
func runLeg(l leg, label string, cfg runConfig, notifications <-chan client.BackchannelNotification) bool {
	legCfg, ok := cfg.Legs[l.name]
	switch {
	case !ok:
		log.Printf("FAIL %s: no client configured for this leg", label)
		return false
	case legCfg.Skip != "":
		log.Printf("SKIP %s: %s", label, legCfg.Skip)
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), legTimeout)
	start := time.Now()
	err := l.run(ctx, run{cfg: cfg, leg: legCfg, notifications: notifications})
	cancel()
	switch expected := legCfg.ExpectedFailure; {
	case expected != nil:
		return reportExpectedFailure(label, *expected, err)
	case err != nil:
		log.Printf("FAIL %s: %v", label, err)
		return false
	}
	log.Printf("PASS %s [%s]", label, time.Since(start).Round(time.Millisecond))
	return true
}

// reportExpectedFailure reports a leg the configuration expected this
// server to refuse, which ended with err. Only the failure it expected
// leaves the run standing: a pass means the server no longer refuses
// the leg, and another failure that it refuses it differently, and
// either way what the suite records about the server no longer holds.
func reportExpectedFailure(label string, expected expectedFailure, err error) bool {
	switch {
	case err == nil:
		log.Printf("FAIL %s: passed, where this server was expected to refuse it (%s). The difference is gone: run this as an ordinary leg", label, expected.Reason)
		return false
	case !strings.Contains(err.Error(), expected.Error):
		log.Printf("FAIL %s: %v, where a failure naming %q was expected (%s)", label, err, expected.Error, expected.Reason)
		return false
	}
	log.Printf("XFAIL %s: %s [%v]", label, expected.Reason, err)
	return true
}

// serveNotifications serves the CIBA ping leg's
// client_notification_endpoint over HTTPS, with a certificate from the
// run's test CA.
func serveNotifications(cfg notificationConfig, notifications chan<- client.BackchannelNotification) (func(), error) {
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	server := &http.Server{
		Handler:           notificationHandler(notifications),
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	}
	go func() {
		if err := server.ServeTLS(listener, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("notification endpoint: %v", err)
		}
	}()
	return func() { _ = server.Close() }, nil
}
