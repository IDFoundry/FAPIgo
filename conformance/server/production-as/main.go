// Command production-as is an authorization server under
// server.AssuranceProduction, for the OIDF conformance suite: what the
// suite's other legs run against, cmd/conformance-as, runs under
// development assurance on in-memory stores, so none of them shows that a
// server production assurance accepts still passes.
//
// It is built as docs/PRODUCTION_CHECKLIST.md has a deployment built:
// every store is sqlstore's, on PostgreSQL, sealed; its keys are loaded,
// not generated; and it is horizontally scaled. The conformance run puts
// two instances behind a load balancer that sends each connection to the
// next one, so the requests of one sign-in land on different instances
// (../docker-compose.yml, load-balancer.conf).
//
// What it leaves out is what makes it a test server. It has one user,
// whose PIN its own sign-in form fills in, and it reads its keys from
// a file, where a deployment keeps them in an HSM, a KMS or a secrets
// manager.
//
// It uses FAPIgo's public API only, as any deployment does.
package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // the PostgreSQL driver, registered as "pgx"

	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/sqlstore"
)

func main() {
	configPath := flag.String("config", "", "path to the JSON settings file: issuer and clients (required)")
	secretsPath := flag.String("secrets", "", "path to the JSON secrets file every instance shares (required)")
	listen := flag.String("listen", ":8443", "address to serve TLS on")
	certPath := flag.String("cert", "", "TLS certificate file (required)")
	keyPath := flag.String("key", "", "TLS key file (required)")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log, *configPath, *secretsPath, *listen, *certPath, *keyPath); err != nil {
		log.Error("production-as stopped", "error", err)
		os.Exit(1)
	}
}

// run serves until the listener fails. The database is DATABASE_URL's.
func run(log *slog.Logger, configPath, secretsPath, listen, certPath, keyPath string) error {
	var cfg settings
	if err := readJSON(configPath, &cfg); err != nil {
		return err
	}
	var held secrets
	if err := readJSON(secretsPath, &held); err != nil {
		return err
	}
	sqlDB, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		return fmt.Errorf("open the database: %w", err)
	}
	ctx := context.Background()
	stores, err := openStores(ctx, sqlDB, sqlstore.Postgres, held)
	if err != nil {
		return err
	}
	handler, err := newInstance(ctx, instanceConfig{
		settings: cfg, secrets: held, stores: stores, log: log,
		deployment: server.DeploymentHorizontallyScaled,
	})
	if err != nil {
		return err
	}
	go stores.sweep(ctx, log)

	srv := &http.Server{
		Addr:              listen,
		Handler:           handler,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: server.FAPIRWTLSCipherSuites()},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
	}
	log.Info("production-as listening", "address", listen, "issuer", cfg.Issuer)
	return srv.ListenAndServeTLS(certPath, keyPath)
}

// readJSON decodes the file at path into v, refusing a member v doesn't
// have.
func readJSON(path string, v any) error {
	if path == "" {
		return errors.New("-config and -secrets are required")
	}
	f, err := os.Open(path) // #nosec G304 -- a path from this command's own flags
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
