package server

import (
	"crypto/rand"
	"reflect"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// TestDPoPProofChecksWireEachSetting builds each dpopProofCheck from
// distinct, non-default settings and compares it with the check those
// settings should give, so a setting left out or wired from another
// input fails. The expected check must set every field, so a field added
// to dpopProofCheck fails here until the test, and both builders, set it.
func TestDPoPProofChecksWireEachSetting(t *testing.T) {
	replay, nonces := memstore.NewReplayStore(), memstore.NewNonceStore()
	algorithms := AlgorithmSet{fapi.EdDSA}
	const (
		proofAge      = 2 * time.Minute
		skew          = 17 * time.Second
		nonceLifetime = 3 * time.Minute
		rsaFloor      = 3072
	)
	want := func(noAliasCause string) *dpopProofCheck {
		return &dpopProofCheck{
			algorithms:        algorithms,
			minRSAModulusBits: rsaFloor,
			maxProofAge:       proofAge,
			maxClockSkew:      skew,
			replay:            replay,
			clock:             SystemClock{},
			nonces:            &dpopNonces{store: nonces, random: rand.Reader, lifetime: nonceLifetime},
			noAliasCause:      noAliasCause,
		}
	}
	v := reflect.ValueOf(*want("cause"))
	for i := range v.NumField() {
		if v.Field(i).IsZero() {
			t.Fatalf("the expected check leaves dpopProofCheck.%s unset", v.Type().Field(i).Name)
		}
	}
	for name, tc := range map[string]struct{ got, want *dpopProofCheck }{
		"server": {serverDPoPProofCheck(Config{
			Algorithms: AlgorithmPolicy{DPoPProof: algorithms},
			Limits:     Limits{MaxDPoPProofAge: proofAge, MaxClockSkew: skew, DPoPNonceLifetime: nonceLifetime, MinRSAModulusBits: rsaFloor},
		}, Dependencies{Replay: replay, Nonces: nonces, Clock: SystemClock{}, Random: rand.Reader}), want("Config.MTLSEndpoints configures no alias")},
		"standalone": {tokenRequestDPoPProofCheck(TokenRequestDPoPConfig{
			Limits:              TokenRequestDPoPLimits{MaxDPoPProofAge: proofAge, MaxClockSkew: skew, DPoPNonceLifetime: nonceLifetime, MinRSAModulusBits: rsaFloor},
			DPoPProofAlgorithms: algorithms,
		}, TokenRequestDPoPDependencies{Replay: replay, Nonces: nonces, Clock: SystemClock{}, Random: rand.Reader}), want("a TokenRequestDPoPVerifier has no mTLS alias")},
	} {
		if !reflect.DeepEqual(tc.got, tc.want) {
			t.Errorf("%s: dpopProofCheck = %+v, want %+v", name, *tc.got, *tc.want)
		}
	}
}
