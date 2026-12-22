package server_test

import (
	"context"
	"testing"

	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// TestImplementationErrorsNameTheField: this package's AccessTokenIssuer
// and ClientCertificateRevocation implementations name the field an
// application calling or building one directly left out.
func TestImplementationErrorsNameTheField(t *testing.T) {
	_, _, err := server.OpaqueAccessTokens{Store: memstore.NewAccessTokenStore()}.IssueAccessToken(context.Background(), server.AccessTokenParams{})
	if want := "server: AccessTokenParams.Issuer is required"; err == nil || err.Error() != want {
		t.Errorf("OpaqueAccessTokens.IssueAccessToken = %v, want %q", err, want)
	}
	err = server.ClientCertificateCRLs{}.CheckRevocation(context.Background(), server.ClientCertificateRevocationCheck{})
	if want := "server: ClientCertificateCRLs.Lists is required"; err == nil || err.Error() != want {
		t.Errorf("ClientCertificateCRLs.CheckRevocation = %v, want %q", err, want)
	}
}
