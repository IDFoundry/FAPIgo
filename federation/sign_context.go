package federation

import (
	"context"
	"crypto"
	"io"

	"go.idfoundry.dev/fapigo/keys"
)

// signerUnder is an issuer's signer as the crypto.Signer the statement
// builders take, signing under one issuing call's context.
// crypto.Signer.Sign has no context parameter, so sign carries it.
type signerUnder struct {
	public crypto.PublicKey
	sign   func(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error)
}

// underContext returns handle as a crypto.Signer that signs under ctx:
// through the held signer's SignContext when it is a keys.ContextSigner,
// and through its Sign otherwise.
func underContext(ctx context.Context, handle keys.SignerHandle) crypto.Signer {
	return signerUnder{
		public: handle.Public(),
		sign: func(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
			return handle.SignContext(ctx, random, digest, opts)
		},
	}
}

func (s signerUnder) Public() crypto.PublicKey { return s.public }

func (s signerUnder) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.sign(random, digest, opts)
}
