package federation

import (
	fapi "go.idfoundry.dev/fapigo"
)

// EntityRequirements is what
// server.AutomaticRegistrationConfig.EntityRequirements holds one
// automatically registered Relying Party to: for each purpose, the algorithms it may be
// registered with. A non-empty set narrows that purpose's choice to its
// members, and the Relying Party's metadata can't widen it: one that
// advertises nothing the set allows fails to register rather than being
// given another algorithm. An empty set leaves the choice to the Relying
// Party's metadata, the metadata policy and the OP's own algorithms.
type EntityRequirements struct {
	// ClientAssertion bounds the algorithms the Relying Party may sign
	// its private_key_jwt client assertions with.
	ClientAssertion []fapi.SignatureAlgorithm

	// RequestObject bounds the algorithm its request objects are
	// accepted under.
	RequestObject []fapi.SignatureAlgorithm

	// IDToken bounds the algorithm its ID tokens are signed with.
	IDToken []fapi.SignatureAlgorithm

	// JARM bounds the algorithm its authorization responses are signed
	// with.
	JARM []fapi.SignatureAlgorithm

	// UserInfo bounds the algorithm its signed UserInfo responses are
	// signed with.
	UserInfo []fapi.SignatureAlgorithm
}

// RegisteredAlgorithms is what
// server.AutomaticRegistrationConfig.OnRegistered is told about a
// Relying Party the OpenID Provider has just registered: for each
// purpose, the algorithms its resolved metadata names and those it was
// registered with.
type RegisteredAlgorithms struct {
	// EntityID is the Relying Party's Entity Identifier, which is also
	// its client_id.
	EntityID string

	ClientAssertion AlgorithmChoice
	RequestObject   AlgorithmChoice
	IDToken         AlgorithmChoice
	JARM            AlgorithmChoice
	UserInfo        AlgorithmChoice
}

// AlgorithmChoice is one purpose's algorithms in an automatic
// registration. Declared and Supported are the Relying Party's own
// metadata, after every superior's metadata policy: they can name
// algorithms this package doesn't implement, and are its text, not
// this package's.
type AlgorithmChoice struct {
	// Declared is the Relying Party's single-valued parameter, such as
	// id_token_signed_response_alg, or "" when its metadata has none.
	Declared string

	// Supported is its OpenID Connect RP Metadata Choices 1.0 list, such
	// as id_token_signing_alg_values_supported, or nil when its metadata
	// has none.
	Supported []string

	// Registered is what the client was registered with: one algorithm,
	// or for client assertions every algorithm it may sign with. It is
	// empty when the client isn't registered for the purpose.
	Registered []fapi.SignatureAlgorithm
}
