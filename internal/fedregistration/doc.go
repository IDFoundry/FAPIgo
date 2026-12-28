// Package fedregistration is OpenID Federation 1.0 §12.1 automatic
// client registration for an OpenID Provider: a Relying Party presenting
// its own Entity Identifier as client_id, with no registration step
// before it, is registered from the openid_relying_party metadata its
// Trust Chain resolves to.
//
// AutomaticClientRepository is the storage.ClientRepository that does
// it, in front of the statically registered clients, and
// AutomaticClientKeySource and AutomaticClientEncryptionKeySource
// resolve such a client's keys from the same registration. Package
// server builds all three from server.Config.AutomaticRegistration,
// which is how an embedder turns automatic registration on and where
// what it does is documented for them: this package is no part of the
// module's API. It builds on package federation, whose Resolver walks
// the Trust Chain, and reaches the two parts of it that aren't
// federation's API through internal/fedaccess.
//
// Its errors keep the "federation:" prefix they had when this code was
// part of package federation: they are about a Relying Party's
// federation metadata, and an operator reads them in
// OnResolutionFailure and in logs.
package fedregistration
