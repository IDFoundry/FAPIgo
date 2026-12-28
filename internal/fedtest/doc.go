// Package fedtest is test support for the packages around package
// federation (server, client, automatic registration, the conformance
// binaries), whose tests need OpenID Federation JWTs: ones a real entity
// would publish, ones no conformant entity would, and a look at what the
// code under test published.
//
// It holds no second implementation of federation's statement logic. A
// valid Entity Statement or Trust Mark comes from federation's own
// issuers, as an embedder's would: Issue and IssueTrustMark. Everything
// else treats a JWT as a signed JSON object and goes through
// internal/jose alone, so what a test reads back isn't judged by the code
// that wrote it: Sign for a JWT no issuer would build, and Read, Verified
// and VerifiedStatement to read one.
package fedtest
