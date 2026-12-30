# Changelog

## [1.0.0](https://gitlab.com/idfoundry/fapigo/-/compare/v0.106.0...v1.0.0) (2026-12-30)

No changes since v0.106.0: the same code, released as 1.0.0.

FAPIgo is stable from this release. [COMPATIBILITY.md](https://gitlab.com/idfoundry/fapigo/-/blob/v1.0.0/COMPATIBILITY.md) says what every v1 release keeps: the Go API, what is sent and what is stored. `sqlstore` has versions of its own and is still v0.

## [0.106.0](https://gitlab.com/idfoundry/fapigo/-/compare/v0.105.0...v0.106.0) (2026-12-30)


### ⚠ BREAKING CHANGES

* **server:** Server.RevokeListedGrant acts only on the grant its ID names. It no longer revokes the refresh tokens or removes the registry entries of the subject's other grants revoked another way (RevokeGrant, RevokeToken or a reused authorization code), and no longer reports their read or cleanup failures; RevokeSubjectGrants still does both. A storage.GrantRegistry of your own must answer a ListGrants with Key set with the whole entry, its Record included, not the key alone. UPGRADING.md has the steps


### Bug Fixes

* **fapitest:** send no-store on the test server's UserInfo responses ([933474e](https://gitlab.com/idfoundry/fapigo/-/commit/933474e47157e20c87390b09637ce601668c0b81))
* **server:** scope listed-grant withdrawal to the selected entry ([ae5aeb7](https://gitlab.com/idfoundry/fapigo/-/commit/ae5aeb7fdf9f1ba4b0e6b97bcd12b5e2c2c102b6))
* **server:** ask the grant registry only for an ID of a key's form ([09e3f6e](https://gitlab.com/idfoundry/fapigo/-/commit/09e3f6ec0801cec9a71a514e8af973be4f4eb07d))
* **storage:** require the whole entry from a grant listing by key ([4aa0a44](https://gitlab.com/idfoundry/fapigo/-/commit/4aa0a449ac181ee9f6aaac6e1c7dd57a3b2b88bc))

## [0.105.0](https://gitlab.com/idfoundry/fapigo/-/compare/v0.104.1...v0.105.0) (2026-12-29)


### Features

* **server:** accept Ed25519 in the recommended algorithm set ([c2325b2](https://gitlab.com/idfoundry/fapigo/-/commit/c2325b2aa3f48838b2230fc42887ea429d3101d9))
* accept Ed25519 where a DPoP proof or federation algorithm list is left empty ([4af21ae](https://gitlab.com/idfoundry/fapigo/-/commit/4af21ae7c783a99e6c597a80513b30398d6bb3f6))


### Bug Fixes

* **server:** a scope ignored whole no longer refuses a request with authorization details ([0688a68](https://gitlab.com/idfoundry/fapigo/-/commit/0688a68670a07cd6cb6c2b70b95f34452680406c))

## [0.104.1](https://gitlab.com/idfoundry/fapigo/-/compare/v0.104.0...v0.104.1) (2026-12-28)


### Bug Fixes

* **keys:** refuse another algorithm in the ephemeral key manager ([fe4f221](https://gitlab.com/idfoundry/fapigo/-/commit/fe4f2218ed83175a17878f334f95ea201387da87))

## [0.104.0](https://gitlab.com/idfoundry/fapigo/-/compare/v0.103.0...v0.104.0) (2026-12-28)


### ⚠ BREAKING CHANGES

* **federation:** federation no longer exports AutomaticClientRepository, AutomaticClientKeySource, AutomaticClientEncryptionKeySource, their constructors, AutomaticRegistrationConfig, AutomaticRegistrationDependencies, DefaultFailureCacheAge, DefaultMaxConcurrentResolutions or ErrTooManyResolutions. Configure automatic registration through server.Config.AutomaticRegistration, which is unchanged
* **federation:** the federation issuers' dependencies (SelfIssueDependencies, SubordinateIssueDependencies, TrustMarkIssueDependencies, ResolveIssueDependencies, HistoricalKeysIssueDependencies) take Keys, a keys.KeyManager holding the entity's keys.FederationEntitySigning key, in place of Signer, Algorithm, KeyID and JWKS, and each issuer's config takes the Algorithm. Build the manager with keys.NewKeyManagerFromSigners from the signer passed before; UPGRADING.md has the steps
* **fapihttp:** fapihttp.Client, Config, New, NewClient and RecommendedConfig are removed; use Fetcher, FetcherConfig, NewFetcher, NewHTTPClient and RecommendedFetcherConfig, which they were aliases of. sqlstore v0.18.0 names fapihttp.Client, so take sqlstore v0.19.0 with this release
* storage's 15 Test...Contract functions, keys.TestClientKeySourceContract and pairwise.TestDeriverContract are removed; call the functions of the same names in storage/storagetest, keys/keystest and pairwise/pairwisetest
* **extension:** extension.RARSet is removed; call extension.RAREncode, which takes the same parameters and returns the same detail object
* **storage:** storage.Capabilities.SerializableRedemption and EncryptedAtRest, BackchannelAuthenticationAlreadyRedeemedError.IssuedAccessTokenKey and IssuedRefreshTokenHash, and RegisteredClient.ClientAuthMethod, ClientAssertionAlgorithm and ExpectedCertificateThumbprint are removed. Delete the two capabilities from a store's declaration, and call AllowsClientAuthMethod, AllowsClientAssertionAlgorithm and ExpectedCertificateThumbprints. sqlstore v0.18.0 sets the two capabilities, so take sqlstore v0.19.0 with this release


### Features

* **federation:** move automatic client registration out of the public API ([a1c5e55](https://gitlab.com/idfoundry/fapigo/-/commit/a1c5e550d8ba981f13f42150ea8d5c51db116acf))
* **federation:** sign the issuers' statements with a keys.KeyManager ([8d7259f](https://gitlab.com/idfoundry/fapigo/-/commit/8d7259fff2f7c7c24f493dbcf7b05a10642db775))
* **federation:** publish the keys of further algorithms beside the signing one ([7cbb06d](https://gitlab.com/idfoundry/fapigo/-/commit/7cbb06d953bad551a5fbc2847a5530c9f76c837b))
* **fapihttp:** remove the fetcher's and the HTTP client's earlier names ([fd82efd](https://gitlab.com/idfoundry/fapigo/-/commit/fd82efdcae91578b2f5a1f3a8f6888d540daa7b6))
* remove the contract suites from storage, keys and pairwise ([777265d](https://gitlab.com/idfoundry/fapigo/-/commit/777265dcb6ed83e311fe73e799e003234eefe877))
* **extension:** remove RARSet ([b700a08](https://gitlab.com/idfoundry/fapigo/-/commit/b700a0832d35ca7bfd44e3a061ca3b8a30ddd4e5))
* **storage:** remove seven exports nothing read ([57f3708](https://gitlab.com/idfoundry/fapigo/-/commit/57f3708e08a937b10e9d8ab1f94f5689f2224036))

## [0.103.0](https://gitlab.com/idfoundry/fapigo/-/compare/v0.102.0...v0.103.0) (2026-12-28)


### ⚠ BREAKING CHANGES

* **federation:** SelfIssuer.EntityConfiguration, SubordinateIssuer.SubordinateStatement, TrustMarkIssuer.TrustMark, Delegation and StatusResponse, ResolveIssuer.Response and HistoricalKeysIssuer.Response take a context first; EntityConfiguration takes federation.EntityConfigurationParams on SelfIssuer, server.Server and client.Client; ResolveIssuer.Response takes federation.ResolveResponseParams
* **federation:** SubjectFromFetchRequest is SubordinateStatementRequestFromHTTP, SubordinateListingFiltersFromRequest is SubordinateListingFiltersFromHTTP, TrustMarkFromStatusRequest is TrustMarkStatusRequestFromHTTP, TrustMarkListingFilters is TrustMarkListingRequestFromHTTP and ResolveRequestFromHTTP is ResolveEndpointRequestFromHTTP; these and TrustMarkRequestFromHTTP return a request struct in place of loose values, and Resolver.FetchHistoricalKeys takes a federation.HistoricalKeysRequest
* **federation:** federation.NewAutomaticClientRepository takes its config first and its client repository, resolver, fetcher and clock in a federation.AutomaticRegistrationDependencies
* **federation:** the fields of federation.ResolvedEntity are methods of the same names, and one can no longer be built outside the package
* the enums of fapi and storage, and resource.SubjectKind, are written by name where encoding/json and log/slog wrote their numbers, so an audit event's algorithms, a resource.AuthorizationContext's SubjectKind and a storage record written as JSON hold names
* keys.KeySourceAssurance's method is KeySourceCapabilities, not Capabilities, and resource.AccessTokenResolverAssurance's is ResolverAssurance, not AccessTokenAssurance; a key source or resolver of your own that still has the old method is refused at startup under production assurance
* **server:** RARPolicy.Authorize takes a server.RARPolicyRequest, and an error it returns is answered server_error unless it is or wraps server.ErrAuthorizationDetailsNotAllowed
* **server:** IdentityClaimsSource.ResolveIdentityClaims takes a server.IdentityClaimsRequest in place of the subject and the claim names
* **server:** server.RevocationSink is removed and Dependencies.Revocation is a storage.RevocationStore, which has the same methods; name that type where RevocationSink was named
* **server:** Server.CheckClientRegistration takes a context as its first argument
* **server:** Server.SignUserInfoResponse returns error, not *server.Error; read its code and status with errors.As
* **server:** Server.IssueRefreshToken and server.IssueRefreshTokenRequest are removed; set IssueAccessTokenRequest.IssueRefreshToken and take the refresh token from the TokenResult IssueAccessToken returns. A request refused before any token is issued records an issue_access_token failure only
* **server:** Server.BuildAuthorizationErrorRedirect is removed; render the LocalErrorResponse BeginAuthorization returns as a page
* **server:** server.RedirectResponse is removed; delete its case from the switch on BeginAuthorization's result
* identifiers spelled Userinfo in server and federation are spelled UserInfo, and the Nonce method of server.Error and resource.Error is NextDPoPNonce; see UPGRADING.md for the list
* **server:** Server.BeginBackchannelAuthentication returns (BackchannelInteractionRequired, error), with a refused request as a *server.Error; server.BackchannelAuthenticationAction and server.BackchannelAuthenticationLocalError are removed
* **server:** ListedGrant.ID is a server.ListedGrantID and Server.RevokeListedGrant takes one; convert a value read back from a page with server.ListedGrantID(...)
* **server:** Server.ClientSubject takes a server.SubjectID, not an AuthenticatedSubject; pass the subject's ID()
* **server:** server.AttestedClient is renamed server.AuthenticatedClient
* **client:** client.Error.Code returns ErrorServerResponse for a server's error response, ErrorTransport for a request that got no answer and ErrorInvalidSession for an unusable callback session, where it returned ErrorInvalidResponse, ErrorInternal and ErrorInvalidRequest; see UPGRADING.md for each outcome
* **client:** PublicClientConfig's TokenEndpoint, RevocationEndpoint and DPoPAlgorithm are Endpoints.Token, Endpoints.Revocation and Algorithms.DPoP, and ResourceClientConfig's DPoPAlgorithm is Algorithms.DPoP
* **client:** Client.ClientAttestationHeaders returns (http.Header, error) in place of the attestation and its PoP as two strings; copy the headers onto the request
* **extension:** extension.NewRARRegistry takes an extension.RARLimits in place of its two int limits
* **resource:** resource.AuthorizationContext.ClientID and resource.ResolvedAccessToken.ClientID are fapi.ClientID, not string
* **fapitest:** fapitest.AutoApprove is no longer exported; nothing exported used it
* **keys:** keys.StaticAttesterKeys is no longer a map; build one with keys.NewStaticAttesterKeys, which validates and copies the keys server.New used to check
* **storage:** storage.GrantStore has RecordIssuedTokens(ctx, storage.IssuedTokens) in place of RecordIssuedAccessToken and RecordIssuedRefreshToken, and storage.IssuedTokensRecorder is removed. RevokeRefreshToken takes a storage.RefreshTokenRevocation, LookupBackchannelAuthentication a storage.LookupBackchannelAuthentication, PairwiseSubjectStore.Lookup a storage.PairwiseSubjectLookup and PairwiseSubjectEraser.ForgetSubject a storage.PairwiseSubjectErasure. A store of your own changes these signatures; sqlstore v0.18.0 implements them


### Features

* **keys:** sign under the caller's context with a ContextSigner ([231cc15](https://gitlab.com/idfoundry/fapigo/-/commit/231cc152ef08c31f2a3c84a1fce5fc3f36bbae8c))
* **federation:** pass a context to the issuers ([7730180](https://gitlab.com/idfoundry/fapigo/-/commit/7730180c664749c5bac301cff272729f388c99bf))
* **federation:** read each endpoint's request into its own type ([ddf6820](https://gitlab.com/idfoundry/fapigo/-/commit/ddf68207711b032ac04d5bc915c0107741cf7358))
* **federation:** take automatic registration's collaborators in a struct ([3083184](https://gitlab.com/idfoundry/fapigo/-/commit/30831843d5a8a4fa2b5b1b35c890f550df6ba97d))
* **federation:** make ResolvedEntity opaque ([392aab5](https://gitlab.com/idfoundry/fapigo/-/commit/392aab5ad9a0fc7044ce15fa0ea65fbc5bc0a85b))
* write every enum by name ([fa9286b](https://gitlab.com/idfoundry/fapigo/-/commit/fa9286bf24a3f58134a9bb7a33b43b42b191f242))
* give each assurance declaration a method of its own name ([e2801dc](https://gitlab.com/idfoundry/fapigo/-/commit/e2801dce4d0545ea72d7fb77dfeab6ed8b942c66))
* **server:** give a RARPolicy its request, and a way to refuse ([e580d60](https://gitlab.com/idfoundry/fapigo/-/commit/e580d600877bac8d159ca9d9106d76a67cefdd5e))
* **server:** give an IdentityClaimsSource its request ([88dada0](https://gitlab.com/idfoundry/fapigo/-/commit/88dada01515237e362d78d1e2d3794d52bac2ec4))
* **server:** take a storage.RevocationStore as Dependencies.Revocation ([1d693c8](https://gitlab.com/idfoundry/fapigo/-/commit/1d693c8d73fa896265ed9b094aab16999bfa0d10))
* **server:** pass a context to CheckClientRegistration ([ff261ce](https://gitlab.com/idfoundry/fapigo/-/commit/ff261ce72c7e5d481f9b71a6bf3dab6455ae204c))
* **server:** issue an embedder grant's refresh token with its access token ([dc8af83](https://gitlab.com/idfoundry/fapigo/-/commit/dc8af83050f8c41d22c82f1771dcf08c5e1275b4))
* **server:** take the conformance suite's error redirect out of the API ([4f69de2](https://gitlab.com/idfoundry/fapigo/-/commit/4f69de2ba05fd56d46706ca61a626a84bb07eb6e))
* **server:** remove RedirectResponse ([6aa945e](https://gitlab.com/idfoundry/fapigo/-/commit/6aa945ebf6e6bd1411213277d6a93d4335ea42f3))
* spell UserInfo and NextDPoPNonce one way ([230d92b](https://gitlab.com/idfoundry/fapigo/-/commit/230d92b6adba07411510b10cc4ec7be91283230c))
* **server:** return a refused backchannel authentication request as an error ([909bda7](https://gitlab.com/idfoundry/fapigo/-/commit/909bda7b718edd68705fd984da62cb376d6ebfbf))
* **server:** give a listed grant's ID a type of its own ([32968aa](https://gitlab.com/idfoundry/fapigo/-/commit/32968aadf2b1608dea23421bb9f332426ee39a79))
* **server:** take a SubjectID in ClientSubject ([b089146](https://gitlab.com/idfoundry/fapigo/-/commit/b08914635e822ffcdff0771dac268cf2db0e0673))
* **serverconformance:** offer the conformance suite's error redirect to other harnesses ([f62c59b](https://gitlab.com/idfoundry/fapigo/-/commit/f62c59b2dddb2629f8d9285df0fe1f986271c94d))
* **server:** name the client an embedder's grant is issued to AuthenticatedClient ([efd0f90](https://gitlab.com/idfoundry/fapigo/-/commit/efd0f9075a90f8d43e97ab1a813f129ba0d27609))
* **client:** tell a server's error, a transport failure and a spent session apart ([c4f6c5b](https://gitlab.com/idfoundry/fapigo/-/commit/c4f6c5bd36eaf8da518e50aa10c228cf916585a0))
* **client:** name the public and resource clients' config fields as Config does ([41da848](https://gitlab.com/idfoundry/fapigo/-/commit/41da8484fddf365811a112ac71222813ba0c4259))
* **client:** return the client attestation headers as an http.Header ([1b962c0](https://gitlab.com/idfoundry/fapigo/-/commit/1b962c016e3391aaafeb8764f7566c68af89d570))
* **fapihttp:** name the fetcher and the HTTP client for what they are ([23655b9](https://gitlab.com/idfoundry/fapigo/-/commit/23655b92d04e2598e9b4cb6a92010857adad988f))
* put the contract test suites in packages of their own ([affc0c9](https://gitlab.com/idfoundry/fapigo/-/commit/affc0c97333da6fc62d552686d366be5e38acf1e))
* **extension:** name RAREncode for what it does ([74634fe](https://gitlab.com/idfoundry/fapigo/-/commit/74634fec272213cb4615062ab9399ca7f143ad96))
* **extension:** take NewRARRegistry's limits as a struct ([8c6ccf8](https://gitlab.com/idfoundry/fapigo/-/commit/8c6ccf8acac7b7909d049448821b1aafba2dc18a))
* **resource:** type a resource server's client IDs as fapi.ClientID ([c663ea1](https://gitlab.com/idfoundry/fapigo/-/commit/c663ea151b72eab88db26eb7df755e60a1a4d089))
* **fapitest:** unexport AutoApprove ([b55f15a](https://gitlab.com/idfoundry/fapigo/-/commit/b55f15a04cc87bc93c33092c13bf7a6aef5662a7))
* **keys:** build StaticAttesterKeys with a validating constructor ([7b0858f](https://gitlab.com/idfoundry/fapigo/-/commit/7b0858f84188195eb71450fd2f53430f5fdd1a88))
* **storage:** record a code's tokens in one call and take structs in four methods ([e25dfbf](https://gitlab.com/idfoundry/fapigo/-/commit/e25dfbf23820e5b82a31a74eebeeda11aa06dda7))


### Bug Fixes

* **server:** return an error from SignUserInfoResponse ([3cbeacf](https://gitlab.com/idfoundry/fapigo/-/commit/3cbeacf417b5f0441cb3e5369d610b70f794c63a))
* **client:** make a zero InMemoryDPoPNonceCache usable ([c879370](https://gitlab.com/idfoundry/fapigo/-/commit/c8793703f7f0ef1b5098e71eab7eadeebc3f35ac))
* **fapitest:** answer the request when a handler fails ([eda468c](https://gitlab.com/idfoundry/fapigo/-/commit/eda468c5f99654839ccd497e94f1d92a148e95a0))

## [0.102.0](https://gitlab.com/idfoundry/fapigo/-/compare/v0.101.0...v0.102.0) (2026-12-27)


### ⚠ BREAKING CHANGES

* resource and keys constructors refuse an issuer with a query, as server.New and client.New do
* **server:** Server.SignUserInfoResponse takes the client's ID in place of the client, and serverresource.SignUserInfoResponse no longer takes a client repository
* **server:** an AuditEvent's Type and Outcome are names, not numbers, in JSON, in log/slog output and with %v


### Features

* **server:** look up the client of a signed UserInfo response ([2fdb524](https://gitlab.com/idfoundry/fapigo/-/commit/2fdb524fe87a6fdbd6467ec854abfe061f35fb5b))
* **server:** write audit events' types and outcomes by name ([fe4ad35](https://gitlab.com/idfoundry/fapigo/-/commit/fe4ad3554c5f4c7ed2faadc6306d6daab1027ff1))


### Bug Fixes

* **server:** name Config.Subjects.Prefix in two errors ([816827b](https://gitlab.com/idfoundry/fapigo/-/commit/816827bf20d946d981ab1c1bf55647c08ab48df7))
* **fapitest:** answer UserInfo with the sub the client was given ([1a0dd5a](https://gitlab.com/idfoundry/fapigo/-/commit/1a0dd5a47307be83a149b14258387058dd65516c))
* refuse an issuer with a query in resource servers and key sources ([7509289](https://gitlab.com/idfoundry/fapigo/-/commit/7509289629b1e04a309cb1c98cc7262b8f7770ec))

## [0.101.0](https://gitlab.com/idfoundry/fapigo/-/compare/v0.100.0...v0.101.0) (2026-12-27)


### ⚠ BREAKING CHANGES

* **server:** a client registered with Go's Certificate.Subject.String(), where that differs from the subject as encoded, is refused with invalid_client, and NewRegisteredClient refuses an ExpectedSubjectDN that isn't in RFC 4514's form
* **server:** the fields of server.TokenBinding and server.AttestedClient are methods of the same names, and IssueRefreshToken refuses a TokenBinding that VerifyTokenRequestBinding didn't return for the same client
* **server:** a backchannel authentication request with a requested_expiry that isn't a positive whole number is answered with invalid_request
* **keys:** NewJWKSIssuerKeySource takes the issuer before the JWKS URI, WithIssuer is removed, and DiscoveredMetadata.IssuerKeySource fails on metadata that names no issuer
* RevocationSink requires IsRevoked, resource servers before v0.85.0 and checkers that look for a raw jti no longer see what this server revokes, and ResolvedAccessToken.Issuer is required
* **server:** server.FAPIRWTLSCipherSuites is a function
* **extension:** NewRARRegistry refuses a RARDefinition that sets ValidateGrant without ValidateNarrowing or NarrowsExactly
* **server:** under AssuranceProduction with NoRevocation, New refuses a Limits.AccessTokenLifetime over 15 minutes


### Features

* **server:** make TokenBinding and AttestedClient opaque ([2098a45](https://gitlab.com/idfoundry/fapigo/-/commit/2098a45fb0f387ca744928f6b94d29f0fa29191b))
* **keys:** require the issuer whose keys a JWKS source serves ([4897595](https://gitlab.com/idfoundry/fapigo/-/commit/489759508f47933ffb1ef0b08b9ec07f6d7696dd))
* require a readable revocation store, and revoke a token under one key ([4adabe5](https://gitlab.com/idfoundry/fapigo/-/commit/4adabe59b7d366299404ddc045b17efdd3662edc))
* **server:** return the FAPI-RW cipher suites from a function ([21c5d63](https://gitlab.com/idfoundry/fapigo/-/commit/21c5d63656a5ff991bdfded30cfee0fe4ae487d7))


### Bug Fixes

* **server:** hold a client certificate's RSA key to the RSA floor ([d389f81](https://gitlab.com/idfoundry/fapigo/-/commit/d389f8173a7ac6cd1075dc085e09104753afd671))
* **server:** keep a revoked access token's record past any resource server's skew ([c1ec2f3](https://gitlab.com/idfoundry/fapigo/-/commit/c1ec2f35a2b0383fca0e74d6e3e58f74757902c0))
* **server:** act on a user's other grants when one entry can't be read ([d166780](https://gitlab.com/idfoundry/fapigo/-/commit/d16678017e5957b8a6be37a7bd24836f83fc1d53))
* **server:** report unusable redirect URIs from CheckClientRegistration ([73694bc](https://gitlab.com/idfoundry/fapigo/-/commit/73694bcb76b4f2c75db2127c53e14a2cd7c86bb4))
* name the contract test when production assurance refuses a store ([3b97efa](https://gitlab.com/idfoundry/fapigo/-/commit/3b97efa37600859394806bbb0f1e830923ee6c54))
* **server:** compare a certificate subject by attribute, as RFC 4514 writes it ([d4eba9b](https://gitlab.com/idfoundry/fapigo/-/commit/d4eba9b54d84a60d46a7675b4a53d36ff6244880))
* **server:** refuse a requested_expiry that isn't a positive whole number ([44d34f3](https://gitlab.com/idfoundry/fapigo/-/commit/44d34f3e44c526e86f0c76d8275693d003fbedcc))
* **storage:** keep a CIBA request's auth_req_id out of logs ([91f58c6](https://gitlab.com/idfoundry/fapigo/-/commit/91f58c67c037744a00cec8ad21fdbdf5d0169454))
* **extension:** judge a client's narrowed authorization details by ValidateNarrowing alone ([4a0d5eb](https://gitlab.com/idfoundry/fapigo/-/commit/4a0d5ebfd4327061190655b3f6867f533ba134c5))
* **server:** hold access tokens that can't be revoked to 15 minutes in production ([bfc9857](https://gitlab.com/idfoundry/fapigo/-/commit/bfc9857e3ef2cb9004c9fe65cc722d813569c655))

## [0.100.0](https://gitlab.com/idfoundry/fapigo/-/compare/v0.99.1...v0.100.0) (2026-12-26)


### ⚠ BREAKING CHANGES

* **federation:** the Signer field of the five federation issuers' dependencies is a keys.SignerHandle; wrap each signer with keys.HoldSigner. See UPGRADING.md.
* **federation:** a federated Relying Party whose JWK Set holds no key for the encryption algorithm it names fails to register. See UPGRADING.md.


### Features

* **server:** name the user, the grant and the cause in audit events ([fb1d8cf](https://gitlab.com/idfoundry/fapigo/-/commit/fb1d8cff7155cfc4b1db00c0e40185785f98b1b6))


### Bug Fixes

* **server:** answer a store timeout as an outage in three more places ([f8d32d2](https://gitlab.com/idfoundry/fapigo/-/commit/f8d32d2badf075eb42e7e112c39fb78621dfd27c))
* **server:** don't list a grant whose refresh token wasn't stored ([955ed35](https://gitlab.com/idfoundry/fapigo/-/commit/955ed35c325f12a718911cbac0dfb1682f95358f))
* **server:** refuse a client's empty key instead of panicking ([f85e720](https://gitlab.com/idfoundry/fapigo/-/commit/f85e720503c4d2927c77e5734f3286d1c8edbc99))
* **server:** refuse a private-use redirect URI as an endpoint ([c9b1460](https://gitlab.com/idfoundry/fapigo/-/commit/c9b14605e52a62a2ff705077344ad8433429aff5))
* **server:** read token, PAR, CIBA and revocation requests from a POST only ([e785424](https://gitlab.com/idfoundry/fapigo/-/commit/e785424b3aaf1c28595f13b77272522e88f0f65e))
* **server:** refuse a resource indicator that isn't a URI ([85a1cb6](https://gitlab.com/idfoundry/fapigo/-/commit/85a1cb60729150546d0fe1d7e061c51328c0f7d1))
* **federation:** bound the Trust Mark Status Request's body ([4f48a02](https://gitlab.com/idfoundry/fapigo/-/commit/4f48a0208a51c85843097ec9710cb27ebe346e8b))
* **server:** refuse a request object whose nbf is the zero time ([0a1bdfd](https://gitlab.com/idfoundry/fapigo/-/commit/0a1bdfd7d564ae2860c8a6f930661381ebb896eb))
* **client:** refuse a request on a zero ResourceClient ([4c43c8a](https://gitlab.com/idfoundry/fapigo/-/commit/4c43c8aab82794c3cab5ec5b506012107f6df5e3))
* **federation:** take the issuers' signers as keys.SignerHandle ([084c6dd](https://gitlab.com/idfoundry/fapigo/-/commit/084c6dda67926457950d632424b7b9674033c4d3))
* **federation:** refuse a Relying Party with no key to encrypt to ([63264a6](https://gitlab.com/idfoundry/fapigo/-/commit/63264a6bf26cbe645307f8423d6aaac809da6349))

## [0.99.1](https://gitlab.com/idfoundry/fapigo/-/compare/v0.99.0...v0.99.1) (2026-12-24)


### Bug Fixes

* **fapitest:** pass the DPoP proof to the pushed authorization request ([b5c372f](https://gitlab.com/idfoundry/fapigo/-/commit/b5c372fcfe6c87e2fa600ba1a395e61640b637a6))
* **client:** publish the CIBA request key in PublicJWKS ([549d6cb](https://gitlab.com/idfoundry/fapigo/-/commit/549d6cbc609337f2b7653b6206a628ef4dd0a51b))

## [0.99.0](https://gitlab.com/idfoundry/fapigo/-/compare/v0.98.0...v0.99.0) (2026-12-23)


### Features

* **client:** present a stored access token without its server's client ([dad4079](https://gitlab.com/idfoundry/fapigo/-/commit/dad40797c3aa81da09e41128aab672a266ac7ceb))


### Bug Fixes

* **client:** refuse to present an empty access token ([37d5344](https://gitlab.com/idfoundry/fapigo/-/commit/37d534443decfce92b456d6870159dffae38cab4))

## [0.98.0](https://gitlab.com/idfoundry/fapigo/-/compare/v0.97.0...v0.98.0) (2026-12-22)


### ⚠ BREAKING CHANGES

* **client:** under AssuranceProduction, ResourceClient.Do refuses an https request URL on a loopback host, including a name under localhost that the resolver maps to a non-loopback address, which it sent before. See UPGRADING.md for the migration.
* **keys:** NewJWKSIssuerKeySource and DiscoveredMetadata.IssuerKeySource refuse a jwks URI on a loopback host when the fetcher is fapihttp.Client.HardenedForProduction, which they accepted before. See UPGRADING.md for the migration.
* **federation:** federation.NewResolver, and server.New with automatic registration, refuse a Trust Anchor whose EntityID isn't a valid Entity Identifier. See UPGRADING.md.
* **federation:** federation.NewResolver, and server.New with automatic registration, refuse a Trust Anchor whose EntityID is on a loopback host when the fetcher is HardenedForProduction. See UPGRADING.md.


### Features

* **client:** seal a PublicClient's token sets ([50d3412](https://gitlab.com/idfoundry/fapigo/-/commit/50d3412a44473dce06ff69c8f0149a9d239decc1))


### Bug Fixes

* name the caller's field in wrapped constructor errors ([d21cea5](https://gitlab.com/idfoundry/fapigo/-/commit/d21cea5a360ea41de35eae5705297a9cd326b80c))
* name fapihttp's config fields by Go path ([1dd89d8](https://gitlab.com/idfoundry/fapigo/-/commit/1dd89d85e3ff399ad085a21b9ea11f056237a165))
* name Config and Dependencies fields by Go path at runtime too ([1704803](https://gitlab.com/idfoundry/fapigo/-/commit/17048035044add6f137f431557cd8958cbe79c93))
* **server:** issue the next DPoP nonce before storing a pushed request ([2e122cb](https://gitlab.com/idfoundry/fapigo/-/commit/2e122cbef6e4fb466b34aab7fea7972875ad5537))
* **client:** refuse a loopback resource URL in production before sending ([ad65b7d](https://gitlab.com/idfoundry/fapigo/-/commit/ad65b7dddfb63fad92d5828825f84eacb7cbfab9))
* **keys:** refuse a loopback JWKS URI over a hardened fetcher ([841b0a0](https://gitlab.com/idfoundry/fapigo/-/commit/841b0a0f526f03b7c87f5bae56ef5d1bf8bfcb8e))
* **storage:** name NewRegisteredClient's fields by their Go path ([ffe1464](https://gitlab.com/idfoundry/fapigo/-/commit/ffe1464d62fbe788ae0473d8ad012e7316db5085))
* **federation:** name the metadata parameter behind a refused registration ([460d263](https://gitlab.com/idfoundry/fapigo/-/commit/460d2638528e13289c569599cffa6aac68786bcd))
* name each constructor argument in its errors as Go does ([8268fa4](https://gitlab.com/idfoundry/fapigo/-/commit/8268fa44f974bc429b6f77d35f07a7acdf79c105))
* **fapihttp:** treat localhost with a trailing dot as a loopback host ([be4487b](https://gitlab.com/idfoundry/fapigo/-/commit/be4487b91faeced5cbe9d5b44fe1b35666a604a3))
* **federation:** refuse a malformed Trust Anchor entity ID at construction ([f6366fb](https://gitlab.com/idfoundry/fapigo/-/commit/f6366fb51f6f7aed5ebf3f94acf10608ca1abdd8))
* **federation:** refuse a loopback Trust Anchor over a hardened fetcher ([43face4](https://gitlab.com/idfoundry/fapigo/-/commit/43face445125ac7ada7d661f89b1f34457430a6d))
* name what a method refuses in its errors as Go does ([f8c5f2f](https://gitlab.com/idfoundry/fapigo/-/commit/f8c5f2fb93cd0a13d8de05a5f55064962eb9d324))

## [0.97.0](https://gitlab.com/idfoundry/fapigo/-/compare/v0.96.0...v0.97.0) (2026-12-20)


### ⚠ BREAKING CHANGES

* **server:** a client whose registration no longer allows offline_access can no longer refresh a grant that included it, even with a narrowed scope. Keep offline_access registered for a client that must go on refreshing, and revoke grants to end their refresh tokens for good.
* **client:** NewPublicClient now refuses an issuer containing a query and a negative Limits.MaxClockSkew at any assurance level, and under AssuranceProduction a loopback http issuer, token endpoint or revocation endpoint and a MaxClockSkew outside 10 to 60 seconds.
* **server:** a client that authenticates with an expired or not yet valid TLS client certificate is now refused with invalid_client, including a self-signed certificate whose thumbprint is still registered. See UPGRADING.md for the migration.
* **server:** at a pairwise client, a user whose internal subject begins with the non-empty pairwise prefix can no longer complete an authorization or get an embedder-issued grant, and ClientSubject refuses that user there, all with server_error. Deployments whose internal subjects can begin with the prefix must choose a prefix they can't begin with. See UPGRADING.md for the migration.
* **federation:** a Trust Chain resolution, or an automatic registration, still running 30 seconds after it started now fails. Deployments whose federations legitimately take longer must raise MaxResolutionDuration, as UPGRADING.md describes.
* **federation:** a federated Relying Party asking for encrypted ID tokens or UserInfo responses with an algorithm outside the server's encryption sets, or with any algorithm while those sets are empty, now fails to register with invalid_client. Code that builds an AutomaticClientRepository itself has to pass the new sets. See UPGRADING.md for the migration.
* **federation:** ResolveViaEndpoint refuses a Resolve Response whose trust_chain is empty, null, or doesn't end with an Entity Statement issued by the requested Trust Anchor. UPGRADING.md describes the change.
* **server:** a ping client's client_notification_token with fewer than 22 characters before its '=' padding, or with more than two '=', is now refused with invalid_request. Tokens from FAPIgo's client and base64 encodings of 16 or more random bytes are unaffected. See UPGRADING.md for the migration.
* **federation:** a federated Relying Party declaring a token_endpoint_auth_signing_alg outside the server's Algorithms.ClientAssertion, or listing none of that set in token_endpoint_auth_signing_alg_values_supported, now fails to register with invalid_client instead of being registered and refused at every request. See UPGRADING.md.
* **server:** an AttestedClient whose Client was replaced with a wider registration of the same client now has its grant refused where that registration alone allowed it, with invalid_scope, invalid_target, invalid_authorization_details, or server_error for a binding of another sender constraint; a narrower replacement no longer narrows the grant. UPGRADING.md describes what to change.
* **server:** a pushed authorization or CIBA request carrying dpop_jkt from a client registered SenderConstrainMTLS is now refused with invalid_request, where it was accepted and its code or auth_req_id could never be redeemed. See UPGRADING.md for the migration.
* **client:** under AssuranceProduction, client.New, NewFromDiscovery and NewPublicClient refuse an https issuer or endpoint on a loopback host, which they accepted before. See UPGRADING.md for the migration.
* **sealedcookie:** a cookie sealed by sessioncookie or interactioncookie before this change no longer opens, so Read answers ErrNoSession or ErrNoInteraction for it: a flow in progress across the upgrade fails once and the user starts again. Nothing changes in code. See UPGRADING.md.
* **server:** a request_uri pushed, or an interaction begun, before the upgrade is unknown afterwards, so an authorization in progress at deploy fails once with a local error and the end user starts again from the client. No code changes are needed. UPGRADING.md has the details.
* a JWK repeating a member name is refused; so is a JWK Set repeating one outside its entries, and an entry repeating one is skipped, identical copies and case variants included. See UPGRADING.md for the migration.
* **federation:** a federated Relying Party declaring only the singular parameter of an RP Metadata Choices pair, or neither, under a superior's subset_of or one_of on the list parameter now fails to register with invalid_client when its singular value, or every default the server would give it, is outside that policy. One declaring neither may be given a different default than before. See UPGRADING.md.


### Features

* **federation:** encrypt to a federated relying party's own keys ([5900596](https://gitlab.com/idfoundry/fapigo/-/commit/5900596ba65d72dde27654757995bdf32eb8108c))
* **client:** let a public client present its tokens to a resource ([36a235e](https://gitlab.com/idfoundry/fapigo/-/commit/36a235ea5af018ddb8781ef4ca69199a1159adcd))
* **server:** export the grant ID claim name as GrantIDClaim ([4fe9014](https://gitlab.com/idfoundry/fapigo/-/commit/4fe901448379d87fcd1b43e3b6e7c029e5e53ba4))
* **fapitest:** run the harness under production assurance ([42605fe](https://gitlab.com/idfoundry/fapigo/-/commit/42605fe6e8512a893c14229dadbc0fff8f585705))
* **server:** add FAPICIBAAlgorithmSet for FAPI-CIBA's PS256 and ES256 ([cdd8159](https://gitlab.com/idfoundry/fapigo/-/commit/cdd8159c28c33587d2c737dc34449d0323ad1e1d))
* **server:** optionally require a client attestation's iat ([ef24f26](https://gitlab.com/idfoundry/fapigo/-/commit/ef24f26c0d5ba79f3d4dc8aa6fd4e18c59e6d526))


### Bug Fixes

* **server:** stop refreshes once a client loses offline_access ([a3e2881](https://gitlab.com/idfoundry/fapigo/-/commit/a3e288147d2f5e28accc5813e737ed0d1ae12066))
* **client:** apply New's issuer, URL and clock-skew checks to PublicClient ([7f57057](https://gitlab.com/idfoundry/fapigo/-/commit/7f570571973ac08867e0d1877d8fe81192e4ac18))
* **server:** refuse a client certificate outside its validity period ([e8f1118](https://gitlab.com/idfoundry/fapigo/-/commit/e8f11183f86a9ec23a32057ca988e79396b2a726))
* **server:** refuse pairwise subs for internal subjects with the prefix ([c2c8e33](https://gitlab.com/idfoundry/fapigo/-/commit/c2c8e33cdee89e4866711806150da54ff1fa2a54))
* **federation:** bound each Trust Chain resolution's total duration ([80629fe](https://gitlab.com/idfoundry/fapigo/-/commit/80629fe315d580c0922f28163d458a8302c4865e))
* **server:** refuse an unhonourable ID token encryption pair up front ([a89bfd9](https://gitlab.com/idfoundry/fapigo/-/commit/a89bfd91b584e2b5d67755a3c03e9bf990c45437))
* **federation:** refuse an encryption pair the OP doesn't offer ([d9a954c](https://gitlab.com/idfoundry/fapigo/-/commit/d9a954c2d285b46ac5ff9d8fcb44ddfb6edae307))
* **server:** revoke what a fail-closed audit failure refused ([ae2490f](https://gitlab.com/idfoundry/fapigo/-/commit/ae2490f2b1f3ad9bd5182ce5df5a2eabdc26eb23))
* **client:** retry an attestation challenge only under attestation auth ([330dc4c](https://gitlab.com/idfoundry/fapigo/-/commit/330dc4c2d87da1860baa11d6e5faeafd8806072b))
* **federation:** check the Trust Anchor a resolve response ends at ([f97ead5](https://gitlab.com/idfoundry/fapigo/-/commit/f97ead5a358c0257785297e766d7d741876e7a7c))
* **server:** answer an expired own opaque access token 200 at revocation ([a333dda](https://gitlab.com/idfoundry/fapigo/-/commit/a333dda4431ec39e5c128b2b18dd9ff4505ebf86))
* **client:** keep the DPoP nonce across unrelated errors ([b54a9fe](https://gitlab.com/idfoundry/fapigo/-/commit/b54a9fec2551a61ec2762e020aa7ef848d3dfeb3))
* **server:** count the notification token floor without its padding ([c079058](https://gitlab.com/idfoundry/fapigo/-/commit/c07905825ff0c70d5b9a8c4db24891874eb2e5cb))
* **federation:** refuse a client assertion algorithm the OP doesn't accept ([89c1128](https://gitlab.com/idfoundry/fapigo/-/commit/89c1128efd987ac684069c4aff40dfc3819844a5))
* **server:** check and issue embedder grants for the client as authenticated ([bddcf3c](https://gitlab.com/idfoundry/fapigo/-/commit/bddcf3cf645f4336715359c9604fcbde5290fcb5))
* **server:** never bind an mTLS client's code or auth_req_id to a DPoP key ([e870fea](https://gitlab.com/idfoundry/fapigo/-/commit/e870fea57d228ff9729e113947d99b42d5e9cfe4))
* refuse a DPoP proof without an iat as malformed ([7941f7f](https://gitlab.com/idfoundry/fapigo/-/commit/7941f7fcd1a25ab39aa1ddfae4a2e5818a561cc6))
* **jose:** parse a DPoP proof's jwk only once its alg is accepted ([fc31d3e](https://gitlab.com/idfoundry/fapigo/-/commit/fc31d3e6455c4b5a12e16e91264cc719d79652c9))
* **client:** refuse loopback https issuers and endpoints in production ([dd09cb5](https://gitlab.com/idfoundry/fapigo/-/commit/dd09cb5b2c899491e9fda2554f8812f20e3f7065))
* **sealedcookie:** bind the sealing package into a cookie's additional data ([ff7f9a7](https://gitlab.com/idfoundry/fapigo/-/commit/ff7f9a742d57bdefa574519a6fc5de344aa55910))
* **server:** bind request_uri and interaction digests to the issuer ([8921b9f](https://gitlab.com/idfoundry/fapigo/-/commit/8921b9f1a3a59640e646d595ecea29b23073339d))
* refuse a JWK or JWK Set that repeats a member name ([cb4cf95](https://gitlab.com/idfoundry/fapigo/-/commit/cb4cf95961d77edbac25b3fb358159c5ab8c9a79))
* **server:** describe a CA certificate outside its validity period ([4d59fbc](https://gitlab.com/idfoundry/fapigo/-/commit/4d59fbc91dbceff49286caf708843fbb4c3ca938))
* **server:** issue the next DPoP nonce before any token ([f9a7580](https://gitlab.com/idfoundry/fapigo/-/commit/f9a7580e9afb44d687cd9efb25af54ffa61fed07))
* **server:** check a DPoP proof's nonce before recording its jti ([60d4cf6](https://gitlab.com/idfoundry/fapigo/-/commit/60d4cf640659c5a4f8006ca9a9531ac80f79775d))
* challenge a malformed DPoP nonce without looking it up ([faeac77](https://gitlab.com/idfoundry/fapigo/-/commit/faeac77334f8b5faf3a36a7445a2d4a44df71664))
* **federation:** refuse a null trust_mark_issuers list or restricting constraint ([2aba1c6](https://gitlab.com/idfoundry/fapigo/-/commit/2aba1c601645a58dafb17a9bc3ca39bc2e06a0fe))
* **federation:** hold a singular parameter to the policy on its list ([ac92c8c](https://gitlab.com/idfoundry/fapigo/-/commit/ac92c8c4386e5e4e4abee8fab41dd69adb7d6084))
* name each constructor error's field by its Go path ([32845ad](https://gitlab.com/idfoundry/fapigo/-/commit/32845ad7179ae13fe4a0b6a418e0e6a11f5198b8))
* say how to satisfy each production refusal of a dependency ([17ee6e2](https://gitlab.com/idfoundry/fapigo/-/commit/17ee6e20c79d1185a22a16e6533609745e9e6392))

## [0.96.0](https://gitlab.com/idfoundry/fapigo/-/compare/v0.95.0...v0.96.0) (2026-12-18)


### Features

* **client:** redeem an OpenID4VCI pre-authorized code ([2217d77](https://gitlab.com/idfoundry/fapigo/-/commit/2217d773a7c77e766fbe06c1da98de4e260c5f9b))
* **client:** add a public client for anonymous pre-authorized code redemption ([05385c4](https://gitlab.com/idfoundry/fapigo/-/commit/05385c4110ef56fb0a88af6b46e1ea6e4f4dc227))


### Bug Fixes

* **client:** retry a DPoP nonce challenge and an attestation challenge once each ([068d1a3](https://gitlab.com/idfoundry/fapigo/-/commit/068d1a37cf3b009f789cf35e8f1161b956e37ea8))

## [0.95.0](https://gitlab.com/idfoundry/fapigo/-/compare/v0.94.0...v0.95.0) (2026-12-17)


### Features

* give OpenIDRelyingPartyMetadata a field for every parameter automatic registration reads, including the signing-algorithm lists ([e541b8f](https://gitlab.com/idfoundry/fapigo/-/commit/e541b8fb9af893208beb4443c345cd72a30305bd), [bb77165](https://gitlab.com/idfoundry/fapigo/-/commit/bb77165c63d43659e58a1c413c623fa3503fd9e7))

## [0.94.0](https://gitlab.com/idfoundry/fapigo/-/compare/v0.93.0...v0.94.0) (2026-12-13)


### Features

* accept ML-DSA-87 wherever ML-DSA-65 is accepted ([ab1451c](https://gitlab.com/idfoundry/fapigo/-/commit/ab1451c7b3f0d19e18aacffb95e678bd372c9f8f))
* **server:** add a standalone token request DPoP verifier ([cae2f0c](https://gitlab.com/idfoundry/fapigo/-/commit/cae2f0c0513a699274a74ff9798cf0fef19cc59a))
* **resource:** preserve verified challenges on invalid token errors ([7838618](https://gitlab.com/idfoundry/fapigo/-/commit/78386181e5162cf6582bc33269cdec3f4dc81778))

## [0.93.0](https://gitlab.com/idfoundry/fapigo/-/compare/v0.92.0...v0.93.0) (2026-12-10)


### ⚠ BREAKING CHANGES

* choose federated RPs' signing algorithms from their metadata


### Features

* add ES384 and ES512 behind an ExtensionAlgorithms opt-in ([8249231](https://gitlab.com/idfoundry/fapigo/-/commit/8249231960d9d1cc2efddc02f24ce52f08b0d5b5))
* choose federated RPs' signing algorithms from their metadata ([baab39a](https://gitlab.com/idfoundry/fapigo/-/commit/baab39aa6d866b2bbaa0d37ebd3f3f2db16d6a47))
* accept ML-DSA-65 client assertions and request objects ([8a087ec](https://gitlab.com/idfoundry/fapigo/-/commit/8a087ecfdf6e4b1f178365860b56fe198b17627d))
* sign ID tokens with ML-DSA-65 for clients registered for it, with at_hash computed with SHAKE256 as the OpenID Connect Token Hash Algorithm Implementer's Guide defines it ([57842c9](https://gitlab.com/idfoundry/fapigo/-/commit/57842c96e3c62e4093ccbcbb1af70b9111d7b64e), [dd73116](https://gitlab.com/idfoundry/fapigo/-/commit/dd73116255673ef2158766b1d8d4c147d677d44a))

## [0.92.0](https://gitlab.com/idfoundry/fapigo/-/compare/v0.91.0...v0.92.0) (2026-12-09)


### ⚠ BREAKING CHANGES

* require Go 1.27.5
* sign ID tokens, JARM and UserInfo per client


### Features

* add DPoP and federation algorithm allow-lists ([99226d2](https://gitlab.com/idfoundry/fapigo/-/commit/99226d25f7d0bde03d56bfe8d93af607dfae40c5))
* **keys:** hold a signer per purpose and algorithm in NewKeyManagerFromSigners ([0841cba](https://gitlab.com/idfoundry/fapigo/-/commit/0841cbae6cc4d0c06dfd4e760eb223f0a2d21a60))
* sign ID tokens, JARM and UserInfo per client ([92266eb](https://gitlab.com/idfoundry/fapigo/-/commit/92266eb4e5f44b3052893b28a3703c3100ad0a5e))
* add the Ed25519 signature algorithm (RFC 9864) ([0f38f9a](https://gitlab.com/idfoundry/fapigo/-/commit/0f38f9adf3dcd108beb0a9026122e4d471951d47))
* **client:** accept ID tokens and JARM responses under a list of algorithms ([af197c6](https://gitlab.com/idfoundry/fapigo/-/commit/af197c6c858ad1cc13a000621cd37006fabfe4bb))
* add Limits.MinRSAModulusBits to the server, client and resource verifier ([78d6e83](https://gitlab.com/idfoundry/fapigo/-/commit/78d6e836422db9d649e488979c623dc87146c7cc))
* **fapihttp:** add TransportConfig.RequireHybridKeyExchange ([cc9774d](https://gitlab.com/idfoundry/fapigo/-/commit/cc9774da8730e6fdb7b034808a7e0c9fecd40865))
* record signing algorithms and key IDs on audit events ([e76eb33](https://gitlab.com/idfoundry/fapigo/-/commit/e76eb33e3aecc774542d39a697dd5978ed7b11db))

## [0.91.0](https://gitlab.com/idfoundry/fapigo/-/compare/v0.90.0...v0.91.0) (2026-12-06)


### ⚠ BREAKING CHANGES

* the module path is now `go.idfoundry.dev/fapigo`, and `sqlstore`'s is `go.idfoundry.dev/fapigo/sqlstore`: rewrite import paths and `go.mod` requirements as [UPGRADING.md](https://gitlab.com/idfoundry/fapigo/-/blob/main/UPGRADING.md#v0910) describes


### Features

* move the module path to go.idfoundry.dev/fapigo ([24f045f](https://gitlab.com/idfoundry/fapigo/-/commit/24f045f8121ef66ef184843a97ca4c724cfbd95f))

## [0.90.0](https://github.com/IDFoundry/FAPIgo/compare/v0.89.0...v0.90.0) (2026-12-04)


### ⚠ BREAKING CHANGES

* **keys:** wrap signer inputs to protect key material during formatting

### Features

* enforce each registered client's signed request policy ([5c713b5](https://github.com/IDFoundry/FAPIgo/commit/5c713b583633a460f591644604f770d606976a4e))
* enforce signed request objects for individual clients ([8832a94](https://github.com/IDFoundry/FAPIgo/commit/8832a94bb69692b01061bf9212bc2f7f719c4283))
* **resource:** expose the configured assurance level ([3e73bbf](https://github.com/IDFoundry/FAPIgo/commit/3e73bbf397e3f1c13876f92254f386d2bca8e051))


### Bug Fixes

* **conformance:** authenticate automated CIBA approval decisions ([f4d80eb](https://github.com/IDFoundry/FAPIgo/commit/f4d80eb635ce3a768480d4e99bd26badf4df7efb))
* **conformance:** authenticate CIBA approval decisions with a dedicated certificate ([8384b9d](https://github.com/IDFoundry/FAPIgo/commit/8384b9d5ceebba9fbaa9f28f3acfd812082e357a))
* **conformance:** report temporary approval identity cleanup errors ([d029768](https://github.com/IDFoundry/FAPIgo/commit/d0297684bf5e42f272701cf54d18916d2cef3cad))
* **keys:** wrap signer inputs to protect key material during formatting ([d853323](https://github.com/IDFoundry/FAPIgo/commit/d853323a4d29b54833cbb4a78650c2d0b89644cb))

## [0.89.0](https://github.com/IDFoundry/FAPIgo/compare/v0.88.1...v0.89.0) (2026-12-02)


### Features

* **server:** support credential issuance scope and attestation issuer policies ([0f4d446](https://github.com/IDFoundry/FAPIgo/commit/0f4d4462f3983dbdc56e854a96d685709bf40220))


### Bug Fixes

* address FAPIgo findings from the credential integration audit ([2b41b44](https://github.com/IDFoundry/FAPIgo/commit/2b41b445054609466dc18b506988a1140169eced))
* **fapihttp:** suppress the default User-Agent on outbound requests ([8374e1b](https://github.com/IDFoundry/FAPIgo/commit/8374e1b37ca461617e602365745b1fac0fb4956f))
* **server:** check certificate signature algorithms before verification ([c9be2b4](https://github.com/IDFoundry/FAPIgo/commit/c9be2b481c4baa9f94ce3a41948043f3af82b810))
* use module-generated AES-GCM nonces for sealed state and JWE ([5bd139c](https://github.com/IDFoundry/FAPIgo/commit/5bd139c9ef07893e03ae887278e4196e7edb45b1))

## [0.88.1](https://github.com/IDFoundry/FAPIgo/compare/v0.88.0...v0.88.1) (2026-11-27)


### Bug Fixes

* **client:** refuse authorization details whose JSON members repeat ([853c1cb](https://github.com/IDFoundry/FAPIgo/commit/853c1cbe06eaedc0a70c245218d21464a0156985))
* **federation:** refuse resolved metadata whose JSON members conflict ([6cc90a3](https://github.com/IDFoundry/FAPIgo/commit/6cc90a3e4d14db7fa02f0781b77c49bf4c8dea5d))
* **server:** refuse embedder claims whose JSON members conflict ([0efb519](https://github.com/IDFoundry/FAPIgo/commit/0efb519c6ef8e14936bbed1d025db6a59c9fdde7))
* **serverresource:** refuse UserInfo claims whose JSON members conflict ([580a2be](https://github.com/IDFoundry/FAPIgo/commit/580a2be13b5c175ca56ee06c84a58ddd6384e902))

## [0.88.0](https://github.com/IDFoundry/FAPIgo/compare/v0.87.0...v0.88.0) (2026-11-27)


### ⚠ BREAKING CHANGES

* a DPoP proof is accepted only for the one endpoint URL that received it. A server with a distinct mTLS alias must set FormRequest.EndpointRoute on DPoP requests, and a resource server whose configured origins overlap must set VerifyRequest.URL. See UPGRADING.md for the migration.

### Features

* **resource:** add WithResourceOrigin to mark a listener's origin ([c6bd0c5](https://github.com/IDFoundry/FAPIgo/commit/c6bd0c5bde57b14dbfdf6b2ee3456ff6a83cf105))
* **server:** add WithEndpointRoute to mark a listener's requests ([68fbe71](https://github.com/IDFoundry/FAPIgo/commit/68fbe71f32babb8c5252a537b23a27c429039639))


### Bug Fixes

* bind DPoP proofs to the receiving endpoint ([248c787](https://github.com/IDFoundry/FAPIgo/commit/248c78778aa76c65c500f386a63e72f661a66968))
* **server:** check an unrouted DPoP proof against the primary endpoint ([188aafa](https://github.com/IDFoundry/FAPIgo/commit/188aafa913c24aa42dc1dd1a2b2d13d98d5e3580))

## [0.87.0](https://github.com/IDFoundry/FAPIgo/compare/v0.86.0...v0.87.0) (2026-11-26)


### ⚠ BREAKING CHANGES

* **federation:** a Trust Mark, Trust Mark Delegation or Status response, Resolve response or Historical Keys response that repeats a member name, or holds two names that differ only in case, is now refused, where its last copy was used before.
* **server:** a request object, signed CIBA request, client assertion, DPoP proof or attestation PoP that repeats a member name, or holds two names that differ only in case, is now refused, where its last copy was used before.
* **client:** an ID token, JARM response or UserInfo response that repeats a member name, or holds two names that differ only in case, is now refused with invalid_response, where its last copy was used before.
* **resource:** a JWT access token whose claims set repeats a member name, or holds two names that differ only in case, is now refused with invalid_token, where its last copy of the claim was used before.

### Features

* **fapitest:** add Harness.EmbedderUI, a model login and consent UI ([c198a54](https://github.com/IDFoundry/FAPIgo/commit/c198a546dca5ca7263176e52791dfc7e541dc0fd))


### Bug Fixes

* accept a repeated claim whose copies are identical ([bfa1d06](https://github.com/IDFoundry/FAPIgo/commit/bfa1d06696f7a3d6978a7a99352b1b086c3ed23b))
* **client:** refuse an ID token, JARM or UserInfo response that repeats a claim ([aa90a33](https://github.com/IDFoundry/FAPIgo/commit/aa90a333ce3aa7a7f1e147f4d437130aff805dd3))
* **federation:** refuse a Trust Mark or federation response that repeats a claim ([ef44204](https://github.com/IDFoundry/FAPIgo/commit/ef44204b225a655e0c2a1cc9bb8f4e4636bb52d8))
* **resource:** refuse a JWT access token that repeats a claim ([9d0eaf1](https://github.com/IDFoundry/FAPIgo/commit/9d0eaf1293e08373e5b9107bd3dc4445bb756fa4))
* **server:** refuse a request object, assertion or proof that repeats a claim ([b91e3ce](https://github.com/IDFoundry/FAPIgo/commit/b91e3ce3ae6c863475c3864438d6dfeefb05c98e))

## [0.86.0](https://github.com/IDFoundry/FAPIgo/compare/v0.85.0...v0.86.0) (2026-11-26)


### Features

* **client:** refuse issuer keys bound to another issuer at New ([0447317](https://github.com/IDFoundry/FAPIgo/commit/0447317743bb62c3fe752cfb4f0103a456c64eaf))
* **keys:** let an issuer key source report the issuer it is bound to ([deb1ddf](https://github.com/IDFoundry/FAPIgo/commit/deb1ddfe4961a201c30ef060a314a60c377c923e))
* **resource:** refuse issuer keys bound to another issuer ([9297f57](https://github.com/IDFoundry/FAPIgo/commit/9297f57b8ba54dfcb3dafa90c71f75e4a98a991c))
* **storage:** add ErrBackchannelAuthenticationNotFound ([06b1b8d](https://github.com/IDFoundry/FAPIgo/commit/06b1b8d7713e693bc32ceb60c690bae562515c44))
* **storage:** report an unknown CIBA handle as not found in memstore ([2569544](https://github.com/IDFoundry/FAPIgo/commit/25695442ae1ff0a72ff12dac97edd7e0ce50bedb))


### Bug Fixes

* **federation:** answer a resolution-failure hook resolving its own client_id ([4958778](https://github.com/IDFoundry/FAPIgo/commit/49587781b5c42c74fe95d83e6bc904486123c553))
* **federation:** refuse a trust chain that expires while it resolves ([4cb3e70](https://github.com/IDFoundry/FAPIgo/commit/4cb3e70ec069c675ef12a857c117359fbe3ab64a))
* **server:** report CIBA inbox entries whose lookup the store refused ([5881256](https://github.com/IDFoundry/FAPIgo/commit/5881256f21271fd59a745ed84d14f04dcc8617b1))

## [0.85.0](https://github.com/IDFoundry/FAPIgo/compare/v0.84.0...v0.85.0) (2026-11-25)


### ⚠ BREAKING CHANGES

* **federation:** encoding any of the five federation issuer dependency structs with encoding/json, encoding/xml or another encoder that uses encoding.TextMarshaler now fails with ErrIssueDependenciesSerialization instead of writing the signer's private key. Encode the entity's public JWKS, or the fields you need, instead.
* **server:** every refresh token issued before the upgrade is unknown afterwards and refused, so clients must re-authorize to get a new one. Authorization codes and CIBA requests in flight at deploy fail once. No code changes are needed; plan the deploy around the forced re-authorization. UPGRADING.md has the details.

### Bug Fixes

* **federation:** bound an omitted array parameter by one_of ([4684e02](https://github.com/IDFoundry/FAPIgo/commit/4684e02a3af2afcaf51bfd8384fb4c1a5bb189c9))
* **federation:** refuse to encode or print issuers' signing keys ([05e78f1](https://github.com/IDFoundry/FAPIgo/commit/05e78f18e2dbe802d63e2e057a3a2b70789f28f1))
* **federation:** stop the issuers printing their signing keys ([a00e676](https://github.com/IDFoundry/FAPIgo/commit/a00e676f1bfea40b3db50364a89389b1015c8d69))
* **keys:** stop the ephemeral KeyManager printing its keys ([2e3fe60](https://github.com/IDFoundry/FAPIgo/commit/2e3fe60ab5696f0789487a622578ce1be28c67be))
* **keys:** stop the signer KeyManager and in-memory backends printing keys ([45cb775](https://github.com/IDFoundry/FAPIgo/commit/45cb775609b14fda0a44a56bd906af7cc73bc019))
* **resource:** check an access token's issuer-namespaced revocation key ([1261ece](https://github.com/IDFoundry/FAPIgo/commit/1261ece98ca44c9c5f2ec564e7cce3ffbaf7df69))
* **server:** answer invalid_grant for a grant revoked during issuance ([c05bc82](https://github.com/IDFoundry/FAPIgo/commit/c05bc82f82747280ec098d5d4419d5d004315290))
* **server:** bind code, refresh token and auth_req_id digests to the issuer ([fd3f1e9](https://github.com/IDFoundry/FAPIgo/commit/fd3f1e9fd12ed7190aa9c85c075fb67d025a3cd9))
* **server:** revoke a reused code's access token under an issuer key ([02913ba](https://github.com/IDFoundry/FAPIgo/commit/02913ba9360a441ebfd38bd6bc2f2688906e443d))

## [0.84.0](https://github.com/IDFoundry/FAPIgo/compare/v0.83.0...v0.84.0) (2026-11-25)


### Features

* **server:** add an opt-in fail-closed audit mode ([88c8fd1](https://github.com/IDFoundry/FAPIgo/commit/88c8fd1a457e6babe75612f325fe5ce2d5c0140b))
* **storage:** add ErrBackchannelAuthenticationAlreadyDecided ([1902db5](https://github.com/IDFoundry/FAPIgo/commit/1902db5dc9971d6e4c668bef5542410e4ddaf7ea))


### Bug Fixes

* **client:** refuse an OP's federation entity key as a protocol key ([b40a515](https://github.com/IDFoundry/FAPIgo/commit/b40a515198a41ee9038d6973cca31d6728d3a319))
* **federation:** hold default scope and subject type to the metadata policy ([339bcd3](https://github.com/IDFoundry/FAPIgo/commit/339bcd36d10c53ddd0fe5b234faeb59cbc205c69))
* **federation:** quote fetched names in error text ([288cfe1](https://github.com/IDFoundry/FAPIgo/commit/288cfe108c06de902497324a826c702f875ddf70))
* **federation:** register only x5c certificates holding their JWK's key ([e711b57](https://github.com/IDFoundry/FAPIgo/commit/e711b57a0701f8d775ee43fb452dd00efe332bc9))
* **keys:** honour a JWK Set entry's key_ops ([4eaeb69](https://github.com/IDFoundry/FAPIgo/commit/4eaeb6996eb3039c947507ef98616576d1cce9af))
* **keys:** print no private key from a SignerSpec ([19b3924](https://github.com/IDFoundry/FAPIgo/commit/19b39242fa1cd7ed8a7816ebc4e2cb4bbfbfea81))
* **keys:** refuse to encode a SignerSpec ([71d8588](https://github.com/IDFoundry/FAPIgo/commit/71d8588882a4630e3243acafc34e574d905ad17e))
* **pairwise:** print no key from HMACDeriver or ReversibleDeriver ([efc7740](https://github.com/IDFoundry/FAPIgo/commit/efc7740e806b8c0ba7cb1e1651fba52a51386d04))
* **resource:** take client_sub only from opaque token records ([7d522e8](https://github.com/IDFoundry/FAPIgo/commit/7d522e8e56d2dcd3030bc5d8d874f5d5ed583a08))
* **server:** check a code exchange's request before redeeming the code ([bca86f2](https://github.com/IDFoundry/FAPIgo/commit/bca86f290a948973a62680c56cc5e4feea5122e0))
* **server:** check a public client's CIBA resolver against its id_token_hint ([2257c67](https://github.com/IDFoundry/FAPIgo/commit/2257c67e32093d4544e19e9b350960116eaa444f))
* **server:** check a StaticAttesterKeys' keys at New ([5f09436](https://github.com/IDFoundry/FAPIgo/commit/5f09436733eb1e21e369011676889d82d7400fd2))
* **server:** copy managed token claims without computing a map size ([2e99b18](https://github.com/IDFoundry/FAPIgo/commit/2e99b181b0de914ea908113c92acda1caafdbb05))
* **server:** keep CIBA requests listed unless the store says decided ([8309227](https://github.com/IDFoundry/FAPIgo/commit/83092275869af84068d5fc70b076d801f0280934))
* **server:** let the server's own access token claims win over stored ones ([fd81601](https://github.com/IDFoundry/FAPIgo/commit/fd8160131e45e9e22bbf2364d1eaf9414e9cb5c8))
* **server:** list a CIBA inbox's readable requests past an unreadable entry ([f7a3a56](https://github.com/IDFoundry/FAPIgo/commit/f7a3a563ac23689d501b080353c1b652e786c02e))

## [0.83.0](https://github.com/IDFoundry/FAPIgo/compare/v0.82.4...v0.83.0) (2026-11-25)


### ⚠ BREAKING CHANGES

* **client:** Config.RequireSignedUserInfo is removed, and a client with Algorithms.UserInfo set refuses a plain JSON UserInfo response with ErrorInvalidResponse. Delete RequireSignedUserInfo, which is now the default, or set AllowUnsignedUserInfo for a server that doesn't sign every response. UPGRADING.md has a section under v0.83.0.

### Bug Fixes

* **client:** accept a JARM response whose aud is a one-element array ([90f7c9a](https://github.com/IDFoundry/FAPIgo/commit/90f7c9a55d026e7663b67dd25c62521b5ec127bd))
* **client:** accept only signed UserInfo once Algorithms.UserInfo is set ([266d2db](https://github.com/IDFoundry/FAPIgo/commit/266d2db234b03f9f7d766097f9044c8a1ebf38fb))
* **client:** bound the in-memory DPoP nonce cache ([bd53104](https://github.com/IDFoundry/FAPIgo/commit/bd531043cd717afa703e087c6824fa82ecfeea51))
* **client:** fetch discovery at an issuer's escaped path ([b2d4983](https://github.com/IDFoundry/FAPIgo/commit/b2d49831bd0ae69edecbc73ce861e271748bf956))
* **client:** refuse a request object parameter named sub ([670db8e](https://github.com/IDFoundry/FAPIgo/commit/670db8e9c20b07b4f581f78f2f57a71d239dfc2d))
* **client:** require a client certificate for mutual TLS in production ([864afb2](https://github.com/IDFoundry/FAPIgo/commit/864afb20669d629e32a40074c73ba754d3f91192))
* **resource:** refuse a nil embedded NoRevocationUntilExpiry instead of panicking ([1306695](https://github.com/IDFoundry/FAPIgo/commit/13066952eb26afff356a9d52d53978dea0d0b2e4))
* **server:** refuse a request object that nests request or omits client_id ([b2ec3be](https://github.com/IDFoundry/FAPIgo/commit/b2ec3be056119d06e916674b3f9ed26793cc9a74))

## [0.82.4](https://github.com/IDFoundry/FAPIgo/compare/v0.82.3...v0.82.4) (2026-11-24)


### Bug Fixes

* **federation:** read an empty naming_constraints permitted list as permitting nothing ([745ee70](https://github.com/IDFoundry/FAPIgo/commit/745ee7019cd99c382ecc9085aea712eb69ac3beb))
* **federation:** walk a repeated authority hint once ([13cd63e](https://github.com/IDFoundry/FAPIgo/commit/13cd63e2fb89e55df4cbfa83b98d28186f5b04bf))
* **server:** cap client assertion lifetimes at 5 minutes in production ([cdd5b70](https://github.com/IDFoundry/FAPIgo/commit/cdd5b703d46b92f3fe2e067deafe142d6a801135))
* **server:** refuse a built-in access token issuer without its keys or store ([53f1e2f](https://github.com/IDFoundry/FAPIgo/commit/53f1e2f51c08ffbe2ba2764c3b04c078981a3788))

## [0.82.3](https://github.com/IDFoundry/FAPIgo/compare/v0.82.2...v0.82.3) (2026-11-24)


### Bug Fixes

* **client:** refuse token, CIBA and PAR responses a strict parser reads differently ([73aea47](https://github.com/IDFoundry/FAPIgo/commit/73aea47d613faabfd94554d6111d5673a9910a91))
* reserve claim names in any case ([6bc6b8c](https://github.com/IDFoundry/FAPIgo/commit/6bc6b8c2c4ca5097c258afacc1f03b2f08967bca))
* **server:** cap a pending CIBA request's lifetime at an hour in production ([ec91e3d](https://github.com/IDFoundry/FAPIgo/commit/ec91e3d5984ae6bba4e63d4420679b3903bd47f8))
* **server:** refuse binding_message characters that display as nothing ([0b4d4ba](https://github.com/IDFoundry/FAPIgo/commit/0b4d4bac2fa09617126df495009156f897e385ce))
* **server:** require a client_notification_token of at least 22 characters ([01c9d2b](https://github.com/IDFoundry/FAPIgo/commit/01c9d2bfa3f08b333bb31fe17a5c62332cea7bc7))
* **server:** require an essential acr to meet both value and values ([fb76f32](https://github.com/IDFoundry/FAPIgo/commit/fb76f3221988e878fc3b79a621162d4c8d8b3a81))

## [0.82.2](https://github.com/IDFoundry/FAPIgo/compare/v0.82.1...v0.82.2) (2026-11-24)


### Bug Fixes

* **federation:** say why a JWK Set entry was skipped ([eb09c61](https://github.com/IDFoundry/FAPIgo/commit/eb09c6199f8d6100e4851963aa5f86d4a9c66dc0))
* refuse a peer certificate without its DER encoding ([485d8c6](https://github.com/IDFoundry/FAPIgo/commit/485d8c67ffacc37e7eb9e22f9b13aaca5fc2bc33))
* **resource:** refuse a request path that isn't in normal form ([a7340d4](https://github.com/IDFoundry/FAPIgo/commit/a7340d4bcd18a3741c28bf1977ec8e470b1a449f))
* **server:** answer a DPoP nonce store outage with server_error ([d3478b2](https://github.com/IDFoundry/FAPIgo/commit/d3478b20e09a51f838c5fef230e9c3ba8485adb9))
* **server:** redirect InteractionNeeded only for a prompt=none request ([1a2914f](https://github.com/IDFoundry/FAPIgo/commit/1a2914f32c30e0278e35961bcde4a0354c3e4b01))


### Performance Improvements

* **strictjson:** scan for duplicate members before walking tokens ([8e694c9](https://github.com/IDFoundry/FAPIgo/commit/8e694c94159e91b79fcbc07075f3985571d8ab5a))

## [0.82.1](https://github.com/IDFoundry/FAPIgo/compare/v0.82.0...v0.82.1) (2026-11-24)


### Bug Fixes

* **federation:** read a historical key's revoked from its last copy ([0c2a58a](https://github.com/IDFoundry/FAPIgo/commit/0c2a58aa0e4616ca5971bd4ac246bd0319c6a1f9))
* **federation:** refuse to sign a statement that repeats a member ([49780f4](https://github.com/IDFoundry/FAPIgo/commit/49780f4d2a95c2ec77d1f2e644fc8e3718e5e2f4))
* **jose:** refuse an empty or off-curve key instead of panicking ([13afb02](https://github.com/IDFoundry/FAPIgo/commit/13afb02b71ed30238810cbb593efb69bc74882d0))
* **server:** say why a CA's CRLs were skipped ([79ea77f](https://github.com/IDFoundry/FAPIgo/commit/79ea77f65b73d96b83d6ed6b25da6c8aeb1572ae))

## [0.82.0](https://github.com/IDFoundry/FAPIgo/compare/v0.81.0...v0.82.0) (2026-11-23)


### ⚠ BREAKING CHANGES

* fapi.Secret is no longer comparable. Code that compares two with == or !=, compares one with the zero Secret, uses one as a map key, in a switch or as a comparable type argument, or compares a struct holding one (client.ResourceClient, client.AuthorizationSession, server.AuthorizationRedirect, server.BackchannelNotification or storage.DecidedBackchannelAuthentication) no longer compiles, and a comparison through an interface panics. Use Equal in place of ==, use IsZero in place of a comparison with the zero Secret, and key a map by the revealed value or a hash of it. See UPGRADING.md.
* **extension:** extension.NewRegistry refuses a Definition that is both Sensitive and returned in token claims, and AsParameters leaves a Sensitive value out. See UPGRADING.md.

### Features

* **extension:** report a parameter's sensitivity, and match value errors with errors.Is ([849ade2](https://github.com/IDFoundry/FAPIgo/commit/849ade26f7c74c179fcfacd3b6b3d5f61ee87e6e))


### Bug Fixes

* **client:** keep codes, verifiers, nonces, tokens and CIBA values out of renderings ([e8cfd0b](https://github.com/IDFoundry/FAPIgo/commit/e8cfd0bebc6f4845005ee83028428dff97356c97))
* **extension:** print no extension value, and quote no Sensitive value in an error ([d010e2a](https://github.com/IDFoundry/FAPIgo/commit/d010e2a3930a3474cf7d7e2c0acb2abf5af4325d))
* **extension:** refuse a Sensitive definition's ReturnInTokenClaims ([2110bd5](https://github.com/IDFoundry/FAPIgo/commit/2110bd5b03b556895c9319c1d5bcb88a32faa424))
* hold a Secret's value by its canonical handle, and redact it under every verb ([f9bc523](https://github.com/IDFoundry/FAPIgo/commit/f9bc523c0fe897d3c8f7d7d200251d17da0040c3))
* hold fapi.Secret's value behind a pointer, and make it incomparable ([bfe886f](https://github.com/IDFoundry/FAPIgo/commit/bfe886f70f0ea00cf8c2104f7bdf1b52dd5f5f7b))
* **resource:** print verify requests without the access token ([7110c92](https://github.com/IDFoundry/FAPIgo/commit/7110c923ed688e54dd25cab2ac6f7320def309ec))
* **server:** keep codes, handles and auth_req_ids out of server results' renderings ([f210de5](https://github.com/IDFoundry/FAPIgo/commit/f210de529ebe7e79b164342a62f994898a21ec77))
* **server:** print inbound requests without their credentials ([753c523](https://github.com/IDFoundry/FAPIgo/commit/753c5235aef461340cf5041c862b00f87b4e7d5a))

## [0.81.0](https://github.com/IDFoundry/FAPIgo/compare/v0.80.0...v0.81.0) (2026-11-23)


### ⚠ BREAKING CHANGES

* a peer that writes an EC key's x or y in other than the 32 octets of a P-256 coordinate, in a JWK or a JWE epk, is now refused. The server refuses its DPoP proofs with invalid_dpop_proof, as a resource server does, and its client attestations with invalid_client, and the client refuses its encrypted ID tokens and UserInfo responses with invalid_response. A JWK Set entry holding such a key is skipped, so what only that key signed fails as signed with an unknown key, and a response the server could encrypt only to it fails with server_error. keys.NewStaticClientKeys fails, so the server built on it doesn't start, when no other key in a client's jwks is usable. See UPGRADING.md.
* a peer that repeats a member name, at any depth, in a JWS or JWE header, a client attestation's claims or an authorization server's metadata, or nests objects and arrays there more than 64 deep, is now refused, as is one writing two names that differ only in case there or in an Entity Statement, private names included. The server and a resource server refuse its request objects, client assertions, attestations, DPoP proofs, signed CIBA requests and access tokens with the error each path already gives a malformed message. The client refuses its ID tokens and its JARM and UserInfo responses with invalid_response, client.Discover fails for its discovery document, naming the member, and no Trust Chain through such an Entity Statement resolves. See UPGRADING.md.
* **server:** a client assertion naming an endpoint URL as its aud is refused with invalid_client at revocation and when refreshing a grant CIBA didn't issue, and, unless Config.CIBAEndpointURLAudiences is set, at the backchannel authentication endpoint, in the CIBA token request and when refreshing a CIBA grant. See UPGRADING.md.
* **federation:** an automatically registered Relying Party whose resolved metadata leaves grant_types out is registered for the authorization code flow alone, so it gets unauthorized_client for client_credentials and CIBA whatever AllowsClientCredentialsGrant and AllowsCIBA say (invalid_client wherever its client assertion names an endpoint URL rather than the issuer identifier). One registering for CIBA without a backchannel_token_delivery_mode fails to register instead of getting poll. See UPGRADING.md.

### Bug Fixes

* **federation:** contain a panic in the trust-chain resolution goroutine ([39e4af9](https://github.com/IDFoundry/FAPIgo/commit/39e4af99a28f0b4e927ba4dd4f1135e1ce89bbfd))
* **federation:** default grant_types to authorization_code; CIBA needs a delivery mode ([f7248b6](https://github.com/IDFoundry/FAPIgo/commit/f7248b68e74df06b1f78880dcc7002cab26b0b80))
* **keys:** contain a panic in the JWKS cache's refresh goroutine ([8d41db8](https://github.com/IDFoundry/FAPIgo/commit/8d41db8f989a942afd47b19d5df4bf4791ba875c))
* refuse duplicate member names in JOSE headers and metadata ([5902127](https://github.com/IDFoundry/FAPIgo/commit/5902127d0ec3bcaef1b55ff1518dfecfd994ba8c))
* refuse EC coordinates that are not full length in JWKs and JWE epk ([9f26b3e](https://github.com/IDFoundry/FAPIgo/commit/9f26b3eda809aa42a73e2d73d4a008cff258218d))
* **server:** accept an endpoint URL as a client assertion's aud only for CIBA, on opt-in ([90945c0](https://github.com/IDFoundry/FAPIgo/commit/90945c00bec06c0ef73b8a50181d5ff0dcb87eaa))
* **server:** match a client key registered without a kid by its RFC 7638 thumbprint ([d27c68d](https://github.com/IDFoundry/FAPIgo/commit/d27c68deaa88e8fc8b390ac6ca9fdcb708ab1687))
* **server:** refuse a CRL with a critical extension it does not process ([18547dd](https://github.com/IDFoundry/FAPIgo/commit/18547dd4779e7ef14b542dbaebfc3741de9ffb17))
* **storage:** require a refresh token revoked before it's stored to stay revoked ([d6c357d](https://github.com/IDFoundry/FAPIgo/commit/d6c357d14a7750a4006af8780ff52509dd669253))

## [0.80.0](https://github.com/IDFoundry/FAPIgo/compare/v0.79.0...v0.80.0) (2026-11-23)


### Features

* **storage:** let a server look up a pushed request without writing ([e99c855](https://github.com/IDFoundry/FAPIgo/commit/e99c8557e85eef553aa3548621cb16280aa729d1))


### Bug Fixes

* **client:** copy Config's slices in New ([5548ed2](https://github.com/IDFoundry/FAPIgo/commit/5548ed2a1acd34df03b98c729f038a9ec6baf668))
* **client:** derive the authorization state from the session handle ([bd9ab1f](https://github.com/IDFoundry/FAPIgo/commit/bd9ab1f8aaa2bd1eff5534d83d8f12466d5da7c3))
* **client:** refuse the authorization code flow on a client without it ([5109554](https://github.com/IDFoundry/FAPIgo/commit/5109554362d453fff33ed38174bdd1c441705a1d))
* **client:** try at most eight of the issuer's keys for a JWS ([d18de3d](https://github.com/IDFoundry/FAPIgo/commit/d18de3d989b00a0cc8cce0c5d927e898ee4dfb48))
* **extension:** issue the granted RAR object an exact match narrows to ([90415d0](https://github.com/IDFoundry/FAPIgo/commit/90415d0fcec76f6d88921021c882f1dca38f48c1))
* **federation:** copy the config slices each constructor keeps ([e1ca547](https://github.com/IDFoundry/FAPIgo/commit/e1ca5473fb8bef4cba04e20244ba4e92e544654b))
* **server:** audit a revoking authorization code reuse as its own event ([4ff21d7](https://github.com/IDFoundry/FAPIgo/commit/4ff21d78c8a328fa3d9f1154f4a90b84b793d4a3))
* **server:** copy every Config slice in New ([2c39b69](https://github.com/IDFoundry/FAPIgo/commit/2c39b699bed96eb43b4456c419da030c69caaafd))
* **server:** don't leave a revoked grant's refresh token to its record ([0213825](https://github.com/IDFoundry/FAPIgo/commit/021382572199efdfc3838d28cd1637f20604bc54))
* **server:** end revoked grants' refresh tokens the registry still holds ([2977432](https://github.com/IDFoundry/FAPIgo/commit/29774327fe64be4feb2d5e2b78b26fe757d4cfa3))
* **server:** key authorization codes by PKCE challenge, redirect URI and DPoP key ([afb8f2c](https://github.com/IDFoundry/FAPIgo/commit/afb8f2c10109b315478891ceeeb4af46486e417d))
* **server:** look up a request_uri before claiming an interaction slot ([1003f02](https://github.com/IDFoundry/FAPIgo/commit/1003f02ab2c72f472bf417c47cd0f6652abd3b9c))
* **server:** record CIBA decisions before waiting on ping notifications ([193cea4](https://github.com/IDFoundry/FAPIgo/commit/193cea42e42ea9024f30409b923f169746a85e7e))

## [0.79.0](https://github.com/IDFoundry/FAPIgo/compare/v0.78.0...v0.79.0) (2026-11-22)


### ⚠ BREAKING CHANGES

* **server:** with Dependencies.BackchannelInbox set, BeginBackchannelAuthentication refuses with access_denied (HTTP 403) a request that would leave its end user more than 32 pending requests, or more than 8 from its client. See UPGRADING.md.
* **server:** a backchannel authentication request whose core parameters exceed the new size bounds, or whose acr_values names more than 32 values, is refused with invalid_request. See UPGRADING.md for the bounds.

### Features

* **storage:** let a grant store revoke a grant's refresh tokens ([ff3b17a](https://github.com/IDFoundry/FAPIgo/commit/ff3b17a763f33150539ea887e9d5ec9426178afc))


### Bug Fixes

* **federation:** bound automatic registration grants by the grant_types policy ([1e63263](https://github.com/IDFoundry/FAPIgo/commit/1e632634081aa722d1b82b9be2bba25c6d2d49fb))
* **federation:** copy and bound the client_ids automatic registration keeps ([67cba6f](https://github.com/IDFoundry/FAPIgo/commit/67cba6f80d5ad5411205e6a0ea90a71e1e0615d9))
* **federation:** drop expired registration failures before the cache fills ([41478bb](https://github.com/IDFoundry/FAPIgo/commit/41478bb8fe4b49d6f6135bc9e1639894d65fceed))
* **federation:** narrow automatic registration RAR types by metadata and policy ([8c1d1fd](https://github.com/IDFoundry/FAPIgo/commit/8c1d1fdfb74f7abd45731b99212fa2c6ee6ef826))
* **keys:** copy entry client IDs and key unknown kids by digest ([1f4f8cc](https://github.com/IDFoundry/FAPIgo/commit/1f4f8cc2f201e4658fc0bfd64dc8c2d147688617))
* **server:** bound a CIBA request's core parameters, as PAR does ([aa66a2e](https://github.com/IDFoundry/FAPIgo/commit/aa66a2ea0815785e46692ec35611f63bea478f3a))
* **server:** bound and copy form parameters while parsing them ([7c71221](https://github.com/IDFoundry/FAPIgo/commit/7c71221e0d271ce1dcfa9e4b5c96089d6dafa04a))
* **server:** cap a user's pending CIBA requests ([255f04f](https://github.com/IDFoundry/FAPIgo/commit/255f04f2560e9ea66dbabfa3231426395b5558d2))
* **server:** end a refresh token issued while its grant is revoked ([9207c6d](https://github.com/IDFoundry/FAPIgo/commit/9207c6dc55dc6dc57a7ce963b4568fa101f41c22))
* **server:** keep a grant revoked when a longer refresh lifetime applies ([1ab374d](https://github.com/IDFoundry/FAPIgo/commit/1ab374dc6f18ba08f748f7c55d717074d96a0875))
* **server:** refuse a claims parameter JSON-encoded twice ([48cd107](https://github.com/IDFoundry/FAPIgo/commit/48cd107d5dab5426b6fdadc228fdfaaea2b77352))
* **server:** refuse a malformed auth_req_id before polling for it ([2ca091c](https://github.com/IDFoundry/FAPIgo/commit/2ca091c59ccb0a9fa1e989362914df6e1e94eafe))
* **server:** refuse own access tokens over 16 KiB at revocation ([f5727c6](https://github.com/IDFoundry/FAPIgo/commit/f5727c6a688fe4f90a03d9882a4d58aa9b83c7b5))
* **server:** stop listing a CIBA inbox once the context ends ([7f32810](https://github.com/IDFoundry/FAPIgo/commit/7f32810e1b419c5551a47421c37ebed0773a0692))
* **storage:** copy the client ID NewRegisteredClient keeps ([8cd9cdc](https://github.com/IDFoundry/FAPIgo/commit/8cd9cdca9caebd1abda55786db2a1f228918639c))
* **storage:** require a CIBA inbox to list every completed add ([ac1643b](https://github.com/IDFoundry/FAPIgo/commit/ac1643b5f00bf90f613bb20d83c3701f6f7aea84))

## [0.78.0](https://github.com/IDFoundry/FAPIgo/compare/v0.77.1...v0.78.0) (2026-11-20)


### ⚠ BREAKING CHANGES

* **extension:** RARRegistry.ValidateNarrowing takes the access token's scope as a third argument (nil when it carries none). See UPGRADING.md.
* **server:** under AssuranceProduction with attestation-based client authentication, a ClientAttestationStatusChecker of the application's own must implement server.ClientAttestationStatusAssurance, a CheckConfiguration method; NoClientAttestationStatusCheck is unaffected. See UPGRADING.md.

### Features

* **extension:** let a RAR type refuse a token request leaving out a granted object ([dee98c1](https://github.com/IDFoundry/FAPIgo/commit/dee98c1c662af43a976dcaac02aedf46c61747bc))


### Bug Fixes

* **server:** check the attestation status checker's own configuration ([840b812](https://github.com/IDFoundry/FAPIgo/commit/840b8122d7c75134930aea2aff9d30b58685a81d))

## [0.77.1](https://github.com/IDFoundry/FAPIgo/compare/v0.77.0...v0.77.1) (2026-11-19)


### Bug Fixes

* **server:** answer a client key source outage with server_error ([443b732](https://github.com/IDFoundry/FAPIgo/commit/443b7320f74ac3023eb36b52dc85c7e00725b66d))
* **server:** answer a store outage with server_error, not a client error ([ccc147a](https://github.com/IDFoundry/FAPIgo/commit/ccc147af6a162541171dc2a2e4169c4d824d4b8e))
* **server:** answer unreadable access token keys at revocation with server_error ([fe37601](https://github.com/IDFoundry/FAPIgo/commit/fe376015baefb3203d83a66288ecfe481857f01b))

## [0.77.0](https://github.com/IDFoundry/FAPIgo/compare/v0.76.0...v0.77.0) (2026-11-18)


### ⚠ BREAKING CHANGES

* **server:** a claims parameter giving one claim more than 64 values is refused with invalid_request. See UPGRADING.md.

### Bug Fixes

* **server:** confirm a refresh token's grant by its key ([4194907](https://github.com/IDFoundry/FAPIgo/commit/41949076d37d3dae7a80fe1d067b64995850ff7b))
* **server:** decode a claim's value once and bound its values ([3f00893](https://github.com/IDFoundry/FAPIgo/commit/3f00893eca8ebd2fdf152adb8ae55233472c2440))

## [0.76.0](https://github.com/IDFoundry/FAPIgo/compare/v0.75.0...v0.76.0) (2026-11-17)


### ⚠ BREAKING CHANGES

* **server:** an attester x5c out of RFC 7515 order, with a subject or public key repeated, or ending with more than two certificates of one CA, is refused with invalid_client. See UPGRADING.md.

### Bug Fixes

* **server:** bound attester x5c path building to a single path ([3936974](https://github.com/IDFoundry/FAPIgo/commit/3936974ce2639acf330e9b0fc033a07e0b3d078b))

## [0.75.0](https://github.com/IDFoundry/FAPIgo/compare/v0.74.0...v0.75.0) (2026-11-15)


### ⚠ BREAKING CHANGES

* a redirect URI with a query RFC 3986 doesn't allow, a dot path segment, an empty or impossible port, or an uppercase private-use authority is refused by NewRegisteredClient, fapi.ParseRedirectURL and client.New, and a stored client with one no longer resolves. Register it encoded, resolved, with a real port or none, and lowercase; see UPGRADING.md.

### Features

* **sqlstore:** grant registry, CIBA inbox and pairwise erasure ([57be0c6](https://github.com/IDFoundry/FAPIgo/commit/57be0c62506f8157cf44af9b793e84e85d739b8b))


### Bug Fixes

* hold a redirect URI's query, path and port to its sent form too ([d321cdc](https://github.com/IDFoundry/FAPIgo/commit/d321cdc225df90c55bad548f6e93c89e8ff1b217))
* **server:** don't issue a refresh token whose grant was revoked mid-issue ([168bd48](https://github.com/IDFoundry/FAPIgo/commit/168bd48f8c279e87518376aa7f60adf6e1618c62))
* **server:** keep account closure going past one bad grant or request ([74e068b](https://github.com/IDFoundry/FAPIgo/commit/74e068b54babf685147e35af207fc9b7466fdd95))

## [0.74.0](https://github.com/IDFoundry/FAPIgo/compare/v0.73.1...v0.74.0) (2026-11-15)


### ⚠ BREAKING CHANGES

* a redirect URI with an uppercase scheme or host, or a character RFC 3986 doesn't allow left unencoded, is refused by NewRegisteredClient, fapi.ParseRedirectURL and client.New, and a stored client with one no longer resolves. Re-register it in the normalized form the error gives; see UPGRADING.md.

### Features

* **server:** deny every CIBA request awaiting a user ([b17a718](https://github.com/IDFoundry/FAPIgo/commit/b17a7187c5ab2a5c9d46ec94c691050bd83b2c76))
* **server:** list and revoke a user's grants ([013878b](https://github.com/IDFoundry/FAPIgo/commit/013878b8d529e8f07739659bb55ca3dd3541caa6))
* **server:** list the CIBA requests awaiting a user ([3c10e43](https://github.com/IDFoundry/FAPIgo/commit/3c10e43caffb30653271b6668d9eebb918161d8d))
* **server:** look up an in-progress interaction by its handle ([df7f708](https://github.com/IDFoundry/FAPIgo/commit/df7f7080e8a2ff118cd2c06053a5457a26d7c750))
* **server:** revoke a user's grants and forget their pairwise subs ([cd3bdfc](https://github.com/IDFoundry/FAPIgo/commit/cd3bdfce513c21c5a02895f1f3540946b04b81b1))


### Bug Fixes

* refuse redirect URIs not written as they're sent ([31c2522](https://github.com/IDFoundry/FAPIgo/commit/31c25226146e1549dc1197fd38565765884f10f4))

## [0.73.1](https://github.com/IDFoundry/FAPIgo/compare/v0.73.0...v0.73.1) (2026-11-14)


### Bug Fixes

* **client:** say when a signed response's alg isn't the configured one ([2d465a6](https://github.com/IDFoundry/FAPIgo/commit/2d465a618387468c09d6cb3128cf1072c378fc1d))

## [0.73.0](https://github.com/IDFoundry/FAPIgo/compare/v0.72.4...v0.73.0) (2026-11-12)


### Features

* accept a private-use redirect URI with an authority ([b9f8f81](https://github.com/IDFoundry/FAPIgo/commit/b9f8f8163acd9d1e0dfb7f3f7bea1ca6162aa189))
* **client:** add BeginAuthorizationRequest.Prompt ([12b8a68](https://github.com/IDFoundry/FAPIgo/commit/12b8a6862d2bea11b44564bb8f44bf7be25f4190))


### Bug Fixes

* **server:** say why a client assertion's aud was refused ([2c07693](https://github.com/IDFoundry/FAPIgo/commit/2c07693ddf7cee304d9587cda41b3dba628dc027))

## [0.72.4](https://github.com/IDFoundry/FAPIgo/compare/v0.72.3...v0.72.4) (2026-11-11)


### Bug Fixes

* bump Go toolchain to 1.26.11 for GO-2026-6859 ([c369da5](https://github.com/IDFoundry/FAPIgo/commit/c369da5be85e54815cfcf2e64bc6eca41627d22a))

## [0.72.3](https://github.com/IDFoundry/FAPIgo/compare/v0.72.2...v0.72.3) (2026-11-11)


### Bug Fixes

* **client:** name the missing UserInfo algorithm when a signed response arrives ([78a3fa8](https://github.com/IDFoundry/FAPIgo/commit/78a3fa864b25b288dc35511c54d7e096a8c14581))

## [0.72.2](https://github.com/IDFoundry/FAPIgo/compare/v0.72.1...v0.72.2) (2026-11-10)


### Bug Fixes

* **client:** cache a resource server's challenge DPoP nonce ([d3c8bbd](https://github.com/IDFoundry/FAPIgo/commit/d3c8bbddd9cf0ea3da15af6d0bbad11a6023886e))
* **client:** don't give a non-CIBA client a discovered CIBA endpoint ([531f513](https://github.com/IDFoundry/FAPIgo/commit/531f513152f1275a40edd36dc2b7b93b54e7a54c))
* **server:** check the DPoP nonce before consuming the request object ([415558a](https://github.com/IDFoundry/FAPIgo/commit/415558ac677b853d5b87f76106082df7b8849883))

## [0.72.1](https://github.com/IDFoundry/FAPIgo/compare/v0.72.0...v0.72.1) (2026-11-10)


### Bug Fixes

* **jwe:** append lengthPrefixed's output instead of sizing it ([0cbef3c](https://github.com/IDFoundry/FAPIgo/commit/0cbef3ce8e196cedf8e78394daff7016f71505fb))
* **jwe:** bound lengthPrefixed's allocation size within int ([e8ee98b](https://github.com/IDFoundry/FAPIgo/commit/e8ee98b06c713a1487c736dd27432ab74e41e137))

## [0.72.0](https://github.com/IDFoundry/FAPIgo/compare/v0.71.0...v0.72.0) (2026-11-08)


### ⚠ BREAKING CHANGES

* **server:** an AccessTokenIssuer embedding server.JWTAccessTokens must implement server.AccessTokenKeyPublisher, or New refuses it; under AssuranceProduction it must also implement server.AccessTokenIssuerAssurance. See UPGRADING.md for v0.72.0.

### Features

* **federation:** publish an entity's own Federation Historical Keys ([91e97e6](https://github.com/IDFoundry/FAPIgo/commit/91e97e6c384a18e264505e4be1cc4424820dce53)), closes [#423](https://github.com/IDFoundry/FAPIgo/issues/423)


### Bug Fixes

* **resource:** keep the lifetime bound of an embedded NoRevocationUntilExpiry ([fc852da](https://github.com/IDFoundry/FAPIgo/commit/fc852dad96150f4c2cd5c2d7f6a665bb43865315))
* **server:** check an embedded AttesterTrust's sources under production ([2730eb1](https://github.com/IDFoundry/FAPIgo/commit/2730eb1bf12916fe3e04dfcb6c57d2f081a29fd2))
* **server:** classify an embedded ClientCertificateTrust by its behaviour ([b4c0f3b](https://github.com/IDFoundry/FAPIgo/commit/b4c0f3bfec0307d0579169eeb380822dba19ed37))
* **server:** stop treating a JWTAccessTokens wrapper as JWTAccessTokens ([e874b6f](https://github.com/IDFoundry/FAPIgo/commit/e874b6fedb6894dd71b54228a450c1cdbd8b79db))
* **server:** treat a notifier embedding NoBackchannelNotifications as declining ping ([4b29593](https://github.com/IDFoundry/FAPIgo/commit/4b295934f6738ed7e993114c10fa84aaae9d4665))

## [0.71.0](https://github.com/IDFoundry/FAPIgo/compare/v0.70.0...v0.71.0) (2026-11-07)


### ⚠ BREAKING CHANGES

* **memstore:** memstore.RevocationStore no longer has IsAnyRevoked and memstore.GrantStore no longer has RecordIssuedTokens, so neither implements storage.RevocationBatchChecker or storage.IssuedTokensRecorder. Call IsRevoked per key, or RecordIssuedAccessToken then RecordIssuedRefreshToken, in their place.

### Features

* **memstore:** drop the batch methods from the in-memory stores ([0a5103c](https://github.com/IDFoundry/FAPIgo/commit/0a5103cbc21740a3957695155f02f7df6a757aa7))


### Bug Fixes

* **server:** keep the two-call record order without a code grant ID ([09673bf](https://github.com/IDFoundry/FAPIgo/commit/09673bf9c57ca6d6585c4751d94475454c7bbb54))

## [0.70.0](https://github.com/IDFoundry/FAPIgo/compare/v0.69.0...v0.70.0) (2026-11-07)


### Features

* **server:** bound scope by the client's registered scopes ([73ce83e](https://github.com/IDFoundry/FAPIgo/commit/73ce83e498a2640cf392db49acc99391cd494466))
* **storage:** check a token's revocation keys in one call ([1d53e90](https://github.com/IDFoundry/FAPIgo/commit/1d53e90b1baf2f3b50ec6eed083dcb364284b514))
* **storage:** expose a client's allowed scopes' joined length ([73a5b0c](https://github.com/IDFoundry/FAPIgo/commit/73a5b0c86cddfd49a85c11607bb6f4d119ed9ccc))
* **storage:** record a code exchange's tokens in one write ([933e42f](https://github.com/IDFoundry/FAPIgo/commit/933e42ffba4e1c3ca2829a75150f8fc986b91fc5))

## [0.69.0](https://github.com/IDFoundry/FAPIgo/compare/v0.68.0...v0.69.0) (2026-11-02)


### ⚠ BREAKING CHANGES

* fapi.ParseIssuerURL, ParseEndpointURL and ParseRedirectURL refuse a URL ending in a bare "#", and storage.NewRegisteredClient (and so sqlstore) refuses a registered redirect URI containing "#". Drop the "#" from configuration and from each client's registered redirect URIs.
* **server,client:** server.New and client.New refuse a Config.Issuer with a query, including an empty "?". Parse the issuer with fapi.ParseIssuerURL and move any tenant selector into the path.
* **server:** IssueAccessToken refuses with server_error a TokenBinding whose Thumbprint was changed after VerifyTokenRequestBinding returned it, and IssueAccessToken and IssueRefreshToken refuse an AttestedClient whose AttestationExpiresAt was changed after AuthenticateAttestedClient returned it.
* **server:** X5CAttesterChain refuses with invalid_client an attestation whose x5c carries an RSA key over 4096 bits or with an exponent other than 65537, on the signing certificate or an intermediate.
* **server:** a pushed authorization request whose core parameters exceed the new size bounds is refused with invalid_request, and a request_uri begins at most eight interactions before BeginAuthorization refuses it with invalid_request_uri. See UPGRADING.md for the bounds.

### Features

* **resource:** add RecommendedLimits ([be3823c](https://github.com/IDFoundry/FAPIgo/commit/be3823c0b5ebd717b291e6a575b92c6cc508b15f))


### Bug Fixes

* **client:** let a ping without a valid bearer token be answered 401 ([216b5b7](https://github.com/IDFoundry/FAPIgo/commit/216b5b70534e6b9fb27c0a2832b0d4c008aa25b0))
* **client:** refuse every request to a federated OP once its Trust Chain expires ([b1a51f9](https://github.com/IDFoundry/FAPIgo/commit/b1a51f97274c757a30eba827aee4a358b20451ae))
* **client:** refuse plain-mode callback parameters that aren't valid UTF-8 ([571f0c4](https://github.com/IDFoundry/FAPIgo/commit/571f0c427dc33ec85f9035ace46f1071345cb765))
* **client:** send CIBA requested_expiry rounded up to whole seconds ([179bb20](https://github.com/IDFoundry/FAPIgo/commit/179bb201e3c8d23e79014810dff1ee8180eb836f))
* **fapihttp:** accept Structured Field parameters on a forwarded Client-Cert ([4555c67](https://github.com/IDFoundry/FAPIgo/commit/4555c67116bb03e6ee519b33234b5aa2ced0cc9a))
* **federation:** bound and cancel detached automatic-registration resolutions ([063f147](https://github.com/IDFoundry/FAPIgo/commit/063f1474a722c475cdbe8fe983654567b1219eb0))
* **federation:** narrow automatic registration grants by resolved scope and grant_types ([f5584fa](https://github.com/IDFoundry/FAPIgo/commit/f5584faf7744bda8d0c9d8d39202be00375ecd11))
* **federation:** refuse a null value combined with add in metadata policy ([a188676](https://github.com/IDFoundry/FAPIgo/commit/a1886763aea2978d2e01ccfc9652d9250ab63eaa))
* **federation:** refuse an empty fragment in Entity Identifiers and source_endpoint ([f618d18](https://github.com/IDFoundry/FAPIgo/commit/f618d18104d257d627db1b30371f3b906b800bec))
* **jose:** compare a JWT typ case-insensitively in ASCII only ([191824d](https://github.com/IDFoundry/FAPIgo/commit/191824d5cab80d66aa926feb06d9c38c195a994a))
* **keys:** let an unknown kid force a JWKS refetch with the default options ([99aff1d](https://github.com/IDFoundry/FAPIgo/commit/99aff1dcccc20094db36e8057cc23b1852a45e98))
* **keys:** match a kid-less client key by its RFC 7638 thumbprint ([da49bdf](https://github.com/IDFoundry/FAPIgo/commit/da49bdf661085507ce2f8af3a9a5b09ef5d3d41f))
* refuse an empty fragment in issuer, endpoint and redirect URIs ([f3a006b](https://github.com/IDFoundry/FAPIgo/commit/f3a006baefb11ff712f8e7242ec59caff645e63e))
* **server,client:** refuse a configured issuer with a query ([de97ac3](https://github.com/IDFoundry/FAPIgo/commit/de97ac30f887ec2e57487e137d690968f089f607))
* **server:** accept an x5c intermediate that is also a configured anchor ([f223e2b](https://github.com/IDFoundry/FAPIgo/commit/f223e2b96a903c0462ef0e281ba4f6d470aaa7b3))
* **server:** bound pushed request parameters and interactions per request_uri ([610dcd5](https://github.com/IDFoundry/FAPIgo/commit/610dcd51a49f90814976c68ce7890463a21fd3dc))
* **server:** compare requested claim values' numbers exactly ([f979047](https://github.com/IDFoundry/FAPIgo/commit/f97904718acf88a866921ae1ae1b2a24f8ddbadc))
* **server:** limit the RSA keys of attestation x5c certificates ([45189bc](https://github.com/IDFoundry/FAPIgo/commit/45189bcfba23f75142a55920d1ce042184c9d368))
* **server:** refuse an edited TokenBinding thumbprint or attestation expiry ([6adb4ed](https://github.com/IDFoundry/FAPIgo/commit/6adb4ed0027fe515639864cf5c1255d1cca295b5))
* **server:** refuse invisible and format-character CIBA binding messages ([f518b8e](https://github.com/IDFoundry/FAPIgo/commit/f518b8e617ce74c53a10dcce6d3fccd1a9ec2d9f))
* **server:** say an attestation can't be combined with another client auth method ([5bf9195](https://github.com/IDFoundry/FAPIgo/commit/5bf91958b02b98493578e5dff20426ee5f06ec7f))
* **server:** treat an empty resource as omitted and ignore resource when unsupported ([0faec6a](https://github.com/IDFoundry/FAPIgo/commit/0faec6ae9f0b0f9519053538b89c2ad93460a16e))

## [0.68.0](https://github.com/IDFoundry/FAPIgo/compare/v0.67.2...v0.68.0) (2026-11-01)


### ⚠ BREAKING CHANGES

* **server:** X5CAttesterChain refuses an attestation whose x5c carries, below the signing certificate, a certificate with the subject and public key of the anchor a verified chain ends at, even when it is not byte-identical to the configured anchor. Send x5c as the signing certificate and its intermediates only. See UPGRADING.md for v0.68.0.
* **server:** X5CAttesterChain with the default LeafPolicy refuses an attestation whose signing certificate lists the ISO/IEC 18013-5 mDL JWS or VICAL signer, ISO/IEC TS 23220-4 mdoc document signer or reader, RFC 9336 document signing, or RFC 6187 SSH extended key usage, or that chains only through a CA restricted to such roles. Issue attesters a dedicated certificate, or set LeafPolicy to AnyAttesterLeaf or your own AttesterLeafPolicyFunc. See UPGRADING.md for v0.68.0.

### Bug Fixes

* **client:** send authorization_details without HTML escaping ([9988f69](https://github.com/IDFoundry/FAPIgo/commit/9988f6945a5b08a272b8c1001b13aa51f5f3ed33))
* **extension:** encode RARSet output without HTML escaping ([7b25c0c](https://github.com/IDFoundry/FAPIgo/commit/7b25c0cf632e56c6e8b02c4eff6676a1eaeda7e2))
* **resource:** refuse typed-nil access-token key sources and stores ([4e31c30](https://github.com/IDFoundry/FAPIgo/commit/4e31c30f63740c171e605838262478bd8709bb33))
* **server:** refuse a re-issued or cross-signed anchor in attester x5c ([6ce2b00](https://github.com/IDFoundry/FAPIgo/commit/6ce2b00689be0c1fa4d862b5e5af88dc9fda44e9))
* **server:** refuse more signing roles in DefaultAttesterLeafPolicy ([db7e273](https://github.com/IDFoundry/FAPIgo/commit/db7e2736991e871b8101d5b4c34d00e201406c00))
* **server:** refuse typed-nil trust fields before validating them ([0403b7e](https://github.com/IDFoundry/FAPIgo/commit/0403b7e855213c3d6a09b516970981baa551a59c))

## [0.67.2](https://github.com/IDFoundry/FAPIgo/compare/v0.67.1...v0.67.2) (2026-10-31)


### Bug Fixes

* **client:** refuse a plain-JSON UserInfo response that doesn't decode losslessly ([1cd6fbc](https://github.com/IDFoundry/FAPIgo/commit/1cd6fbcef859db2d51372dfba5ac45edf3129ece))
* **server:** keep authorization_details bytes unescaped when re-encoding ([989e26b](https://github.com/IDFoundry/FAPIgo/commit/989e26bf3d06126de52abdc2728537a2c285c382))
* **server:** refuse client JSON that encoding/json would decode lossily ([6c594f4](https://github.com/IDFoundry/FAPIgo/commit/6c594f4c3a99a33357ea0a8994c743bcb82c8ae9))

## [0.67.1](https://github.com/IDFoundry/FAPIgo/compare/v0.67.0...v0.67.1) (2026-10-31)


### Bug Fixes

* **fapihttp:** refuse a forwarded byte sequence of padding alone ([3ced2c2](https://github.com/IDFoundry/FAPIgo/commit/3ced2c26db86c8422c8e24ef209d14eebb053149))

## [0.67.0](https://github.com/IDFoundry/FAPIgo/compare/v0.66.0...v0.67.0) (2026-10-30)


### Features

* **extension:** judge token-request narrowing with RARDefinition.ValidateNarrowing ([59264ed](https://github.com/IDFoundry/FAPIgo/commit/59264edec394cf2d63a1c9b3c54201b3ee5eb091))

## [0.66.0](https://github.com/IDFoundry/FAPIgo/compare/v0.65.1...v0.66.0) (2026-10-30)


### ⚠ BREAKING CHANGES

* **server:** X5CAttesterChain refuses an attestation whose x5c includes the root or any other trust anchor, with invalid_client. Wallets and Wallet Providers must send x5c as the signing certificate followed by its intermediates only. There is no option to keep the old behaviour.
* **server:** under AssuranceProduction with attestation-based client authentication enabled, server.New refuses a Limits.MaxClientAttestationPoPAge over 5 minutes. Set it to at most 5 minutes, for example 60 seconds, and have clients create a fresh PoP for each request.
* **server:** an attestation signed by an X5CAttesterChain certificate that lists another role's extended key usage, or chains only through a CA restricted to such roles, is now refused with invalid_client. Issue the attester a dedicated attestation signing certificate, or set the chain's LeafPolicy to server.AnyAttesterLeaf{} when the anchors certify nothing but attesters.

### Features

* **extension:** validate client-requested authorization details separately ([5d82f43](https://github.com/IDFoundry/FAPIgo/commit/5d82f436622a239a038be5c3a8c8fe15670aef83))
* **server:** verify a client-less token request's DPoP proof ([d705ae5](https://github.com/IDFoundry/FAPIgo/commit/d705ae54ceb07d3f09b809b31095367875ef4cb6))


### Bug Fixes

* **server:** bound the Client Attestation PoP age under production ([4719050](https://github.com/IDFoundry/FAPIgo/commit/4719050ad9ca05474b4d74cec3bb422548e80dc7))
* **server:** refuse a trust anchor in an attestation's x5c ([e04074b](https://github.com/IDFoundry/FAPIgo/commit/e04074bba863a17cf95985c3396cb87acd1748de))
* **server:** refuse other roles' certificates as attester signers ([028b8a2](https://github.com/IDFoundry/FAPIgo/commit/028b8a2281594254bcb777d46012130fe635f565))

## [0.65.1](https://github.com/IDFoundry/FAPIgo/compare/v0.65.0...v0.65.1) (2026-10-28)


### Bug Fixes

* **server:** recommend a DPoP nonce lifetime now that production uses nonces ([a28ff1b](https://github.com/IDFoundry/FAPIgo/commit/a28ff1befdd57556a45aa38d85b0bcc6c5510a69))

## [0.65.0](https://github.com/IDFoundry/FAPIgo/compare/v0.64.0...v0.65.0) (2026-10-28)


### ⚠ BREAKING CHANGES

* **server:** under AssuranceProduction, server.New and resource.NewVerifier refuse a nil Dependencies.Nonces, and serverresource.NewVerifier refuses a nil Options.Nonces when the server has a nonce store. Add a nonce store shared by every instance and declaring StoreAssurance, with Limits.DPoPNonceLifetime, or decline explicitly with server.NoDPoPNonces{} or resource.NoDPoPNonces{}. See UPGRADING.md.
* fapi.ParseIssuerURL now refuses an issuer with a query component, including an empty one. This applies to a configured issuer and to the issuer a client reads from discovery. Give the issuer without its query, and put anything that tells tenants apart in the path instead.
* **server:** storage.NonceStore replaces Consume and the NonceConsumption input with Lookup and NonceLookup, and Lookup must not retire the nonce it returns. A custom nonce store must rename the method and stop deleting the record on read. memstore.NonceStore is already updated. See UPGRADING.md.
* **federation:** automatic registration refuses an RP whose metadata names an id_token_signed_response_alg or userinfo_signed_response_alg the server doesn't sign with. See UPGRADING.md.
* **federation:** federation.NewAutomaticClientRepository and server.New refuse an AllowedClientAuthMethods listing attest_jwt_client_auth. See UPGRADING.md.
* **federation:** CheckTrustMarkStatus queries only the endpoint in the issuer's own Entity Configuration and refuses a status response older than Limits.MaxTrustMarkStatusAge. See UPGRADING.md.
* **federation:** a Trust Mark delegation, Resolve Response, Trust Mark Status Response or historical keys JWT without a kid header is refused. See UPGRADING.md.
* **federation:** a Client built with NewFromDiscovery from DiscoverViaFederation's metadata refuses to start a flow or refresh tokens after the Trust Chain expires. See UPGRADING.md.
* **federation:** an automatically registered RP authenticating with tls_client_auth or a tls_client_auth_san_* method is refused with invalid_client unless its certificate carries a key of its RP JWK Set. See UPGRADING.md.
* **federation:** server.New and client.New refuse a federation Entity ID that isn't exactly the issuer or client_id. See UPGRADING.md.
* **federation:** the federation statement builders return an error for input they used to sign, listed in UPGRADING.md.
* **federation:** a Trust Chain through an Entity Statement carrying any of these claims or headers no longer resolves. In particular a null metadata parameter, which a metadata policy used to treat as absent, now fails the chain. See UPGRADING.md.
* **client:** VerifyIssuerJWS refuses a JWS whose typ names an explicitly typed kind of JWT, such as at+jwt or logout+jwt, with ErrorInvalidResponse. See UPGRADING.md.
* **keys:** a custom keys.Decrypter that performs the ECDH-ES Concat KDF itself must include UnwrapRequest.AgreementPartyUInfo and AgreementPartyVInfo in its OtherInfo, or it fails to decrypt JWEs whose sender set apu or apv. Decrypters built by keys.NewDecrypter need no change. See UPGRADING.md.
* **client:** BackchannelAuthenticationPending has a new Session field holding slices, so it is no longer comparable with ==. Switch on the result's type, read SlowDown, and poll with Session from then on.
* **client:** client.New refuses a Limits.BackchannelAuthenticationRequestLifetime over 60 minutes when CIBA is configured. Use 60 minutes or less.
* **server:** under NoBackchannelNotifications a client registered for ping delivery is refused with unauthorized_client, and ping is no longer advertised. Register the client for poll, or configure a real BackchannelNotifier such as backchannelhttp.
* **server:** server.New refuses a CIBA configuration whose poll interval or request lifetime is under one second or not a whole number of seconds. Use whole seconds, for example 2 * time.Second.
* **server:** server.New refuses a Limits.PushedRequestLifetime under one second. See UPGRADING.md.
* **server:** Server.SignUserInfoResponse refuses claims without a non-empty string "sub" for a client with public subjects too. Put the client's sub for the user in the claims, as serverresource.UserInfoClaims does. See UPGRADING.md.
* **server:** storage.NewRegisteredClient refuses a redirect URI whose query names code, state, iss, error, error_description, error_uri or response, and client.New refuses such a RedirectURI or an authorization endpoint whose query names client_id or request_uri. A redirect URI's query now reaches the client exactly as registered, followed by the response's parameters. See UPGRADING.md.
* **server:** CompleteAuthorization refuses a GrantedAuthorization with an empty Scope for a request that asked for a scope, and issues no code. Grant at least one requested scope value, or Deny the request. See UPGRADING.md.
* **server:** a token request at the authorization code, refresh token or CIBA grant whose authorization_details is malformed, asks for more than the grant holds, or is sent to a server without Config.RAR is now refused with invalid_authorization_details instead of being ignored. See UPGRADING.md.
* **server:** authorizations in progress at deploy must restart, since request_uri values pushed and interaction handles begun before it are unknown afterwards. A custom TransactionStore must refuse a reference whose ExpiresAt isn't after BeginAuthorizationTransaction.Now without minting the handle, or it fails the new contract subtest; see UPGRADING.md.
* **server:** a client registered with AllowedResources on a server with neither Config.Resources nor a ResourcePolicy is refused with server_error instead of getting issuer-audience tokens, and server.New refuses AutomaticRegistration.AllowedResources without resource indicators. Enable resource indicators or drop the list; see UPGRADING.md.
* **server:** server.New refuses a Config whose Limits.MaxAccessTokenClaimsBytes is zero or negative. Set it, starting from the 6144 RecommendedLimits uses; see UPGRADING.md.

### Features

* **client:** send every call to mTLS endpoint aliases on request ([d390555](https://github.com/IDFoundry/FAPIgo/commit/d3905555bbabf419fdff4fb3a072ca957be9f2b5))
* **fapihttp:** read RFC 9440 forwarded client certificates ([be1f1d6](https://github.com/IDFoundry/FAPIgo/commit/be1f1d6aff2877ecdbb1847ab1081deb40d2602b))
* **resource:** add AuthorizationContext.EndUser ([1f541b2](https://github.com/IDFoundry/FAPIgo/commit/1f541b29145a114d27829f50f6822368dd9edb08))
* **server:** add Config.RequireBindingMessage for CIBA ([e7c4c60](https://github.com/IDFoundry/FAPIgo/commit/e7c4c60560cf26ac72075a5918bd75d57cd303af))


### Bug Fixes

* **client:** accept only a generic typ in VerifyIssuerJWS ([2fac067](https://github.com/IDFoundry/FAPIgo/commit/2fac06719a1dd07e7a1bb37162941ed2fdb3b2ad))
* **client:** cap the CIBA request object lifetime at 60 minutes ([2761aa1](https://github.com/IDFoundry/FAPIgo/commit/2761aa1b612e7f8337cf1940b53dc226aea8a554))
* **client:** compare a refreshed ID token's nonce and aud with the original's ([12c1c69](https://github.com/IDFoundry/FAPIgo/commit/12c1c699fdbf4a730b2b6c327d4c110a5e8b5553))
* **client:** expose an error_uri only as an absolute https URL ([eaa67b2](https://github.com/IDFoundry/FAPIgo/commit/eaa67b22a31c749d30ff6e2cafb662e35d43fc6c))
* **client:** make the GETTING_STARTED client and resource server snippets work as written ([d131868](https://github.com/IDFoundry/FAPIgo/commit/d13186888b6c4ff48746e8793c7b2a9ea1e3c5b2))
* **client:** require openid in a CIBA request's scope ([ef1c6bb](https://github.com/IDFoundry/FAPIgo/commit/ef1c6bbc3f5d1ad38115d5b25d769f918568c5a3))
* **client:** widen the CIBA poll interval by 5 seconds after slow_down ([f8dfc9e](https://github.com/IDFoundry/FAPIgo/commit/f8dfc9e90a36e230b88d5fb952865ee1dc9a478a))
* **federation:** apply metadata policy to scope as a string array ([6438dd7](https://github.com/IDFoundry/FAPIgo/commit/6438dd7427c98f1434431cc66e2f62fe0080b2f7))
* **federation:** follow §8.4 and §8.9 for Trust Mark status and errors ([396fcbc](https://github.com/IDFoundry/FAPIgo/commit/396fcbcf4d6042bb3c9b346359bf1c7e7dbec9a4))
* **federation:** refuse a federation RP's unsupported signing algorithms ([5159761](https://github.com/IDFoundry/FAPIgo/commit/51597617cdb2e9f59c00e65c792dc64609720826))
* **federation:** refuse attest_jwt_client_auth for automatic registration ([568be2a](https://github.com/IDFoundry/FAPIgo/commit/568be2a37650addcaa87848e2a1f9c81506ea463))
* **federation:** refuse Entity Statements that §3.2 says to reject ([1a493f0](https://github.com/IDFoundry/FAPIgo/commit/1a493f0dd13b1bf89c15ec7e83095714141d4a97))
* **federation:** refuse to sign statements OpenID Federation 1.0 forbids ([a1187f8](https://github.com/IDFoundry/FAPIgo/commit/a1187f89c9d842d5d9175388f5b875b49a61270c))
* **federation:** require a federation RP's certificate key in its JWK Set ([0e78914](https://github.com/IDFoundry/FAPIgo/commit/0e78914042fe7dfcb3fbe7695537c03e5789e2df))
* **federation:** require kid on every federation JWT kind ([0c98af9](https://github.com/IDFoundry/FAPIgo/commit/0c98af9c0104aa61ddb679d5ab3a7493e87bad30))
* **federation:** require the Entity ID to be the issuer or client_id ([1ecbafa](https://github.com/IDFoundry/FAPIgo/commit/1ecbafa920262d945c5915914955e638c835d736))
* **federation:** stop a federation-discovered Client at Trust Chain expiry ([53c8b13](https://github.com/IDFoundry/FAPIgo/commit/53c8b13b188047f4b2e059429766f4e8d2ca4fba))
* **keys:** feed JWE apu/apv into the ECDH-ES key derivation ([dcaba61](https://github.com/IDFoundry/FAPIgo/commit/dcaba6181badeaff15f60031c8417158c0fba6a3))
* refuse an issuer URL with a query component ([c177b8c](https://github.com/IDFoundry/FAPIgo/commit/c177b8c8c31eea71779beefaf1666c86e6a60150))
* refuse JOSE headers and JWT claims that aren't valid UTF-8 ([ea3ab6a](https://github.com/IDFoundry/FAPIgo/commit/ea3ab6ad67da6abd66896571eaa96287299644fc))
* refuse NumericDates after year 9999 so a far-future nbf can't read as the past ([f81f83f](https://github.com/IDFoundry/FAPIgo/commit/f81f83f2bd6f2e9e5e08b4b64571e11622230dbe))
* **server:** accept a DPoP nonce for its whole lifetime ([75ce627](https://github.com/IDFoundry/FAPIgo/commit/75ce6275fd7148263ef3f2e29fdf5e48f088e8ec))
* **server:** advertise and accept CIBA ping only with a notifier ([0585639](https://github.com/IDFoundry/FAPIgo/commit/05856398a1d4bcca5b818528e8086088ba951806))
* **server:** answer a request object at the authorization endpoint with request_not_supported ([3ad5900](https://github.com/IDFoundry/FAPIgo/commit/3ad59002ccc14797169194455fe6fe435718e9d7))
* **server:** answer an invalid token at revocation with 200 ([edbcd01](https://github.com/IDFoundry/FAPIgo/commit/edbcd0172ec42e23d61b63a733ba6b3d96430a75))
* **server:** bound access tokens to what the resource server accepts ([1399b9e](https://github.com/IDFoundry/FAPIgo/commit/1399b9e92ef3aaaa3f18c4fbf69609ae69092190))
* **server:** challenge a client authenticating with the Authorization header ([8dea8fc](https://github.com/IDFoundry/FAPIgo/commit/8dea8fcbc1edd50b18845633c85f3d029463ef6b))
* **server:** don't tell a client another client's refresh token is live ([8b0cb64](https://github.com/IDFoundry/FAPIgo/commit/8b0cb6459feebf93990208a641f0bcc656f7f2c5))
* **server:** drop the unreachable pre-instance-key refresh exemption ([31dc934](https://github.com/IDFoundry/FAPIgo/commit/31dc934d8731005db8d0e03413c2100e70da6d91))
* **server:** keep error_description inside RFC 6749's characters and free of request input ([e024814](https://github.com/IDFoundry/FAPIgo/commit/e0248140226b46050785f356b3873651af743d2b))
* **server:** keep the signed UserInfo sub description within RFC 6749 error text ([c2b643c](https://github.com/IDFoundry/FAPIgo/commit/c2b643cea6f761085dd111c91d3937519133c030))
* **server:** narrow a token request's authorization_details to the grant ([a5089be](https://github.com/IDFoundry/FAPIgo/commit/a5089beb684299d06257c3d589440ae50eace31e))
* **server:** publish revocation_endpoint_auth_signing_alg_values_supported ([8d45683](https://github.com/IDFoundry/FAPIgo/commit/8d4568327a0edc7c410606231ac96d79c25bd7f9))
* **server:** read a form-POSTed authorization request ([bb35ff1](https://github.com/IDFoundry/FAPIgo/commit/bb35ff1dd9db38170b97e9b06d2b6743071586f9))
* **server:** recommend a 10-minute request object lifetime ([8abad00](https://github.com/IDFoundry/FAPIgo/commit/8abad00719b9b51f6c0b9094129e35c5c6697a93))
* **server:** refuse a CA attester leaf and check revocation on every path ([2af73b6](https://github.com/IDFoundry/FAPIgo/commit/2af73b6451ba0fc587939fff11deb07f8e112560))
* **server:** refuse AllowedResources while resource indicators are off ([b10dbbb](https://github.com/IDFoundry/FAPIgo/commit/b10dbbbdbfdf2c9dd4ccd41d6bd54d459935d59a))
* **server:** refuse an empty scope grant of a request with a scope ([fec7208](https://github.com/IDFoundry/FAPIgo/commit/fec72082e63f6aa88ee5f5d93bc76ba4dd421eb2))
* **server:** release a requested claim only with the value asked for ([d72bbd0](https://github.com/IDFoundry/FAPIgo/commit/d72bbd09116c263b7bfb2e42c34c20882ad4ac59))
* **server:** require a pushed request lifetime of at least a second ([9d2203b](https://github.com/IDFoundry/FAPIgo/commit/9d2203bf8473eae9cc43ef98561a8df0120d6321))
* **server:** require DPoP nonces or an explicit decline under production ([52e79f1](https://github.com/IDFoundry/FAPIgo/commit/52e79f1d7440b99f3480b154d55c15c056143433))
* **server:** require sub in a signed UserInfo response ([666497d](https://github.com/IDFoundry/FAPIgo/commit/666497d68de60724ecbf3eca12bf5557c5eecb2d))
* **server:** require whole-second CIBA poll interval and request lifetime ([7a8bd34](https://github.com/IDFoundry/FAPIgo/commit/7a8bd340c2412f594bc0606ba2818564576c1d2d))
* **server:** retain a redirect URI's query byte for byte ([2a9ae5e](https://github.com/IDFoundry/FAPIgo/commit/2a9ae5e42dfefb6360a239d2a9594d54766a5829))
* **server:** store pushed requests and interactions under digests ([e12a61f](https://github.com/IDFoundry/FAPIgo/commit/e12a61f45236a29c8501abf62c996891d72f067b))
* **server:** try every matching key for client and attester JWTs ([87d7fae](https://github.com/IDFoundry/FAPIgo/commit/87d7faece10cc64fe8f672b7cb3589c0994d6a69))

## [0.64.0](https://github.com/IDFoundry/FAPIgo/compare/v0.63.0...v0.64.0) (2026-10-28)


### ⚠ BREAKING CHANGES

* **resource:** under AssuranceProduction, resource.NewVerifier refuses NoRevocation, a NoRevocationUntilExpiry over 15 minutes, a MaxDPoPProofAge over 5 minutes, a DPoPNonceLifetime over 15 minutes and a Clock that does not declare resource.ClockAssurance, and serverresource.NewVerifier refuses a production server declining revocation with an AccessTokenLifetime over 15 minutes. At every assurance level it refuses a typed-nil dependency and a NoRevocationUntilExpiry without a positive MaxTokenLifetime.
* **client:** under AssuranceProduction, client.New refuses MaxClockSkew outside 10 to 60 seconds, SessionLifetime over an hour, ClientAssertionLifetime over 5 minutes, MaxIDTokenLifetime over 24 hours, MaxJARMResponseLifetime over 10 minutes, and a Clock that is not SystemClock and does not declare client.ClockAssurance. At every assurance level it refuses a typed-nil dependency, and RecommendedLimits now sets MaxJARMResponseLifetime to 10 minutes.
* **server:** under AssuranceProduction, server.New refuses a MaxDPoPProofAge over 5 minutes, a DPoPNonceLifetime over 15 minutes, a JARMResponseLifetime over 10 minutes, an InteractionLifetime over an hour, and a Clock that is not SystemClock and does not declare server.ClockAssurance or reads more than MaxClockSkew from the system time. At every assurance level it refuses a typed-nil dependency.
* **resource:** resource.Config.ResourceURLs and serverresource.Options.ResourceURLs are required, and resource.VerifyRequestFromHTTP takes only the request. A request whose target is outside the configured URLs is refused, and a DPoP proof's htm must equal the request method exactly. See UPGRADING.md.
* **server:** BuildAuthorizationErrorRedirect returns server_error under AssuranceProduction, so render the LocalErrorResponse locally instead. CompleteAuthorization no longer redirects when the request's redirect URI was removed from the client's registration, or the client no longer resolves, and returns AuthorizationLocalError instead. ExchangeAuthorizationCode refuses a code whose redirect URI is no longer registered with invalid_grant.
* **server:** a refresh token from IssueRefreshToken is refused with unauthorized_client once its grant type is no longer one of Config.AdditionalGrantTypes. A refresh token with no recorded grant type, which includes every one IssueRefreshToken issued before this release, CIBA refresh tokens from before v0.54.0 and authorization code refresh tokens from before v0.52.0, is refused with invalid_grant, and the client must obtain a new grant.
* **server:** a request carrying Client Attestation headers together with a client_assertion or client_assertion_type form parameter is now refused with invalid_request instead of being authenticated by the attestation. Send one client authentication method per request.

### Features

* **keys:** add production client key sources and a ClientKeySource contract ([05304e2](https://github.com/IDFoundry/FAPIgo/commit/05304e28b4e7f6089391c9258b892d19fd6b9bcf))
* **server:** end an interaction without a redirect, show its redirect URI, and refuse framing of authorization pages ([eb8ee4d](https://github.com/IDFoundry/FAPIgo/commit/eb8ee4d4af380f7a72e5c48b5ac8deee3f104a3e))


### Bug Fixes

* **client:** bind an authorization session to the client ID that began it ([c921d19](https://github.com/IDFoundry/FAPIgo/commit/c921d19aaa96ac7b06e820ed120ea8d7447a6263))
* **client:** bound clock skew and lifetimes and require a system clock in production ([6bd1520](https://github.com/IDFoundry/FAPIgo/commit/6bd15209ee8b6dba3055241c7967a01691aafaad))
* **resource:** build the DPoP target from configured resource URLs ([fd77a81](https://github.com/IDFoundry/FAPIgo/commit/fd77a81dde11e0130a5b0b7997b99eda40fc00f0))
* **resource:** refuse NoRevocation and bound DPoP windows and the clock in production ([7b99f67](https://github.com/IDFoundry/FAPIgo/commit/7b99f67668d0fb67d585fb09fbfea8934312f383))
* **server:** bind a CIBA auth_req_id to the client instance and dpop_jkt before polling ([b57cb56](https://github.com/IDFoundry/FAPIgo/commit/b57cb56ea5943d50595bf967e57c6b024f6434fd))
* **server:** bound DPoP, JARM and interaction lifetimes and require a system clock in production ([f754606](https://github.com/IDFoundry/FAPIgo/commit/f754606593e714ff4741895fc1edb9fdec39e0ad))
* **server:** re-check an embedder grant's type on refresh ([456f9be](https://github.com/IDFoundry/FAPIgo/commit/456f9be430f74b063fc25eda56acad18ecdb0f71))
* **server:** refuse a request carrying more than one client authentication method ([6c70fde](https://github.com/IDFoundry/FAPIgo/commit/6c70fde9dbb003355933efe7846a69d65df6ba24))
* **server:** refuse pre-authentication error redirects in production and redirects to a deregistered redirect URI ([d252c7d](https://github.com/IDFoundry/FAPIgo/commit/d252c7d9124b7e9e79cfb9cec74e16974bda6566))

## [0.63.0](https://github.com/IDFoundry/FAPIgo/compare/v0.62.0...v0.63.0) (2026-10-28)


### ⚠ BREAKING CHANGES

* **server:** a request object or CIBA signed request carrying a sub claim is now refused, from every client. A client assertion carrying an authorization or CIBA request claim (response_type, scope, state, nonce, login_hint and the like) is refused with invalid_client. Client assertions, request objects and CIBA requests share one replay namespace, so a jti a client reuses across them is refused as a replay. A core request-object or CIBA request parameter of the wrong JSON type, or an empty dpop_jkt, is refused at PAR with invalid_request_object and at the CIBA endpoint with invalid_request. See UPGRADING.md.
* **server:** extension.NewRegistry refuses a ReturnInTokenClaims definition under a reserved token claim name, including roles, groups, entitlements, act, may_act, events, code, state and error and the names server.New refused before. GrantedAuthorization.IDTokenClaims refuses code, state and error. SignUserInfoResponse refuses events, _claim_names, _claim_sources, sub_jwk, azp, nonce, the hashes, code, state and error. JWTAccessTokens refuses events, _claim_names, _claim_sources and sub_jwk in its claims. The client refuses ID tokens, JARM responses and signed UserInfo responses whose typ is neither absent nor JWT, and JARM responses carrying an ID token claim. See UPGRADING.md.
* **server:** authorization codes are stored under a new digest, so a code issued before the upgrade and exchanged after it is refused with invalid_grant, and anything computing a code's digest outside the server must follow. storage.TestGrantStoreContract now fails a store that keys codes and refresh tokens by digest alone in one table; such a store must add the kind to its key. See UPGRADING.md.
* a URL with a non-ASCII host is refused by fapi.ParseIssuerURL, ParseEndpointURL and ParseRedirectURL, by the server's pushed authorization request and by client.ResourceClient.Do, and a DPoP proof whose htu has one never verifies. Give an internationalized domain name in its xn-- A-label form. See UPGRADING.md.
* **jose:** an RSA JWK with a public exponent other than 65537 is refused everywhere, and an RSA key over 4096 bits is refused in a DPoP proof or attestation PoP and skipped in a client JWK Set or a federation entity's keys, a Trust Anchor's configured JWKS included. Re-key such clients, attesters and entities with a 2048 to 4096-bit RSA key and exponent 65537, or an EC P-256 or Ed25519 key. See UPGRADING.md.

### Bug Fixes

* **canonical:** make URI idempotent for a // path after a scheme ([b4d3ffe](https://github.com/IDFoundry/FAPIgo/commit/b4d3ffeeea846ede142695088894f8cfad5ed177))
* **client:** send response_mode=jwt under message signing ([2f75508](https://github.com/IDFoundry/FAPIgo/commit/2f755082d6fb497f711a4a9817ba59a189998406))
* compare hosts and schemes in ASCII case only, and refuse non-ASCII hosts ([b6280ec](https://github.com/IDFoundry/FAPIgo/commit/b6280ecd9b914731e5ee6940546e01af7cf57639))
* **jose:** limit caller-supplied RSA keys to 4096 bits and exponent 65537 ([dfeb5f9](https://github.com/IDFoundry/FAPIgo/commit/dfeb5f9db63ca874c29d97f3068bd1e6a6e91ad0))
* **server:** keep authorization codes and refresh tokens apart ([3067b14](https://github.com/IDFoundry/FAPIgo/commit/3067b1453ee59043b873d57ef285d58de023ae14))
* **server:** keep client-signed JWT kinds apart and type request-object parameters ([bdc6325](https://github.com/IDFoundry/FAPIgo/commit/bdc63251bd86403c29b1cad34e5cbb3d12cd01d4))
* **server:** reserve claim names with one policy across every claim source ([27c55b2](https://github.com/IDFoundry/FAPIgo/commit/27c55b2f70a9899243a12dfcee3684dee611baf8))

## [0.62.0](https://github.com/IDFoundry/FAPIgo/compare/v0.61.0...v0.62.0) (2026-10-27)


### ⚠ BREAKING CHANGES

* **server:** a ClientCertificateRevocation now wraps ErrCertificateRevoked for a revoked certificate; any other error answers server_error (500) instead of invalid_client (401). ClientCertificateCRLs does this already, so only custom implementations change, and a missing or stale CRL now answers server_error. See UPGRADING.md.
* **server:** X5CAttesterChain needs a Revocation; pass NoClientCertificateRevocationCheck{} to keep the previous behavior. Under AssuranceProduction, attestation-based client authentication needs Dependencies.ClientAttestationStatus, or NoClientAttestationStatusCheck{} to decline. See UPGRADING.md.

### Features

* **server:** check client attestation status and attester certificate revocation ([50b85bc](https://github.com/IDFoundry/FAPIgo/commit/50b85bcf7849c42ebc1bb6a9c53c4d30d82fed42))


### Bug Fixes

* **server:** tell a revoked certificate from an undecided revocation check ([b645991](https://github.com/IDFoundry/FAPIgo/commit/b645991b07294d6e7dd1b1a26f3b91c99bbe7848))

## [0.61.0](https://github.com/IDFoundry/FAPIgo/compare/v0.60.0...v0.61.0) (2026-10-26)


### ⚠ BREAKING CHANGES

* **resource:** resource.NewVerifier under AssuranceProduction refuses a Limits.MaxClockSkew under 10 seconds or over 60 seconds. Development assurance is unchanged, and serverresource.NewVerifier inherits the server's already-bounded value.
* **client:** RevokeToken takes a client.TokenSet instead of a fapi.Secret and refuses a set from another issuer or with no recorded issuer. TokenSetSealer.Seal refuses a set with no recorded issuer. ExchangeCode refuses a response another Client validated. Under AssuranceProduction, client.New refuses CallbackBindingDeviceLocalStore unless the redirect URI is loopback http to 127.0.0.1 or [::1] or a private-use URI scheme. See UPGRADING.md.
* **server:** under AssuranceProduction, server.New now refuses a ClientCertificateTrust of NoClientCertificateChainTrust, by value or pointer. A deployment whose TLS termination verifies client certificate chains passes ClientCertificateChainVerifiedUpstream instead, which behaves the same; otherwise pass TrustedClientCAs, or NoPKIClientAuthentication when no client uses tls_client_auth. See UPGRADING.md.
* resource.NewOpaqueAccessTokens takes the issuer as a second argument and NewVerifier refuses an OpaqueAccessTokens without an Issuer. Opaque access tokens issued before this release, and records written before v0.58.0 (in practice refresh tokens issued before 2026-10-20), are refused, so their users must authorize again. With an Audience set, an opaque token record without an audience is refused. server.OpaqueAccessTokens refuses to issue without an issuer. A custom resource.AccessTokenResolver must report the issuer of any token carrying a grant_id or code_grant_id claim, or Verify answers 500. Revocation store keys for grants now contain the issuer URL. See UPGRADING.md.
* **server:** a client registered with AllowedResources no longer gets issuer-audience access tokens when resource indicators are enabled. With a single entry, a request naming no resource is for that resource; with several, it fails with invalid_target. Such a client that calls the UserInfo endpoint must list the issuer identifier in its AllowedResources (and the server must accept it as a resource), then name a resource in every request. See UPGRADING.md.
* **federation:** a statically registered client is authenticated only with keys from Dependencies.ClientKeys, never with ones its federation metadata publishes, and a federation client only with its federation keys. Automatic registration no longer registers a client authentication method or assertion algorithm outside a superior's policy on token_endpoint_auth_method or token_endpoint_auth_signing_alg, refuses an empty token_endpoint_auth_methods_supported or token_endpoint_auth_signing_alg_values_supported, and refuses an empty string for any string parameter it reads. See UPGRADING.md.

### Features

* **keys:** bind a JWKSIssuerKeySource to its issuer ([476bfd4](https://github.com/IDFoundry/FAPIgo/commit/476bfd4c67650885c70de7b1e600abc74a26099e))
* **resource:** add AuthorizationContext.GrantID and CodeGrantID ([d3c3eef](https://github.com/IDFoundry/FAPIgo/commit/d3c3eef8849c7e07df76bf8459571c5545303d6f))
* **server:** show and narrow resources at consent; confine federation clients' resources ([593801c](https://github.com/IDFoundry/FAPIgo/commit/593801c20f76293e7e8885896751bde4f0d9c80c))


### Bug Fixes

* bump Go toolchain to 1.26.10 for GO-2026-6809 ([a685dc5](https://github.com/IDFoundry/FAPIgo/commit/a685dc569511f0492df6c9bf8729f2d5c958d303))
* **client:** bind CIBA sessions to the client that began them ([b58eb5d](https://github.com/IDFoundry/FAPIgo/commit/b58eb5d345471123f0db210e1c60558b70bde086))
* **client:** bind code exchange, revocation and sealing to the issuer ([d83df91](https://github.com/IDFoundry/FAPIgo/commit/d83df9114bef9d484f5b7b8f89dc2471e2f3f5a7))
* **client:** bound cached DPoP nonces and forget one a request was refused for ([58b99ea](https://github.com/IDFoundry/FAPIgo/commit/58b99ea44e3543a2e2b18e877411d2f4beb759e8))
* **client:** refuse a DPoP request whose path its htu would normalize ([452fcab](https://github.com/IDFoundry/FAPIgo/commit/452fcabc7724e81e12de60960245d73370c428ec))
* complete the per-issuer store backstop for access tokens, old records and grant revocation ([dd9c3c1](https://github.com/IDFoundry/FAPIgo/commit/dd9c3c15ce5b833ff92f1ef4b40d49ee6f3c383d))
* **extension:** refuse authorization_details with a second top-level value ([eceefde](https://github.com/IDFoundry/FAPIgo/commit/eceefde9d26371d8cb41cd5bd6c2cacf2a8bab26))
* **federation:** keep static client keys, RP choices and empty values within policy ([15606f7](https://github.com/IDFoundry/FAPIgo/commit/15606f702d2b845c613ad82de811537269e9cf50))
* refuse JOSE and metadata JSON with a second top-level value ([8d41a12](https://github.com/IDFoundry/FAPIgo/commit/8d41a12262f527b6dc47733a583c1ae5e9504bad))
* **resource:** describe a credential-binding failure as an invalid token ([144564b](https://github.com/IDFoundry/FAPIgo/commit/144564b846eeb9b0d7e822f0fb0ac9957fae9778))
* **resource:** hold MaxClockSkew to 10-60 seconds under production ([d63e6ec](https://github.com/IDFoundry/FAPIgo/commit/d63e6ec20af6491979b8385f5452ffdad4aded45))
* **server:** bind attested authorization codes to the client instance; re-check grant types ([d6bcaad](https://github.com/IDFoundry/FAPIgo/commit/d6bcaad796e9778126f31acb880e35bb4ea2be96))
* **server:** confine requests naming no resource to the client's AllowedResources ([b289a81](https://github.com/IDFoundry/FAPIgo/commit/b289a81b8c73a8ee0f007ccdf680684d253dff90))
* **server:** read client_id one way for an embedder's attested client ([54c160c](https://github.com/IDFoundry/FAPIgo/commit/54c160c009c7cf46c917416e0de49ac50131357e))
* **server:** refuse NoClientCertificateChainTrust under production assurance ([cb9e739](https://github.com/IDFoundry/FAPIgo/commit/cb9e739304c28dfbceaafb7348e0608d4d7df9f6))
* tighten iat, JWE zip, private-member and UserInfo typ checks ([d379bfa](https://github.com/IDFoundry/FAPIgo/commit/d379bfa98ad72a7b1426b19727d4e384760d6103))

## [0.60.0](https://github.com/IDFoundry/FAPIgo/compare/v0.59.0...v0.60.0) (2026-10-20)


### Features

* **resource:** add Verifier.IssueDPoPNonce ([10ebbdc](https://github.com/IDFoundry/FAPIgo/commit/10ebbdc0774c0d03b650a5b2a4b834e6becbb641))

## [0.59.0](https://github.com/IDFoundry/FAPIgo/compare/v0.58.0...v0.59.0) (2026-10-20)


### Features

* **client:** add ResourceClient.UseDPoPNonce ([c53ed48](https://github.com/IDFoundry/FAPIgo/commit/c53ed48f473bd309f35fca9cf777338f47723107))
* **fapihttp:** return a fetch's response headers, and send Accept-Language ([5d544b9](https://github.com/IDFoundry/FAPIgo/commit/5d544b90ba786c073700c5453f8bdab65837c7ba))

## [0.58.0](https://github.com/IDFoundry/FAPIgo/compare/v0.57.1...v0.58.0) (2026-10-20)


### ⚠ BREAKING CHANGES

* **fapihttp:** a fapihttp.NewClient client no longer connects to a server that offers, under TLS 1.2, only cipher suites other than the four ECDHE AES-GCM ones.
* client.NewTokenSetSealer, client.NewBackchannelSessionSealer, client/sessioncookie and server/interactioncookie refuse a key made entirely of printable text. Generate keys with crypto/rand and decode an encoded key before passing it.
* **server:** with Config.Federation.EntityID set, server.New refuses a Dependencies.Keys whose federation entity signing key is also one of the server's protocol signing keys. Give keys.FederationEntitySigning its own key.
* **client:** client.New refuses Limits.RequestObjectLifetime over 60 minutes for a client that signs request objects.
* **client:** under AssuranceProduction, client.New refuses Config.AuthorizationResponseIssPolicy TolerateAbsentAuthorizationResponseIss. Set RequireAuthorizationResponseIss.
* **client:** under AssuranceProduction, client.New refuses Config.CallbackBinding CallbackBindingDeviceLocalStore when Dependencies.Sessions declares CrossInstanceConsistent. A web client uses CallbackBindingSessionHandle.
* **client:** a Scope element holding more than one scope, such as "openid profile", is now refused with invalid_request. Pass each scope as its own element.
* **resource:** under AssuranceProduction, resource.NewVerifier refuses an OpaqueAccessTokens with no Audience. Set it to this resource server's identifier, or to the authorization server's issuer when clients name no resource indicator.
* **server:** under NoClientCertificateChainTrust, automatic registration no longer registers tls_client_auth or its SAN variants unless AutomaticRegistration.AllowedClientAuthMethods names them, so an RP offering only those methods is no longer registered. A deployment whose TLS termination verifies client certificate chains lists the methods it accepts there.

### Features

* **client:** add Config.RequireSignedUserInfo ([4caef6f](https://github.com/IDFoundry/FAPIgo/commit/4caef6f42110ba1392a7ea6779f317e5909c385c))
* **client:** follow the authorization server's attestation challenges ([091fc13](https://github.com/IDFoundry/FAPIgo/commit/091fc13a661b1ad7aa27869c2aa2efab4f380e24))
* **server:** accept draft-12 client attestations and enforce its client_id, freshness and binding rules ([c7e764f](https://github.com/IDFoundry/FAPIgo/commit/c7e764f09d79cfe618d480d37cdb8575b59507b4))
* **server:** add Config.MutualTLSAtEndpoints, and don't advertise tls_client_auth under NoPKIClientAuthentication ([14d432f](https://github.com/IDFoundry/FAPIgo/commit/14d432f65240cd7aeac20eaf59c5134fe9704cdf))


### Bug Fixes

* **client:** cap a CIBA interval instead of letting it overflow ([386434a](https://github.com/IDFoundry/FAPIgo/commit/386434a6dfb41c0636c547127f9ad31cdc0f28df))
* **client:** keep the authorization endpoint's own query in the authorization URL ([7ca5773](https://github.com/IDFoundry/FAPIgo/commit/7ca5773cfae77c7fac24be8ad7dad714d19f91df))
* **client:** record the requested scope when a token response omits it ([984009f](https://github.com/IDFoundry/FAPIgo/commit/984009f02cc566611d3bb042b959a8bf1b519ab8))
* **client:** refuse a request object lifetime over 60 minutes ([075f3eb](https://github.com/IDFoundry/FAPIgo/commit/075f3ebabff62af827b763ad8cb43d4edd42a545))
* **client:** refuse a Scope element that isn't one scope-token ([fab4b93](https://github.com/IDFoundry/FAPIgo/commit/fab4b93df77976b0b08379772f2a162cc0a957cf))
* **client:** refuse an authorization extension named for a reserved parameter ([65e2ac7](https://github.com/IDFoundry/FAPIgo/commit/65e2ac7991f84dde59596a159180dca37c753f58))
* **client:** refuse another issuer's token set at UserInfo and protected resources ([0ec01d9](https://github.com/IDFoundry/FAPIgo/commit/0ec01d9b43f6966f1cc988f18d44064c88d7fa2c))
* **client:** refuse CallbackBindingDeviceLocalStore over a shared sessions store in production ([658e04f](https://github.com/IDFoundry/FAPIgo/commit/658e04f0011c8400b5eed272299eb5001b3d5054))
* **client:** refuse TolerateAbsentAuthorizationResponseIss under production assurance ([7aec52f](https://github.com/IDFoundry/FAPIgo/commit/7aec52fa08e13d86cb8519d90f0f822f825bf3af))
* **client:** reuse a server's DPoP nonce by default ([d05045d](https://github.com/IDFoundry/FAPIgo/commit/d05045dcf22020cc4af5b59604f942c67f9d302e))
* **client:** use the userinfo mTLS alias, and apply aliases in NewFromDiscovery ([a9a8dc5](https://github.com/IDFoundry/FAPIgo/commit/a9a8dc5439da05b9270ec2b929be3f9123eb9264))
* **conformance:** write resource errors with the resource package's own challenge ([52bd48c](https://github.com/IDFoundry/FAPIgo/commit/52bd48cab5b6b70d7f66a67fe93883df7ff58d44))
* **fapihttp:** offer only the ECDHE AES-GCM cipher suites under TLS 1.2 ([8660a92](https://github.com/IDFoundry/FAPIgo/commit/8660a92e47ffc128f5762b48ff5bf7debc60b7fa))
* **federation:** don't let null or empty RP metadata meet an essential policy ([cf067f6](https://github.com/IDFoundry/FAPIgo/commit/cf067f68f85b6e51484c3394cfe0bff6821c919d))
* **federation:** don't let the first caller's cancellation fail a shared automatic registration ([557ed49](https://github.com/IDFoundry/FAPIgo/commit/557ed49a786e175b5c8e7f37b39cc5fe720f3188))
* **federation:** refuse a parsed statement carrying a claim its kind may not ([aae9a6a](https://github.com/IDFoundry/FAPIgo/commit/aae9a6a1549f2a4a32a63a0c4a6a0314b23c6ff5))
* **federation:** refuse a resolve request naming a Trust Anchor the Resolver doesn't trust ([f19be8f](https://github.com/IDFoundry/FAPIgo/commit/f19be8f0d33a3247c4876df6ef7fb658d16187c1))
* **federation:** refuse a trust mark whose delegation has no owner to validate it against ([91e89fb](https://github.com/IDFoundry/FAPIgo/commit/91e89fb76d24ef4dc570c719e24972338f0817e3))
* **federation:** refuse to publish private key material in a statement's jwks ([4d36510](https://github.com/IDFoundry/FAPIgo/commit/4d36510cf9ac2e0217c96baca83dfbedc5368a99))
* normalise a DPoP proof's htu path before comparing it ([c202414](https://github.com/IDFoundry/FAPIgo/commit/c202414711b9fa6a5fe8fa3fac18d060ac13517a))
* refuse a sealing key made entirely of printable text ([39fc891](https://github.com/IDFoundry/FAPIgo/commit/39fc8915a700e3a563559507ffedc81cab695382))
* refuse JWTs dated in the future and allow clock skew on their lifetime ([63df91e](https://github.com/IDFoundry/FAPIgo/commit/63df91e765648e3c1f3ac3861559bbda927c77d7))
* **resource:** accept more than one space after the Authorization scheme ([b6e038c](https://github.com/IDFoundry/FAPIgo/commit/b6e038cd0eb3c9d72cc6b91f89cff171398dae7a))
* **resource:** require OpaqueAccessTokens.Audience under production assurance ([ee72139](https://github.com/IDFoundry/FAPIgo/commit/ee7213969f0606efc7c817ada383f29d1d108c79))
* **resource:** send the next DPoP nonce with an insufficient_scope error ([913a647](https://github.com/IDFoundry/FAPIgo/commit/913a647389d681e545b5b5773a5fbec1d801cf2a))
* **server:** accept a CIBA request's DPoP proof naming the endpoint's mTLS alias ([e29ba9b](https://github.com/IDFoundry/FAPIgo/commit/e29ba9b24b23a1d2acc0df5c918c24161eabbdd1))
* **server:** accept a request object typed "JWT" ([1a4262b](https://github.com/IDFoundry/FAPIgo/commit/1a4262bf8d568eb08cbb59e910e52aafb15aa6ab))
* **server:** add NoPKIClientAuthentication and use it where no client uses tls_client_auth ([7a4b7fd](https://github.com/IDFoundry/FAPIgo/commit/7a4b7fd723a08c59da993005fd38a5e67af21832))
* **server:** answer malformed or unsupported authorization_details with invalid_authorization_details ([30f8a45](https://github.com/IDFoundry/FAPIgo/commit/30f8a451a9be5ed79def1ff7112b60c38b67fcd5))
* **server:** answer revocation of an opaque access token with unsupported_token_type ([8f4fda2](https://github.com/IDFoundry/FAPIgo/commit/8f4fda2224585599ca049b3572bb292aeff083c1))
* **server:** bound and linearise the authorization request's prompt ([4cdd0a3](https://github.com/IDFoundry/FAPIgo/commit/4cdd0a347ea72c7ea5962b8284f792b55ab1625c))
* **server:** don't panic in CIBA calls when CIBA isn't configured ([f280c13](https://github.com/IDFoundry/FAPIgo/commit/f280c138e710d40c091306c67983428b23576af6))
* **server:** ignore claims a client assertion carries beyond the ones it reads ([4abe326](https://github.com/IDFoundry/FAPIgo/commit/4abe3265e5d634d39c3902739840bc3d8b8937ca))
* **server:** ignore client_notification_token from a poll-mode CIBA client ([6e91878](https://github.com/IDFoundry/FAPIgo/commit/6e9187848aa1815b39ece864d806167af0ab3658))
* **server:** mark PAR, CIBA and error responses uncacheable, and omit an empty scope ([ec5f073](https://github.com/IDFoundry/FAPIgo/commit/ec5f07324fed59be3966b07ca516c970ae25cdb2))
* **server:** match a form request's media type case-insensitively and whole ([716327a](https://github.com/IDFoundry/FAPIgo/commit/716327af210496fde9676eb47df1df974a30c589))
* **server:** record the issuer in stored requests and grants, and refuse another issuer's ([202d008](https://github.com/IDFoundry/FAPIgo/commit/202d0085ee1cfb77bf31bdfa6c1068665b924b5a))
* **server:** refuse a federation entity key that is also a protocol key ([114fb8a](https://github.com/IDFoundry/FAPIgo/commit/114fb8a01ad7e75c269f9c5d3753840ed5347240))
* **server:** refuse a response_mode the server won't answer in ([01781de](https://github.com/IDFoundry/FAPIgo/commit/01781de499ee912db5494bfc499a8a5e45b307c2))
* **server:** refuse a response_type other than code as unsupported_response_type ([ab86aec](https://github.com/IDFoundry/FAPIgo/commit/ab86aec67e2efd67a6b4c2be8edc282de3cb9a90))
* **server:** register tls_client_auth automatically only when its chain is verified ([4a91d2a](https://github.com/IDFoundry/FAPIgo/commit/4a91d2a6f897f84b40ff24cdce4b8cceab106550))
* **server:** require client_id in an automatically registered client's request object ([76c61e4](https://github.com/IDFoundry/FAPIgo/commit/76c61e43777d9f7d7b7d1e10e93d565b4b533421))
* **serverresource:** never ask the claims source about an empty subject at UserInfo ([ed50c72](https://github.com/IDFoundry/FAPIgo/commit/ed50c72a2176ff72744085a7217f88f92756a5ac))
* **server:** send a fresh DPoP nonce with a token error once the request's nonce is spent ([2839202](https://github.com/IDFoundry/FAPIgo/commit/28392023f1c256c352cc5d0848ace74d4324a5e4))
* **server:** treat a form parameter sent without a value as omitted ([a8d115e](https://github.com/IDFoundry/FAPIgo/commit/a8d115ec1b63dfd8d0a5c25d496847308a322cd3))

## [0.57.1](https://github.com/IDFoundry/FAPIgo/compare/v0.57.0...v0.57.1) (2026-10-17)


### Bug Fixes

* **client:** check resource indicators as the server does ([11dfb70](https://github.com/IDFoundry/FAPIgo/commit/11dfb70dd3f2053034a9b171d029e18e1b355253))
* **server:** refuse a resource indicator that JSON decoding would alter ([aa03999](https://github.com/IDFoundry/FAPIgo/commit/aa0399963dd4b229e712ba10bd10a7c5916b91f9))

## [0.57.0](https://github.com/IDFoundry/FAPIgo/compare/v0.56.0...v0.57.0) (2026-10-15)


### ⚠ BREAKING CHANGES

* **server:** TokenEndpointRequest.Parameters() no longer includes resource, even when the client sent a single one; read it with TokenEndpointRequest.Resources() instead.

### Features

* **client:** send RFC 8707 resource indicators ([a236898](https://github.com/IDFoundry/FAPIgo/commit/a236898a18c49a4389ffb16cbd8e1ce22683e405))
* **client:** send RFC 8707 resource indicators on a client credentials token request ([634a837](https://github.com/IDFoundry/FAPIgo/commit/634a8378ad6ace3918586589010635319ac1ffc0))
* **fapihttp:** let a fetch or post set its Accept header ([0615989](https://github.com/IDFoundry/FAPIgo/commit/0615989b270b3452f7d7d536c6b6698ff5bf3dad))
* **resource:** refuse access tokens issued for another resource server ([1fbde15](https://github.com/IDFoundry/FAPIgo/commit/1fbde1547b1b124c6deb055519b9aebd17d5461d))
* **server:** issue audience-restricted access tokens for RFC 8707 resource indicators ([0eb1e1e](https://github.com/IDFoundry/FAPIgo/commit/0eb1e1e7b6531af6ee57c33298d560d6e0f20de6))


### Bug Fixes

* **server:** re-check a grant's resource indicators at every token it issues ([bc95972](https://github.com/IDFoundry/FAPIgo/commit/bc95972cf91b517d344e80a40c943db838a5cf4d))

## [0.56.0](https://github.com/IDFoundry/FAPIgo/compare/v0.55.0...v0.56.0) (2026-10-14)


### ⚠ BREAKING CHANGES

* **server:** under server.AssuranceProduction, server.New refuses a Dependencies.FederationHTTP fetcher built over anything other than the *http.Client fapihttp.NewClient returned (or a copy of it) with its transport unchanged. Build it with fapihttp.New over fapihttp.NewClient's client. See UPGRADING.md for v0.56.0.
* **keys:** keys.JWKSIssuerKeySource no longer declares LiveFetchHardened when its fapihttp.Client wraps anything other than the *http.Client fapihttp.NewClient returned (or a copy of it) with its transport unchanged, so AssuranceProduction refuses such a source wherever it requires LiveFetchHardened (client.Dependencies.IssuerKeys, resource JWT issuer keys, and the server's key sources). Build the fetcher with fapihttp.New over fapihttp.NewClient's client. See UPGRADING.md for v0.56.0.
* **client:** under client.AssuranceProduction, client.New refuses a Dependencies.HTTP that isn't the *http.Client fapihttp.NewClient returned (or a copy of it) with its transport unchanged, and one built with a loopback exception. Build it with fapihttp.NewClient, and give a mutual TLS client certificate as fapihttp.TransportConfig.Certificates. See UPGRADING.md for v0.56.0.

### Features

* **client:** require fapihttp.NewClient's hardened client in production ([73347df](https://github.com/IDFoundry/FAPIgo/commit/73347df5dedaad2cbf25721c7a1cfa0058c65e12))
* **fapihttp:** recognise NewClient's hardened client, and set client certificates at construction ([0092c97](https://github.com/IDFoundry/FAPIgo/commit/0092c970fdc00217ab88b3bae36ef669117bfc70))
* **fapihttp:** report whether a fetcher's transport is hardened ([f577808](https://github.com/IDFoundry/FAPIgo/commit/f577808ad75a240d4bb21fa07ffafe1f72b815ff))
* **keys:** declare a JWKS source hardened only over NewClient's transport ([e642572](https://github.com/IDFoundry/FAPIgo/commit/e6425727cd3b2848af7fbca7cf79d2404e1267fd))
* **server:** require a hardened federation fetcher in production ([927de65](https://github.com/IDFoundry/FAPIgo/commit/927de65a32382e65cd660a582068d99bb838234d))


### Bug Fixes

* **fapihttp:** copy the host lists NewClient and New are given ([41fb6ba](https://github.com/IDFoundry/FAPIgo/commit/41fb6bae49aae0f04312b5d0d179ac032670e77c))
* **fapihttp:** refuse another RoundTripper for https or http on NewClient's transport ([0bd6c4d](https://github.com/IDFoundry/FAPIgo/commit/0bd6c4d67ae6bd6891cf29eca9810efd51ef691a))
* **fapihttp:** refuse more TLS weakenings, and add TransportConfig.RootCAs ([7094e32](https://github.com/IDFoundry/FAPIgo/commit/7094e320216ce4c5c9f1366953da3839af59ca64))
* **fapihttp:** tell one NewClient transport's dialer from another's ([5b51e96](https://github.com/IDFoundry/FAPIgo/commit/5b51e96373dc936f14bc8a4bbe5382a3b392ef75))

## [0.55.0](https://github.com/IDFoundry/FAPIgo/compare/v0.54.0...v0.55.0) (2026-10-13)


### ⚠ BREAKING CHANGES

* **resource:** resource.AuthorizationContext's Subject field is renamed InternalSubject. Its value is unchanged. Rename the uses, then make sure anything returned to a client uses ClientSubject. See UPGRADING.md for v0.55.0.
* **federation:** an automatically registered Relying Party whose metadata asks for a subject_type the server doesn't issue (pairwise, while the server issues only public subjects) is no longer registered, rather than given public subjects. A pairwise one must have redirect URIs on one https host and no sector_identifier_uri. See UPGRADING.md for v0.55.0.
* server.New refuses a Config whose Subjects is zero, unless OAuthOnly is set. Set Config.Subjects to server.PublicSubjects() to keep every sub as before; no deriver, key or client change is needed. See UPGRADING.md for v0.55.0.

### Features

* **federation:** honour or refuse an automatically registered RP's subject_type ([790f123](https://github.com/IDFoundry/FAPIgo/commit/790f12327cf00ceab3a44631fc9009c63784f9f5))
* **pairwise:** add NewMapping, a reversible deriver over a PairwiseSubjectStore ([f797667](https://github.com/IDFoundry/FAPIgo/commit/f797667cd4f843268f0c7c56e4e53c4621676e0f))
* **pairwise:** add NewReversible, a reversible pairwise deriver ([795b742](https://github.com/IDFoundry/FAPIgo/commit/795b74291768148aaaaf223f813d76a302ec223f))
* **pairwise:** always draw mapping bodies from crypto/rand ([3f5dce7](https://github.com/IDFoundry/FAPIgo/commit/3f5dce7b2bbaccd8c5c9e71a479979bad32141d9))
* **pairwise:** let the one-way deriver's key stay in an HSM or KMS ([ba2d13d](https://github.com/IDFoundry/FAPIgo/commit/ba2d13d6de3331ef67b0d70fb4f7cb0436f24ecc))
* **pairwise:** let the reversible deriver's keys stay in an HSM or KMS ([df85eed](https://github.com/IDFoundry/FAPIgo/commit/df85eeda3f2ae93a2914cf36ec4bd88b6a98ba78))
* require Config.Subjects and add the pairwise package ([bb04e22](https://github.com/IDFoundry/FAPIgo/commit/bb04e228cfe6bcb53ee47d91975e369878171248))
* **resource:** let one-way pairwise deployments resolve subjects through their own mapping ([f103e16](https://github.com/IDFoundry/FAPIgo/commit/f103e16da4edcea508521854029e5ba443acefc0))
* **resource:** rename AuthorizationContext.Subject to InternalSubject and let outside resource servers skip pairwise lookups ([5d6d222](https://github.com/IDFoundry/FAPIgo/commit/5d6d222a47e4dbb6a9d008e54ccbd7256e952d09))
* **server:** derive and keep each grant's client subject ([2662661](https://github.com/IDFoundry/FAPIgo/commit/26626617eea71c4ba56c3e6fbfc60bd007c6e05a))
* **server:** issue pairwise subjects in access tokens and at resource servers ([4cc9db0](https://github.com/IDFoundry/FAPIgo/commit/4cc9db048ca782459e1c80978f0e16bcd2598d3d))
* **server:** let automatic registration offer federation RPs fewer subject types ([1a20b5b](https://github.com/IDFoundry/FAPIgo/commit/1a20b5b785c30131470e213df2246b79b1356435))
* **server:** map a client's pairwise sub back to its user ([80df6ec](https://github.com/IDFoundry/FAPIgo/commit/80df6ecabb7984812215474e02375df181191184))
* **storage:** add PairwiseSubjectStore for mapped pairwise subject identifiers ([1d0c7d5](https://github.com/IDFoundry/FAPIgo/commit/1d0c7d568bec336e5e21f1357eb6b2f86e61b066))


### Bug Fixes

* bind a pairwise client's sector to a host it's known to control ([710673e](https://github.com/IDFoundry/FAPIgo/commit/710673e54f5e43481fa863655cfb1571bd71d40d))
* **pairwise:** check lookups across issuers in the Deriver contract ([1828c90](https://github.com/IDFoundry/FAPIgo/commit/1828c903ef9affdb148f490b6ab5d29a39c1b53c))
* **pairwise:** copy ReversibleOps output before authenticating it ([b34e263](https://github.com/IDFoundry/FAPIgo/commit/b34e263e0f709d34b73ebbe1de2477e95e174470))
* **pairwise:** refuse an over-long issuer or sector at reversible lookup ([cfdcdd8](https://github.com/IDFoundry/FAPIgo/commit/cfdcdd851e7a4d68a6aa76e4c63a64ec54f8f753))
* **pairwise:** refuse text keys, and an empty prefix for one-way subs ([a614e74](https://github.com/IDFoundry/FAPIgo/commit/a614e7459527325f9faf06173b69fb4443def534))
* **resource:** bound pairwise subject lookups with a timeout ([11845a7](https://github.com/IDFoundry/FAPIgo/commit/11845a7473136d34de5c7bf45a320d758609d9a5))
* **server:** advertise federation subject types in the Entity Configuration ([82b1a43](https://github.com/IDFoundry/FAPIgo/commit/82b1a43dc377bc458092160311d07e868ad1ee7a))
* **server:** end pairwise grants issued under another subjects prefix ([044e364](https://github.com/IDFoundry/FAPIgo/commit/044e364dee5719b8541a0e3c74478386c83bc6e4))
* **server:** end public grants at a server that issues only pairwise subs ([57238ae](https://github.com/IDFoundry/FAPIgo/commit/57238ae04988eb018503de8ed85b177af208bc7b))
* **server:** infer pairwise reversibility from the deriver ([b000555](https://github.com/IDFoundry/FAPIgo/commit/b000555019326d58f60976a425105456316519c3))
* **server:** keep a grant's signed UserInfo working after a sector change ([658f72b](https://github.com/IDFoundry/FAPIgo/commit/658f72be842cfc3466e225a05d85bca5a8d36f60))
* **server:** name the reversible deriver's subject limit when it refuses one ([df1e197](https://github.com/IDFoundry/FAPIgo/commit/df1e197676874aff315747376d213ed42263737a))
* **server:** offer federation RPs only pairwise subs under a pairwise default ([548104d](https://github.com/IDFoundry/FAPIgo/commit/548104d42931d380c3d70e6d8a623a845a3d481a))
* **server:** probe the pairwise deriver across sectors and users at New ([c03bae0](https://github.com/IDFoundry/FAPIgo/commit/c03bae0596ad327c283b1cd83f757f0e077c2f47))
* **server:** refuse an internal sub in a pairwise client's signed UserInfo ([f2aa82b](https://github.com/IDFoundry/FAPIgo/commit/f2aa82b54bfd35f279fe9355462fd0d113fddc5a))
* **server:** refuse an unissuable pairwise client before the user logs in ([56ee841](https://github.com/IDFoundry/FAPIgo/commit/56ee841c5a33ccfb0fe05b75dc0b5fc40d36aed0))
* **server:** resolve a one-way pairwise hint through the declared resolver ([7524644](https://github.com/IDFoundry/FAPIgo/commit/752464475cecbaa63cf76a8bfcdbf3afc561e1a2))
* **storage:** derive no sector for a client that authenticates by attestation ([228bf08](https://github.com/IDFoundry/FAPIgo/commit/228bf08e1fc6b3a345c245307876a238fb4c61ef))
* **storage:** normalise an explicit Sector to a host name ([e80a806](https://github.com/IDFoundry/FAPIgo/commit/e80a806d5810d138194c6754d59df266919244a5))

## [0.54.0](https://github.com/IDFoundry/FAPIgo/compare/v0.53.0...v0.54.0) (2026-10-11)


### ⚠ BREAKING CHANGES

* **server:** CompleteBackchannelAuthentication refuses an Authorize whose granted scope drops openid from the request's scope, with invalid_request. Keep openid in GrantedAuthorization.Scope. See UPGRADING.md for v0.54.0.
* **server:** under AssuranceProduction with a backchannel authentication endpoint, server.New refuses a Limits.MaxBackchannelAuthenticationRequestLifetime over 60 minutes. See UPGRADING.md for v0.54.0.
* **client:** the client refuses an ID token whose auth_time is later than now plus Limits.MaxClockSkew, or negative, with invalid_response. See UPGRADING.md for v0.54.0.
* **server:** CompleteAuthorization and CompleteBackchannelAuthentication refuse an Authorize whose authentication time is later than now plus Limits.MaxClockSkew, with server_error, and NewAuthenticationContext refuses an authTime before the Unix epoch. Pass the time the user authenticated. See UPGRADING.md for v0.54.0.

### Features

* **server:** add Server.IssueAccessToken for an embedder's own grant ([#633](https://github.com/IDFoundry/FAPIgo/issues/633)) ([a449c59](https://github.com/IDFoundry/FAPIgo/commit/a449c59871c8073851c0f57eb02b7d778c44e1f3))


### Bug Fixes

* **client:** refuse an ID token whose auth_time is in the future ([040cbc6](https://github.com/IDFoundry/FAPIgo/commit/040cbc62b8a3b660846655c69912f4ecd9d94368))
* **requestobject:** bound a request object's exp to MaxLifetime after nbf ([0f41bfd](https://github.com/IDFoundry/FAPIgo/commit/0f41bfd838a873c1c0088af21ec0067c23432b5a))
* saturate the replay and revocation record margins ([c1c6dc7](https://github.com/IDFoundry/FAPIgo/commit/c1c6dc741e16cb4d2208b5d9fd5d198c3d01b1ef))
* **server:** accept only a verified TokenBinding in IssueAccessToken ([90437a8](https://github.com/IDFoundry/FAPIgo/commit/90437a890ddcbeb4d0c5d8ca270a4780ff7ee4a0))
* **server:** cap the CIBA request lifetime under production ([76fb205](https://github.com/IDFoundry/FAPIgo/commit/76fb20591358046c49b5f736639d187c36eb86ed))
* **server:** filter an InteractionRequest's preferences when parsing it ([1d655fc](https://github.com/IDFoundry/FAPIgo/commit/1d655fc7011e7431f22bed53a92a3e5d775e3d49))
* **server:** honour a claims sub entry's values ([b6de8b5](https://github.com/IDFoundry/FAPIgo/commit/b6de8b57cecc124bfa1c8feccc5a818e3dadc94e))
* **server:** keep openid in a CIBA approval's granted scope ([2eaf53a](https://github.com/IDFoundry/FAPIgo/commit/2eaf53a0edd5bb1233764a0c6369f394e7d18516))
* **server:** refuse an AttestedClient whose attestation has expired ([59632bc](https://github.com/IDFoundry/FAPIgo/commit/59632bc792be20af50e07179d987d0d724215d01))
* **server:** refuse an authentication time in the future ([277cf76](https://github.com/IDFoundry/FAPIgo/commit/277cf768fc4015d606c81ab11abdbaebf67069c1))
* **server:** refuse to issue for a grant ID already revoked ([c98e4c5](https://github.com/IDFoundry/FAPIgo/commit/c98e4c525c1bf3a457e23b0d703f38f71a0d7fe5))
* **server:** revoke a CIBA grant's access tokens with its refresh token ([0c886b7](https://github.com/IDFoundry/FAPIgo/commit/0c886b74882ce97d5b48952346cdc335ff38b4c5))
* **server:** write a zero-value Error's text page as a 500 server_error ([25e1f7b](https://github.com/IDFoundry/FAPIgo/commit/25e1f7be3022bd783cc68271fcd64e05ffd4d015))

## [0.53.0](https://github.com/IDFoundry/FAPIgo/compare/v0.52.1...v0.53.0) (2026-10-10)


### ⚠ BREAKING CHANGES

* **server:** server.NewSubjectID refuses a value longer than 255 bytes or containing a byte outside printable ASCII (0x20 to 0x7E). Use a stable identifier of your own as the subject and return names and email addresses as claims. See UPGRADING.md for v0.53.0.
* **server:** CIBA requests without the openid scope are refused with invalid_scope, and server.New refuses Endpoints.BackchannelAuthentication together with OAuthOnly. A ping client_notification_token longer than 1024 characters or outside RFC 6750 Bearer syntax is invalid_request. Under production assurance, server.New refuses Limits outside the FAPI 2.0 numbers (authorization code lifetime over 60s, pushed request lifetime of 600s or more, MaxClockSkew outside 10s to 60s, request object lifetime over 60m). See UPGRADING.md for v0.53.0. ([#629](https://github.com/IDFoundry/FAPIgo/issues/629))
* **server:** a request carrying id_token_hint or a claims sub value is now refused with invalid_request unless the hint is an ID token this server issued to the requesting client and the two agree, and a completion for a different user than the one named fails with login_required (access_denied for CIBA). See UPGRADING.md for v0.53.0. ([#628](https://github.com/IDFoundry/FAPIgo/issues/628))

### Features

* **client:** require an essential acr, and refuse weak sealer keys ([575e257](https://github.com/IDFoundry/FAPIgo/commit/575e257a6b267cfbb916cdf2232fb9d85d3e1792))
* **server:** add Server.VerifyIDTokenHint ([016ba9d](https://github.com/IDFoundry/FAPIgo/commit/016ba9d8a246babad33904502c002946397295ea))
* **server:** Error.WriteText, plus embedder-duty docs and 303 redirects ([#626](https://github.com/IDFoundry/FAPIgo/issues/626)) ([e190d4a](https://github.com/IDFoundry/FAPIgo/commit/e190d4a3992f961ac4a04c230b5cdf2bd92462ec))
* **server:** pass ui_locales, claims_locales and display to the interaction ([ae1b05f](https://github.com/IDFoundry/FAPIgo/commit/ae1b05f68ddbf692625ff9294b12e6e384fd0915))


### Bug Fixes

* **fapihttp:** block the remaining non-global special-purpose ranges ([9fe8f5f](https://github.com/IDFoundry/FAPIgo/commit/9fe8f5f2a3e249c25b33baad81c6b1b6ebb05fbb))
* **server:** bound the cost of parsing the claims parameter ([#624](https://github.com/IDFoundry/FAPIgo/issues/624)) ([d006402](https://github.com/IDFoundry/FAPIgo/commit/d0064026aac605f50ef5fbb1fc47b1c79238e61b))
* **server:** enforce the subject a request names ([#628](https://github.com/IDFoundry/FAPIgo/issues/628)) ([4a3255b](https://github.com/IDFoundry/FAPIgo/commit/4a3255b758e5dbacba68a6c9c871f9970e874c2f))
* **server:** harden replay windows, CIBA requests, signing keys and production limits ([#629](https://github.com/IDFoundry/FAPIgo/issues/629)) ([d2bc7e7](https://github.com/IDFoundry/FAPIgo/commit/d2bc7e7fa3b6958e58d712119eb3bfc446b0c8a1))
* **server:** limit a subject ID to 255 printable ASCII characters ([dc25fd9](https://github.com/IDFoundry/FAPIgo/commit/dc25fd99cfefdcc9b96e367f9b0774b599441252))

## [0.52.1](https://github.com/IDFoundry/FAPIgo/compare/v0.52.0...v0.52.1) (2026-10-09)


### Bug Fixes

* **federation:** share the registration cache fairly between superiors ([e239dd6](https://github.com/IDFoundry/FAPIgo/commit/e239dd6be53050bfe5700736cebe6c56a7c2dcb4))

## [0.52.0](https://github.com/IDFoundry/FAPIgo/compare/v0.51.0...v0.52.0) (2026-10-09)


### ⚠ BREAKING CHANGES

* **server:** under production assurance with attestation-based client authentication, server.New refuses an X5CAttesterChain whose TrustAnchors or Anchors source does not implement keys.KeySourceAssurance declaring LiveFetchHardened. StaticAttesterTrustAnchors and StaticAttesterAnchors already do. See UPGRADING.md for v0.52.0.
* **keys:** keys.NewKeyManagerFromSigners takes a []keys.SignerSpec and options instead of separate signer, algorithm and kid maps. See UPGRADING.md for v0.52.0.
* **client:** BackchannelAuthenticationSession's MarshalText and UnmarshalText and client.ParseBackchannelAuthenticationSession are removed in favour of client.BackchannelSessionSealer, and sessions stored by earlier versions don't open. RefreshTokens refuses a TokenSet from another issuer and one recording no issuer without a matching ID token, and TokenSetSealer.Seal refuses a set from another issuer. client.New refuses an unacceptable Config.RedirectURI. client.ErrorAuthorizationDenied is removed. See UPGRADING.md for v0.52.0.
* **extension:** extension.Definition's Sensitive bool is replaced by a Sensitivity field (NotSensitive or Sensitive), and NewRegistry refuses a definition that leaves it unset. See UPGRADING.md for v0.52.0.
* server.Config.HorizontallyScaled and resource.Config.HorizontallyScaled are replaced by a Deployment field (DeploymentSingleInstance or DeploymentHorizontallyScaled), and under AssuranceProduction server.New and resource.NewVerifier refuse a configuration that leaves it unset. See UPGRADING.md for v0.52.0.
* **server:** server.New refuses an extension returning a grant_type or code_grant_id claim in tokens, and resource.Verifier refuses a token whose grant_type claim is anything other than client_credentials. A resource server serving both end-user and client credentials tokens should authorize by AuthorizationContext.SubjectKind as well as Subject. See UPGRADING.md for v0.52.0.
* **federation:** federation.Resolver.VerifyTrustMark takes the subject's ResolvedEntity, as Resolve returned it, in place of its Entity Identifier, and refuses a Trust Mark whose issuer can't be trusted through the subject's own Trust Anchor. See UPGRADING.md for v0.52.0.
* **server:** a request whose claims parameter asks for the ID token's acr as an Essential Claim with values now fails when the application completes it at another class: login_required for the redirect flow, access_denied at the CIBA poll. Authenticate at one of InteractionRequest.EssentialACRValues, or complete with AuthenticationFailed. A malformed id_token acr entry is refused as invalid_request. See UPGRADING.md for v0.52.0.

### Features

* **extension:** require each extension definition to declare its Sensitivity ([9de5ead](https://github.com/IDFoundry/FAPIgo/commit/9de5ead259f18bcd5a09e9fdcbdbcd100bbff5c1))
* **fapihttp:** RecommendedTransportConfig and RecommendedConfig ([c7354fd](https://github.com/IDFoundry/FAPIgo/commit/c7354fd7ede75ecec88785b05b60a867fe837cc1))
* **keys:** build signer key managers from one SignerSpec per purpose ([42ead83](https://github.com/IDFoundry/FAPIgo/commit/42ead839a5b6c4052d9e1375a9cefc7cdf3941cf))
* replace HorizontallyScaled with a required Deployment ([f4fefc0](https://github.com/IDFoundry/FAPIgo/commit/f4fefc0a49f60fa0e67e0868ce4f98d3592fbe18))
* **server:** Metadata.WriteJSON ([792ccd6](https://github.com/IDFoundry/FAPIgo/commit/792ccd674ebdb91264691b27dd29bf61302eac9d))
* **storage:** contract suites for the revocation store and client repository ([aa95069](https://github.com/IDFoundry/FAPIgo/commit/aa950699051d7de7b0aeb2c69e828921f82ae526))


### Bug Fixes

* bump Go toolchain to 1.26.9 for GO-2026-6617 ([6bec8b9](https://github.com/IDFoundry/FAPIgo/commit/6bec8b92fd0bd9f346b0995bddca245b902521bb))
* **client:** keep ResourceClient.Do off the caller's request ([31134b5](https://github.com/IDFoundry/FAPIgo/commit/31134b5ddcaef67faefaf05743730117d663f9cc))
* **client:** seal stored CIBA sessions, bind token sets to their issuer, check the redirect URI at New ([26552a0](https://github.com/IDFoundry/FAPIgo/commit/26552a0f92604ae4901a25ec3b6ec2150aadc778))
* **conformance:** require a bearer token for the trust-anchor admin endpoint ([c740cfb](https://github.com/IDFoundry/FAPIgo/commit/c740cfb14db7ae7a2b51cac18ffdff0ee2b1260d))
* **extension:** refuse repeated and miscased members in extension values ([5cb6eaa](https://github.com/IDFoundry/FAPIgo/commit/5cb6eaa792f9d3ff8e21e789d1da234d6b1753ea))
* **federation:** bound the automatic registration cache ([f4f344f](https://github.com/IDFoundry/FAPIgo/commit/f4f344fd5d3a9c123b25a8f6a7e380375edd7f26))
* **federation:** judge a Trust Mark by its subject's Trust Anchor ([5f16450](https://github.com/IDFoundry/FAPIgo/commit/5f164504ae8a2b2deeec314a23fd5d5c1114caa8))
* **federation:** require an ASCII host in an Entity Identifier ([01d437d](https://github.com/IDFoundry/FAPIgo/commit/01d437de08516d26055cf08f984b1e8f36457844))
* report every production assurance refusal at once ([778e6ce](https://github.com/IDFoundry/FAPIgo/commit/778e6ce959a771bc99217191895b84696a1df822))
* resolve every signing key at New, not at first use ([ac294b7](https://github.com/IDFoundry/FAPIgo/commit/ac294b789c1a3bcaaf5c81508ccd2d6fec4f5688))
* **resource:** refuse a resolved access token with no revocation key ([3aba5e2](https://github.com/IDFoundry/FAPIgo/commit/3aba5e253ed44e54547b558d3ed7904c96ffa139))
* revoke everything issued from a reused code, and mark client credentials tokens ([4c3d1d3](https://github.com/IDFoundry/FAPIgo/commit/4c3d1d3ec0458aa9e5655aadb374f46890663a28))
* **server:** audit an unverified client_id at the authorization endpoint as no client ([8e0396b](https://github.com/IDFoundry/FAPIgo/commit/8e0396b42722de169b5acb0d2ec8713c03f74953))
* **server:** enforce an essential acr request ([#609](https://github.com/IDFoundry/FAPIgo/issues/609)) ([35a44b4](https://github.com/IDFoundry/FAPIgo/commit/35a44b4489abeb04e70071b112685320ebca835a))
* **server:** honour dpop_jkt in a CIBA backchannel authentication request ([ac5429f](https://github.com/IDFoundry/FAPIgo/commit/ac5429f7f4cad259b63b463d12d20a83d20f18d0))
* **server:** re-check the client's registration at the code exchange ([a4c0407](https://github.com/IDFoundry/FAPIgo/commit/a4c04075345f4d9ae208954d467097bb83473c2b))
* **server:** refuse a malformed claims parameter instead of ignoring it ([9c0b330](https://github.com/IDFoundry/FAPIgo/commit/9c0b33062dbf6e4afb890c2f023966c487cc3a44))
* **server:** require a hardened attester trust-anchor source in production ([ac08345](https://github.com/IDFoundry/FAPIgo/commit/ac0834513cfb0950221c516a91524f4836238ac9))
* **server:** require the CIBA identity hint to be a non-empty string ([93e4045](https://github.com/IDFoundry/FAPIgo/commit/93e404574a68e41f2d5109c00c139d632d4094d8))
* **server:** reserve the grant_type and code_grant_id token claims ([52dd7e4](https://github.com/IDFoundry/FAPIgo/commit/52dd7e4e8271c2cfa5bc6a0482fbfc861a37af09))
* **server:** scope replay records to the client or DPoP key that used them ([5f4d047](https://github.com/IDFoundry/FAPIgo/commit/5f4d047eeda41ea8b927af595cd6d366b04c78fc))
* **server:** send an application's reason as error_description only when it's error text ([bd81630](https://github.com/IDFoundry/FAPIgo/commit/bd816306a25c6c1a433d73ed11e1ef7d11f9c877))

## [0.51.0](https://github.com/IDFoundry/FAPIgo/compare/v0.50.1...v0.51.0) (2026-10-08)


### Features

* **fapihttp:** TransportConfig.VerifyConnection, for checks after the TLS handshake ([3377a3f](https://github.com/IDFoundry/FAPIgo/commit/3377a3fb2418323cfbd290ceb01eb01009db72ac))


### Bug Fixes

* **jwe:** build on 32-bit platforms ([#602](https://github.com/IDFoundry/FAPIgo/issues/602)) ([40885c7](https://github.com/IDFoundry/FAPIgo/commit/40885c78070fd20814170763b05add0aec3b4437))

## [0.50.1](https://github.com/IDFoundry/FAPIgo/compare/v0.50.0...v0.50.1) (2026-10-07)


### Bug Fixes

* cite the sections RFC 8705 and OpenID Federation define ([47ae458](https://github.com/IDFoundry/FAPIgo/commit/47ae458b9248b9455d831a0114d66d5d5e9ad306))
* **conformance:** make setup-config print usage on -h instead of rewriting configs ([e338f89](https://github.com/IDFoundry/FAPIgo/commit/e338f895bb5ff874c559dcf8cd5f96ae8d2f31fa))
* **resource:** honour a resolver's wrapped *Error ([79075d5](https://github.com/IDFoundry/FAPIgo/commit/79075d502178810e8e5a2e802bc895d777783f73))
* **server:** answer a client-store outage with 500, not invalid_client ([dd84b1c](https://github.com/IDFoundry/FAPIgo/commit/dd84b1c7499c9fbd48dd8c0e9f5a3cae70d2adbd))
* **server:** leave ID token and UserInfo metadata out of an OAuthOnly server ([1d1744b](https://github.com/IDFoundry/FAPIgo/commit/1d1744b9c383e3b08554d5fa5b467e7c90c60141))

## [0.50.0](https://github.com/IDFoundry/FAPIgo/compare/v0.49.0...v0.50.0) (2026-10-05)


### ⚠ BREAKING CHANGES

* **client:** client.Config.TolerateUserInfoSubjectEqualsClientID is removed, and FetchUserInfo always requires the UserInfo response's sub to exactly match the ID token's sub. Remove the field from your client configuration. See UPGRADING.md for v0.50.0.
* **server:** a request with prompt=login that the application completes with an authentication time earlier than the request, such as an existing session's, now gets login_required instead of a code. Authenticate the user again for such a request and report when they did. See UPGRADING.md for v0.50.0.
* **resource:** resource.Config has a required Assurance field, and resource.NewVerifier refuses a Config without one. Set it to resource.AssuranceDevelopment, or to resource.AssuranceProduction with stores and key sources that declare their capabilities. Verifiers built with serverresource.NewVerifier are unaffected. See UPGRADING.md for v0.50.0.
* **server:** under production assurance with CIBA configured, server.New refuses a BackchannelNotifier that does not implement server.BackchannelNotifierAssurance declaring OutboundHardened. backchannelhttp.Notifier and NoBackchannelNotifications already do. See UPGRADING.md for v0.50.0.
* under production assurance, client.New refuses an issuer or endpoint parsed with fapi.AllowLoopbackHTTP, and server.New refuses such a URL in Config.MTLSEndpoints. See UPGRADING.md for v0.50.0.
* **server:** server.RegisteredAttesterKeys needs a keys.AttesterKeySource holding each attester's keys by issuer, and no longer reads attester keys from Dependencies.ClientKeys; keys.AttestationVerification is removed. See UPGRADING.md for v0.50.0.
* **federation:** federation.ResolveRequest has a required ExpectedIssuer field naming the resolver whose Resolve Response is trusted, typically the Trust Anchor; ResolveViaEndpoint refuses a request without it and a response issued by anyone else. See UPGRADING.md for v0.50.0.

### Features

* **resource:** require an assurance level for the resource server ([9c8f4d7](https://github.com/IDFoundry/FAPIgo/commit/9c8f4d7e8e0c2d5ba53cab74698dd3aee9981af0))
* **server:** bind attester trust anchors to the attesters they vouch for ([407a304](https://github.com/IDFoundry/FAPIgo/commit/407a30438126dcc9c019097258326af3952885f4))
* **server:** enforce prompt=login at CompleteAuthorization ([a816cfa](https://github.com/IDFoundry/FAPIgo/commit/a816cfa7f824f75dd9f3edc61ed2402175df7756))
* **serverresource:** sign a UserInfo response for the access token's own client ([979fb41](https://github.com/IDFoundry/FAPIgo/commit/979fb4137ac72a7146a90146cced264dc970e560))
* **server:** surface the authorization request's prompt, and answer prompt=none ([9b8207e](https://github.com/IDFoundry/FAPIgo/commit/9b8207e29c67b0212d975c59036be6519115eb22))
* **storage:** let a store say it couldn't answer, with ErrStoreUnavailable ([06768a4](https://github.com/IDFoundry/FAPIgo/commit/06768a4d556239190d26c8aae2ea8aeb53c0d181))


### Bug Fixes

* **client:** never let a wrapping HTTPClient resend a request body ([6dd5e06](https://github.com/IDFoundry/FAPIgo/commit/6dd5e06e949b4d206a700127dd628d2f3addbcee))
* **client:** remove the UserInfo sub-equals-client_id toleration ([ebe50d6](https://github.com/IDFoundry/FAPIgo/commit/ebe50d616a7abde169a6f29a9c8c4ad46e2dbd0e))
* declare outbound fetching hardened only without a loopback exception ([1e6f228](https://github.com/IDFoundry/FAPIgo/commit/1e6f2280e14fd1975e08f80bfd62205973801fd1))
* **federation:** remember a failed automatic registration briefly ([1c6590f](https://github.com/IDFoundry/FAPIgo/commit/1c6590f478bc026b341d573a3bab67b0e4e56932))
* **federation:** report every failed branch when no trust chain resolves ([8f93a04](https://github.com/IDFoundry/FAPIgo/commit/8f93a042d0278d1a443a48a0895f633d1330de46))
* **federation:** say that Limits.MaxPathLength counts superiors ([23a52f1](https://github.com/IDFoundry/FAPIgo/commit/23a52f1db39cbf9adca0956e28359613f700a7d3))
* **federation:** trust a Resolve Response only from the resolver the caller names ([27d52e3](https://github.com/IDFoundry/FAPIgo/commit/27d52e3d63eb739d06d82ca90c074b6b4a6f166d))
* **keys:** bound the ephemeral client key source's refetches ([a954135](https://github.com/IDFoundry/FAPIgo/commit/a95413528e13372353e41d6b0f18213a8a7f9705))
* **keys:** refuse a published JWKS kid that names two different keys ([b50159e](https://github.com/IDFoundry/FAPIgo/commit/b50159eb2400261e85d4fe6e095c3dfb8cea59c8))
* refuse loopback http issuers and endpoints under production assurance ([8f17ee3](https://github.com/IDFoundry/FAPIgo/commit/8f17ee37827225b73faf77491be887b6211bd2ed))
* **resource:** answer a client-store outage with 500, refuse incomplete resolvers, keep empty codes to 401 ([5245db0](https://github.com/IDFoundry/FAPIgo/commit/5245db073842eb54bcc4542a65b607e71ecb9dfe))
* **resource:** answer insufficient_scope in the token's scheme and validate NewError ([64a8df0](https://github.com/IDFoundry/FAPIgo/commit/64a8df021bb771fcad7a18be9fcf9c5555b119ba))
* **server:** judge outstanding grants by the current lifetimes, so revocation can't lapse ([daecd42](https://github.com/IDFoundry/FAPIgo/commit/daecd420191eff70620993e5ae381d7d37d5c845))
* **server:** keep a CIBA approval unspent when another client polls for it ([29046c1](https://github.com/IDFoundry/FAPIgo/commit/29046c1ce87c7480451c0a6c5a858acc354da490))
* **server:** keep an unused code for its own client when another presents it ([67267e0](https://github.com/IDFoundry/FAPIgo/commit/67267e0cd7fd2a6b2b733855a62824ffa8fe9d9a))
* **server:** match tls_client_auth subject DNs on the certificate's own subject ([68a6ed9](https://github.com/IDFoundry/FAPIgo/commit/68a6ed9476bcb2d20a9000cd1b3544b23bdaca4d))
* **server:** put only requested identity claims into the ID token ([5868bc2](https://github.com/IDFoundry/FAPIgo/commit/5868bc25b2cb65da903030245f5bea440bf160fa))
* **server:** refuse a CIBA decision made after the request expired ([ce8beba](https://github.com/IDFoundry/FAPIgo/commit/ce8bebab1d270e98f0fd681a99162c2e4623db0b))
* **server:** refuse openid and offline_access in the client_credentials grant ([92b0a4d](https://github.com/IDFoundry/FAPIgo/commit/92b0a4d232405537af494ea18ffc67de1dd3d2b1))
* **server:** require a hardened CIBA notifier under production assurance ([bc9a12b](https://github.com/IDFoundry/FAPIgo/commit/bc9a12b5c66d45d17ef63cdb6cc580ed2c5cb3d9))
* **server:** revoke a refresh token's grant first, and search past the token type hint ([970e087](https://github.com/IDFoundry/FAPIgo/commit/970e087b1575d467d2536cc810e9a630112c2b92))
* **server:** revoke on code reuse only for the code's own client ([d13a995](https://github.com/IDFoundry/FAPIgo/commit/d13a995f17f26c6038b3c1118a25cef1c2e5f005))
* **server:** verify registered attestations with the attester's own keys ([f0546c6](https://github.com/IDFoundry/FAPIgo/commit/f0546c689ce706dbc9ef645ade39c882d7a166c1))
* stop outbound clients following redirects, and harden ResourceClient.Do ([61fc2f4](https://github.com/IDFoundry/FAPIgo/commit/61fc2f42bd3eb50d8839c9d7ad55701a2e7d9243))
* tighten JOSE parsing — explicit typ, crit, canonical base64, Ed25519 keys ([0c3829a](https://github.com/IDFoundry/FAPIgo/commit/0c3829ab55723a1d8aa8bfb3d11d7035fbff7862))

## [0.49.0](https://github.com/IDFoundry/FAPIgo/compare/v0.48.1...v0.49.0) (2026-10-04)


### ⚠ BREAKING CHANGES

* **server:** under AssuranceProduction, a custom AccessTokenIssuer must implement server.AccessTokenIssuerAssurance, naming its signing keys or token store, or New refuses it. Development assurance, JWTAccessTokens, OpaqueAccessTokens and types embedding JWTAccessTokens are unaffected. See UPGRADING.md for v0.49.0.

### Bug Fixes

* **client:** refuse max_age without openid when the authorization begins ([6ca20ba](https://github.com/IDFoundry/FAPIgo/commit/6ca20ba99e6f9244f0376d5c1a929e55ff080994))
* **client:** reject malformed JWE lengths instead of panicking ([8d3c92f](https://github.com/IDFoundry/FAPIgo/commit/8d3c92f8999c5db64ff052d923eb90bb29df2e8a))
* **client:** require an ID token when openid was requested ([81d2cdd](https://github.com/IDFoundry/FAPIgo/commit/81d2cddfe5d3dc071510a75dd5fd1283231d1ff2))
* **federation:** keep metadata policy, expiry and naming constraints to the chain ([c26a2c8](https://github.com/IDFoundry/FAPIgo/commit/c26a2c8eac8862b6deba2905b6ed353c13425c05))
* **server:** production assurance checks every access token issuer ([a561ff6](https://github.com/IDFoundry/FAPIgo/commit/a561ff6ee1cf0e1f7aa668a7556ff39ef0ef5674))
* **server:** re-check the client's registration at refresh and CIBA token exchange ([b08e6af](https://github.com/IDFoundry/FAPIgo/commit/b08e6afc40ab9003f710b82ef5dde532e3fe9961))

## [0.48.1](https://github.com/IDFoundry/FAPIgo/compare/v0.48.0...v0.48.1) (2026-10-04)


### Bug Fixes

* **client:** a client authenticating with its TLS certificate now also uses the server's mTLS endpoint aliases for token revocation and the CIBA backchannel authentication endpoint (`MTLSEndpoints.ApplyForClientAuth`, RFC 8705 §5); `ApplyForSenderConstrain` is unchanged ([9a0e000](https://github.com/IDFoundry/FAPIgo/commit/9a0e000b0e9fb5bd075a398f6441398fee810d45))

## [0.48.0](https://github.com/IDFoundry/FAPIgo/compare/v0.47.0...v0.48.0) (2026-10-04)


### ⚠ BREAKING CHANGES

* **server:** Server.RevokeToken returns (TokenRevocationResult, error) instead of error. A handler that doesn't need the result discards it with a blank identifier. See UPGRADING.md for v0.48.0.

### Features

* **server:** RevokeToken reports the grant a revocation ended ([54f7355](https://github.com/IDFoundry/FAPIgo/commit/54f7355c8f21aa84556e447539a3e0a1d8bcab04))

## [0.47.0](https://github.com/IDFoundry/FAPIgo/compare/v0.46.0...v0.47.0) (2026-10-04)


### Features

* **client:** revoke a refresh token (RFC 7009) ([0398aa2](https://github.com/IDFoundry/FAPIgo/commit/0398aa2bf7162a89be63728f3bc96178427d33c2))
* **server:** refresh tokens for grants the embedder serves itself ([83a78e4](https://github.com/IDFoundry/FAPIgo/commit/83a78e458f065aa804a86a0b6467bf4a1e146bec))
* **server:** token revocation endpoint for refresh tokens (RFC 7009) ([2868eae](https://github.com/IDFoundry/FAPIgo/commit/2868eaee5bb02fa812c93c4b086f687d4e9d4c6d)). Revoking a refresh token also revokes its grant by GrantID, which the client can now trigger itself, so give each grant its own GrantID (to revoke everything for a user, call RevokeGrant for each of their grant IDs).


### Bug Fixes

* **client:** name the media type of a non-OAuth error response ([943e4e3](https://github.com/IDFoundry/FAPIgo/commit/943e4e397bc415bc143d6199d599efdfac21173b))
* **server:** bind attested clients' refresh tokens to the instance key ([f3a90c4](https://github.com/IDFoundry/FAPIgo/commit/f3a90c49a7144fb553bef8f77ae68f020f70f173)). Refresh tokens issued before this release carry no instance key, so they stay redeemable as before until they expire (Limits.RefreshTokenLifetime).

## [0.46.0](https://github.com/IDFoundry/FAPIgo/compare/v0.45.0...v0.46.0) (2026-10-03)


### Features

* **client:** complete an authorization from the callback alone in a native app whose session store is its own (Config.CallbackBinding: CallbackBindingDeviceLocalStore) ([c663cac](https://github.com/IDFoundry/FAPIgo/commit/c663cacacb84874430a884a9de42d91d0680f844))


### Bug Fixes

* **client:** cut a malformed error code to 64 bytes in Error() ([676ae3e](https://github.com/IDFoundry/FAPIgo/commit/676ae3e44a1d29f40d2011134591eefb4fc4243b))
* **client:** keep an error response's body out of Error() ([d6644ee](https://github.com/IDFoundry/FAPIgo/commit/d6644ee050adf6d8c71475fa546777296f087887))

## [0.45.0](https://github.com/IDFoundry/FAPIgo/compare/v0.44.0...v0.45.0) (2026-10-03)


### Features

* **client:** pick a loopback redirect port per authorization ([48bfaac](https://github.com/IDFoundry/FAPIgo/commit/48bfaac9263c43583b599f38b9b691089e2024ac))
* **fapitest:** Config.ApplicationType, for tests against a client registered as a native app


### Bug Fixes

* **storage:** refuse a native loopback redirect URI with an unusable port ([541cde2](https://github.com/IDFoundry/FAPIgo/commit/541cde25d037413a393dd64fc2e2b502f5fbe878))

## [0.44.0](https://github.com/IDFoundry/FAPIgo/compare/v0.43.0...v0.44.0) (2026-10-03)


### Features

* **server:** accept native-app redirect URIs for clients registered as native ([d0fae2c](https://github.com/IDFoundry/FAPIgo/commit/d0fae2c377e43c20287eac5792708c0b912339e9))
* **storage:** String, IsValid and ParseApplicationType ([cae4220](https://github.com/IDFoundry/FAPIgo/commit/cae42207065d5cbe538f20f7ee1b43b66332e605))

## [0.43.0](https://github.com/IDFoundry/FAPIgo/compare/v0.42.0...v0.43.0) (2026-10-02)


### ⚠ BREAKING CHANGES

* a client that sends authorization_details must now be registered with every type it requests in storage.RegisteredClientConfig.AuthorizationDetailsTypes (or, for clients registered automatically through OpenID Federation, server.Config.AutomaticRegistration.AuthorizationDetailsTypes), or the request is refused with invalid_authorization_details. An empty list allows no type. See UPGRADING.md for v0.43.0.
* **client:** custom storage.SessionStore implementations must persist NewSession.Record and return it as ConsumedSession.Record, in place of the Nonce, PKCEVerifier, ExpectedIssuer, ExpectedRedirectURI and ExpectedResponseMode fields, which are removed. A client requesting max_age now refuses an ID token without auth_time, or one older than max_age allows. See UPGRADING.md for v0.43.0.

### Features

* **client:** bind the session handle to the browser in an encrypted cookie ([6259639](https://github.com/IDFoundry/FAPIgo/commit/625963966ff659bfb699cc8584f0e29861bbe215))
* **client:** check auth_time against max_age, with an opaque session record ([33d1a03](https://github.com/IDFoundry/FAPIgo/commit/33d1a035b97f6b6ec4e2f34fda4f4f3c1f3caaa5))
* **client:** seal token sets with a TokenSetSealer bound to their owner ([6686ba5](https://github.com/IDFoundry/FAPIgo/commit/6686ba50dadf5bfd49edb114b5741ba48cd658d2))
* **extension:** read the authorization details a token was granted ([fcaf31d](https://github.com/IDFoundry/FAPIgo/commit/fcaf31d7495239c5cf6c9cb940d6c9bbd85cf2c8))
* register the RAR types each client may request ([e2db87d](https://github.com/IDFoundry/FAPIgo/commit/e2db87da6bb2ee5445a067b054e204baf2e38b97))
* **resource,serverresource:** DPoP-Nonce and UserInfo response helpers ([b85f443](https://github.com/IDFoundry/FAPIgo/commit/b85f443e3c72eae38fcb8c90564e5589de6ab03d))
* **resource:** build a VerifyRequest from an http.Request ([3d0574b](https://github.com/IDFoundry/FAPIgo/commit/3d0574b90650d4b4d4178302f1917c8f79c7099b))
* **server:** carry an interaction in one encrypted cookie ([142c0b3](https://github.com/IDFoundry/FAPIgo/commit/142c0b3d1ec6c88f0cf274ce735b142776cf8068))
* **server:** catch client RAR types Config.RAR doesn't register ([9299dde](https://github.com/IDFoundry/FAPIgo/commit/9299ddee5250ee9437cdff6b3c1766b8ba173fcb))
* **server:** read the authorization endpoint's request strictly ([6ccec35](https://github.com/IDFoundry/FAPIgo/commit/6ccec35288f710672196085f36fef403cf090bf7))
* **server:** say when an interaction expires, and expire its cookie then ([5d8794b](https://github.com/IDFoundry/FAPIgo/commit/5d8794b24e70b2e07105e9681461e951bc2d8a6f))


### Bug Fixes

* **client:** refuse a max_age over 100 years when the flow begins ([687e4b4](https://github.com/IDFoundry/FAPIgo/commit/687e4b4db7a4d99e32f9ede9345c9267122da81e))
* **extension:** refuse RAR members that differ only in case ([252d5eb](https://github.com/IDFoundry/FAPIgo/commit/252d5ebf6ce4f59f322e14161c0fe1db09bd93cb))
* **extension:** refuse RAR members that differ only in case at any depth ([99cad87](https://github.com/IDFoundry/FAPIgo/commit/99cad8720ea3fc47e44322126e4b13949bef62a6))
* **resource:** refuse a request with more than one Authorization header ([17dc93b](https://github.com/IDFoundry/FAPIgo/commit/17dc93bf01528cde7d1921a35d995337585c6ce1))
* **server:** answer an unreadable form body as invalid_request ([ee2f80a](https://github.com/IDFoundry/FAPIgo/commit/ee2f80a0a5f3749bb0fbf9732a0856f5c2bd7a6a))

## [0.42.0](https://github.com/IDFoundry/FAPIgo/compare/v0.41.0...v0.42.0) (2026-10-02)


### ⚠ BREAKING CHANGES

* the server now rejects a malformed max_age at the pushed authorization request, and answers login_required when an application completes an authorization with an authentication older than the requested max_age. See UPGRADING.md for v0.42.0.
* **resource:** resource.Verifier answers a Bearer request without a client certificate with 401 invalid_token instead of 400 invalid_request. See UPGRADING.md for v0.42.0.
* **server:** server.TrustedClientCAs now requires Roots and Revocation, and checks certificate validity at Dependencies.Clock's time. See UPGRADING.md for v0.42.0.

### Features

* **client:** redeem refresh tokens with RefreshTokens ([7d07e5d](https://github.com/IDFoundry/FAPIgo/commit/7d07e5d89abf9ee93b5b8ebfd2f9181f63b65cbd))
* **client:** return attestation headers for a request the embedder sends ([90ef3cf](https://github.com/IDFoundry/FAPIgo/commit/90ef3cfc4f6ff830e54de126777c4f586ba4def7))
* **client:** serve client credentials clients that sign nothing ([03f951f](https://github.com/IDFoundry/FAPIgo/commit/03f951f6eba5f019da059de03bee53a2a152fd23))
* **keys:** resolve client encryption keys from a JWK Set in keys/ephemeral ([a608414](https://github.com/IDFoundry/FAPIgo/commit/a60841455d462c43d29b18f8faf8d5736249e64a))
* **server:** authenticate attested clients for grants the server doesn't serve ([b0f5b3f](https://github.com/IDFoundry/FAPIgo/commit/b0f5b3f058bc63e5b324c8d6c8e20f619f78beb8))
* **server:** check client certificates for revocation ([d492fdf](https://github.com/IDFoundry/FAPIgo/commit/d492fdfc0dc32fab419236c2c121769e7e895cc9))
* **server:** revoke a grant as a whole with RevokeGrant ([3eb5617](https://github.com/IDFoundry/FAPIgo/commit/3eb5617a94828d9ab77b456e0dd4e51988eba2f9))
* **server:** serve an embedder's grant at the token endpoint with the server's own checks ([15fdae5](https://github.com/IDFoundry/FAPIgo/commit/15fdae5925f5346f83184c23a181e7e608e6d481))
* surface acr_values and enforce max_age in the authorization code flow ([457532b](https://github.com/IDFoundry/FAPIgo/commit/457532b783a6d5a9aca45dd669e333d6e81db301))


### Bug Fixes

* **client,server:** close the pre-release security review's low findings ([0bfc9bc](https://github.com/IDFoundry/FAPIgo/commit/0bfc9bc3814b0290aa58a0313860e43c84cad570))
* **client:** let NewFromDiscovery build an OAuthOnly client ([2f69f57](https://github.com/IDFoundry/FAPIgo/commit/2f69f57543969d9617584222e98d75d9e691bd38))
* **resource:** answer an mTLS-bound token without a certificate with 401 invalid_token ([fbc7522](https://github.com/IDFoundry/FAPIgo/commit/fbc75223bef31a0cb30cf8f5705d895d76fc2ad4))
* **server:** ask a client_id-only request for client authentication, not a certificate ([1b8bb7a](https://github.com/IDFoundry/FAPIgo/commit/1b8bb7acec781954cc53baeb6946ee9f0225af62))
* **server:** check an intermediate CA's revocation through TrustedClientCAs.Intermediates ([4cfb6c1](https://github.com/IDFoundry/FAPIgo/commit/4cfb6c1c80305b6634fb18470cb6af509be5ed5a))

## [0.41.0](https://github.com/IDFoundry/FAPIgo/compare/v0.40.0...v0.41.0) (2026-09-30)


### ⚠ BREAKING CHANGES

* server and resource report an invalid, replayed or duplicated DPoP proof with the error code invalid_dpop_proof instead of invalid_request or invalid_token; resource answers more than one DPoP header with 401 instead of 400.
* **resource:** a resource request with no credentials, or with an unsupported authorization scheme, now fails with HTTP 401 and an empty error code instead of 400 invalid_request; errors for DPoP-scheme requests are sent in a DPoP challenge.
* **federation:** Entity Identifiers with a query, an empty query or fragment marker, or userinfo are now rejected by ValidEntityID and everywhere an Entity Identifier is resolved or issued.
* **federation:** federation metadata or Entity Statement jwks using a case-variant spelling of a known parameter name is now rejected rather than read as that parameter.
* **federation:** Entity Statements without a header kid, with jwks keys missing or sharing a kid, or with a crit claim are now rejected, where they previously resolved.
* **federation:** an entity listing both an Intermediate and a configured Trust Anchor as authority hints now resolves through the Trust Anchor directly, so the Intermediate's metadata policy no longer applies; entities whose first authority hint was a dead end now resolve instead of failing.
* **federation:** where a superior sets metadata for its subordinate, the resolved metadata now carries the superior's values instead of the subordinate's own.
* **federation:** a Trust Chain whose metadata policies combine operators in a way OpenID Federation 1.0 section 6.1.3 disallows now fails to resolve with a policy error, where it previously resolved.

### Features

* **client:** parse and authenticate CIBA ping callbacks ([3b75148](https://github.com/IDFoundry/FAPIgo/commit/3b75148053676131207fb4d5ac783bdfa35d6c63))
* **client:** store and restore a CIBA session ([f460b72](https://github.com/IDFoundry/FAPIgo/commit/f460b72839edf98998ffcaced98061497b776c3c))
* **federation:** let a SubordinateIssuer parse fetch requests itself ([e28e4ac](https://github.com/IDFoundry/FAPIgo/commit/e28e4aca8f946ddf1c1c3085ea71d7fd3c5071c7))
* **federation:** register every client authentication method an RP supports ([64c8291](https://github.com/IDFoundry/FAPIgo/commit/64c8291debefa51a950f9673c9cf04550264f4bc))
* let CIBA and client-credentials clients omit redirect URIs ([988ef93](https://github.com/IDFoundry/FAPIgo/commit/988ef93af7bc488b4191196cc944fc0b69d98d75))
* **resource:** add ErrorInsufficientScope ([458ddca](https://github.com/IDFoundry/FAPIgo/commit/458ddca56c2f4a3402b94dbe30624d00da198131))
* **server:** look up a pending CIBA request's interaction by handle ([4a9774d](https://github.com/IDFoundry/FAPIgo/commit/4a9774d81309805a4b2a82ec128b3d619b7ebd48))
* **server:** refuse unknown CIBA login hints with unknown_user_id ([7133e72](https://github.com/IDFoundry/FAPIgo/commit/7133e72bf1bb1ae3745dace09392dd1db91e26fb))
* **serverresource:** build a resource verifier from a server's own configuration ([bfca87a](https://github.com/IDFoundry/FAPIgo/commit/bfca87a6eb31f6609ead519b0bf6f8437e325357))
* **server:** store and restore an InteractionRequest ([2da178a](https://github.com/IDFoundry/FAPIgo/commit/2da178a1a232336d5e572a2e194d12bb3738d33c))


### Bug Fixes

* **extension:** accept RARSet's own type member when parsing authorization details ([5545700](https://github.com/IDFoundry/FAPIgo/commit/5545700f1310d9bef03adfad46da4cf68cbdecc5))
* **extension:** accept RARSet's own type member when parsing authorization details ([0f03f00](https://github.com/IDFoundry/FAPIgo/commit/0f03f003b7182a9dab5596f9ce583f1158fbc1ab))
* **federation:** apply a superior's metadata for its subordinate before policy ([5a79bea](https://github.com/IDFoundry/FAPIgo/commit/5a79bea2da33845add579fe267fb8bc1a6845875))
* **federation:** compare metadata policy values in linear time ([78d3393](https://github.com/IDFoundry/FAPIgo/commit/78d339349ab61cd4957f9dd41fd50f56badecb50))
* **federation:** decode federation metadata with case-sensitive member names ([441cca7](https://github.com/IDFoundry/FAPIgo/commit/441cca722d573f6babb8808d107cf0b6befb40a7))
* **federation:** enforce every metadata policy operator combination rule ([cf29c68](https://github.com/IDFoundry/FAPIgo/commit/cf29c680749c3a3f957383953907848dfcd8b88a))
* **federation:** reject Entity Identifiers with a query, fragment or userinfo ([cb4dc27](https://github.com/IDFoundry/FAPIgo/commit/cb4dc27abb302498a6aa047dee8586d5daf81107))
* **federation:** require kid and unique key IDs, reject crit, in Entity Statements ([55144fe](https://github.com/IDFoundry/FAPIgo/commit/55144fe98b7f243840284838a80644af9c29f65d))
* **federation:** try every authority hint when resolving a Trust Chain ([6ffa6ca](https://github.com/IDFoundry/FAPIgo/commit/6ffa6ca5d2e09a7182a2f08259590fa155145de5))
* report an invalid DPoP proof as invalid_dpop_proof ([94586bf](https://github.com/IDFoundry/FAPIgo/commit/94586bf4e680679b92d3bb1295fd82561e0b8c9b))
* **resource:** answer a request without credentials with 401 and no error code ([9f6328a](https://github.com/IDFoundry/FAPIgo/commit/9f6328ae8dd91851e2279ec6c263913a9616590c))
* **serverresource:** don't panic comparing an uncomparable nonce store ([63f7fc3](https://github.com/IDFoundry/FAPIgo/commit/63f7fc30443c1782cbba7dbf439523c77cf5eae7))

## [0.40.0](https://github.com/IDFoundry/FAPIgo/compare/v0.39.0...v0.40.0) (2026-09-30)


### ⚠ BREAKING CHANGES

* **fapihttp:** fapihttp's AllowLoopbackHTTP no longer lets a hostname that merely resolves to a loopback address through; list such names in the new AllowedLoopbackHosts. For https-only local setups use the new AllowLoopbackHosts.

### Features

* **client:** keep the Trust Chain DiscoverViaFederation resolved ([7e987f6](https://github.com/IDFoundry/FAPIgo/commit/7e987f6c07aa56c4be54660e07d4caa6a0351eb2))
* **client:** let NewFromDiscovery fill and check Issuer and Endpoints ([2584377](https://github.com/IDFoundry/FAPIgo/commit/2584377d688f19e4319a2f1cec64c1a639bb27bd))
* **client:** request identity claims with the OIDC claims parameter ([75151b7](https://github.com/IDFoundry/FAPIgo/commit/75151b7fcdfbaed8d1c47a0460b25062b8ca3429))
* **fapihttp:** limit loopback access to literal hosts, split from plain http ([7615576](https://github.com/IDFoundry/FAPIgo/commit/761557690e5d8db6796438351729eaee0582199e))
* **federation:** name the federation types in the public API ([e08e329](https://github.com/IDFoundry/FAPIgo/commit/e08e3291d8bb013bc4a13a962c31e5cbd1515470))
* **federation:** publish Trust Marks in an Entity Configuration ([4954e4c](https://github.com/IDFoundry/FAPIgo/commit/4954e4cff2ee3b7a6d177bedb9ce69b3b5a7c548))
* **federation:** report why automatic registration refused a client ([645c8f5](https://github.com/IDFoundry/FAPIgo/commit/645c8f53b83b6c3b5a87ede1415961e801b8263f))
* **keys:** write a published key set as a JWKS response ([20febaa](https://github.com/IDFoundry/FAPIgo/commit/20febaa29cd1c235271c00ff9421ccb8b83958d2))
* **server:** advertise automatic registration and claims parameter support ([ef96cb4](https://github.com/IDFoundry/FAPIgo/commit/ef96cb4133d8c1dafe342537405f0b9f9056e5ae))
* **server:** build whole PAR, CIBA and token requests from an *http.Request ([b8d8c91](https://github.com/IDFoundry/FAPIgo/commit/b8d8c91f243191957b426a73845eea65b40e4e02))
* **server:** tell the consent screen who the client is ([52b818d](https://github.com/IDFoundry/FAPIgo/commit/52b818d8737dc97133791cb904ca60de0cb28407))


### Bug Fixes

* **client:** reject a callback completed by another issuer's client ([572f7dc](https://github.com/IDFoundry/FAPIgo/commit/572f7dcde0e87c4171bec92982696341573b4957))
* **ephemeral:** reject client key specs NewClientKeySource can't serve ([29f5331](https://github.com/IDFoundry/FAPIgo/commit/29f53318acf14317bdde3c3331fe67a2cf98df76))
* **ephemeral:** treat a key spec with no keys as a client with no keys ([f2391a8](https://github.com/IDFoundry/FAPIgo/commit/f2391a8bb6737c53b3fa71712225917658ad161d))
* **examples:** harden federated-union's consent and scenes, use library presets ([a1f3905](https://github.com/IDFoundry/FAPIgo/commit/a1f390504cb3a069626cd60e295250f0fe408ae0))

## [0.39.0](https://github.com/IDFoundry/FAPIgo/compare/v0.38.0...v0.39.0) (2026-09-28)


### ⚠ BREAKING CHANGES

* **federation:** federation.Resolver.VerifyTrustMark takes a fourth argument, a TrustMarkAccreditation. Pass RequireFederationAccreditation to require the Trust Anchor's accreditation of the issuer, or AcceptAnyFederationIssuer to keep the previous behaviour. Trust Marks without a kid header are rejected.
* **server:** server.New rejects a Config.Extensions registry with a ReturnInTokenClaims definition named like a server-managed claim or an OIDC standard identity claim (for example email, acr or sub). Rename the extension, or drop ReturnInTokenClaims if the value only needs to reach the interaction step.
* **server:** identity claims requested with the OIDC claims parameter are no longer released unless the application approves them. Show InteractionRequest.RequestedClaims (or the backchannel equivalent) to the user and set GrantedAuthorization.ApprovedIdentityClaims to the approved names; nil releases none.
* **backchannelhttp:** backchannelhttp.New takes only a Config; pass the transport settings (dial and TLS handshake timeouts, and any loopback or private-host exceptions) in Config.Transport instead of an HTTP client.
* **federation:** federation.Limits.MaxAuthorityHints (and server.AutomaticRegistrationConfig.MaxAuthorityHints when automatic registration is configured) is required, and NewResolver rejects zero. Set it to a small positive number such as 5.

### Features

* **federation:** bound authority_hints fetched per Trust Chain resolution ([efe31b4](https://github.com/IDFoundry/FAPIgo/commit/efe31b4b83cfa4578aa31826264c7d672f9284a9))
* **federation:** let VerifyTrustMark require the federation's accreditation of the issuer ([85e4aa3](https://github.com/IDFoundry/FAPIgo/commit/85e4aa32019ea79aaa7f4f84f3c457e76ba56549))
* **server:** release requested identity claims only once the user approves them ([a53a820](https://github.com/IDFoundry/FAPIgo/commit/a53a8201c71e969fb74218dfd765f0fd03235f9a))


### Bug Fixes

* **backchannelhttp:** always send CIBA ping notifications through a guarded client ([ec7b924](https://github.com/IDFoundry/FAPIgo/commit/ec7b924f2bd7ac799c5b0d636e3379d7e412a17b))
* **fapihttp:** block the RFC 8215 local-use NAT64 prefix ([00a13ed](https://github.com/IDFoundry/FAPIgo/commit/00a13edb4d638e8d7e012e6afc9ea0ac4cbdde46))
* **resource:** record DPoP nonces and jtis only for a valid access token ([f4aeae6](https://github.com/IDFoundry/FAPIgo/commit/f4aeae6ed75fcf378c9e3249d9cea84b130eb190))
* **server:** bound request parameter count and size for hand-built forms ([5be5256](https://github.com/IDFoundry/FAPIgo/commit/5be52565c0bca611cfc78390c82ee6344b83dd79))
* **server:** clamp requested_expiry before converting it to a duration ([b4e97a5](https://github.com/IDFoundry/FAPIgo/commit/b4e97a50379817f0346415a839e0f161b84b41fa))
* **server:** reject a client_id that doesn't match the client assertion ([5a01223](https://github.com/IDFoundry/FAPIgo/commit/5a0122387d82d05a8f58b43aeb47f242bf9a279a))
* **server:** reject token-claim extensions named like managed claims ([2efd2d9](https://github.com/IDFoundry/FAPIgo/commit/2efd2d963a33c4a22047eb6006cf39db549c4733))

## [0.38.0](https://github.com/IDFoundry/FAPIgo/compare/v0.37.0...v0.38.0) (2026-09-27)


### ⚠ BREAKING CHANGES

* under AssuranceProduction, server.New and client.New now reject any Dependencies.Random other than crypto/rand.Reader, including a wrapper around it. Pass crypto/rand.Reader directly.

### Features

* **client:** expose the server's OAuth error response on client.Error ([c006df8](https://github.com/IDFoundry/FAPIgo/commit/c006df8a5a8149fb3c7305c3ec0be6af490d2b8c))
* require crypto/rand.Reader as Dependencies.Random under production assurance ([5c2c82e](https://github.com/IDFoundry/FAPIgo/commit/5c2c82e6869ebccb89562f41a9ca198d909579bd))


### Bug Fixes

* reject case-variant JSON member names in JOSE and metadata parsing ([707772e](https://github.com/IDFoundry/FAPIgo/commit/707772ec3bb673a838f9bba25fc8b994d6fd40db))
* **server:** return invalid_scope for a scope the client isn't allowed ([02cf7e0](https://github.com/IDFoundry/FAPIgo/commit/02cf7e0624b1c7095c17780a735277dbe1127070))

## [0.37.0](https://github.com/IDFoundry/FAPIgo/compare/v0.36.0...v0.37.0) (2026-09-27)


### ⚠ BREAKING CHANGES

* **client:** AuthorizationCallback now requires Session, and a callback without one is rejected. Store the SessionHandle from BeginAuthorization in an HttpOnly, Secure, SameSite=Lax cookie when redirecting the browser, read it back with client.ParseSessionHandle when the callback arrives, and pass it as Session. fapitest's RunAuthorizationCodeFlowWithCallback now takes the session handle as its second argument.
* under AssuranceProduction, server and client signing keys and client decryption keys must declare durable key custody. Pass keys.DeclareCustody to keys.NewKeyManagerFromSigners, keys.NewDecrypter or keys.NewSingleKeyDecrypter, or implement keys.KeyCustodyAssurance on a custom KeyManager or Decrypter. keys/ephemeral is rejected in production.

### Features

* require declared key custody for signing and decryption keys in production ([0168303](https://github.com/IDFoundry/FAPIgo/commit/01683037d501aa7eb493bf114b83b9470e198bbe))


### Bug Fixes

* **client:** bind authorization callbacks to the user agent that began the flow ([59618e7](https://github.com/IDFoundry/FAPIgo/commit/59618e7525f156b73a4399774a6d5ab9a7199e5c))

## [0.36.0](https://github.com/IDFoundry/FAPIgo/compare/v0.35.0...v0.36.0) (2026-09-27)


### ⚠ BREAKING CHANGES

* **server:** X5CAttesterChain now requires IssuerBinding, and New rejects the zero value. Choose AttesterIssuerInCertificate when attester certificates carry the attester identifier as a URI SAN (the signing certificate must name the client's ExpectedAttesterIssuer), or AttesterIssuerByTrustAnchors when each client's trust anchors belong to its attester alone. Without a binding, any attester certified under a shared anchor could authenticate as another attester's clients ([#393](https://github.com/IDFoundry/FAPIgo/issues/393))

### Features

* **server:** bind X5CAttesterChain certificates to the client's attester ([#393](https://github.com/IDFoundry/FAPIgo/issues/393)) ([5d7f413](https://github.com/IDFoundry/FAPIgo/commit/5d7f41391337666bf03e3bc4754f1a0f8c6528aa))


### Bug Fixes

* **server:** reserve c_hash and s_hash in application ID token claims ([a1c4e4f](https://github.com/IDFoundry/FAPIgo/commit/a1c4e4f1939014c43786fbd13440a5b190cf9529))

## [0.35.0](https://github.com/IDFoundry/FAPIgo/compare/v0.34.0...v0.35.0) (2026-09-27)


### Features

* **client:** add Config.OAuthOnly for clients that never handle ID tokens ([7456ab4](https://github.com/IDFoundry/FAPIgo/commit/7456ab4a19b0d392a58b44dd6acdf7e083d6fba1))
* **client:** add StaticAttestation for a wallet holding one attestation ([01b7d30](https://github.com/IDFoundry/FAPIgo/commit/01b7d301633e25d79cbb568a5bbf1050b79d1f67))
* **keys:** add LocalIssuerKeys for verifiers in the authorization server's process ([4190b90](https://github.com/IDFoundry/FAPIgo/commit/4190b90643dc2115882cf74f719a75da06927005))
* **server:** expose registered extension values at the interaction step ([e7baf03](https://github.com/IDFoundry/FAPIgo/commit/e7baf039ab6bd995d63a6a2ba15324d75fe25d85))


### Bug Fixes

* **client:** require Limits.MaxIDTokenLifetime only when ID tokens are possible ([e1b3e27](https://github.com/IDFoundry/FAPIgo/commit/e1b3e27377fbea4f7cd80b820f395ef2c77f0921))

## [0.34.0](https://github.com/IDFoundry/FAPIgo/compare/v0.33.0...v0.34.0) (2026-09-27)


### ⚠ BREAKING CHANGES

* **server:** a server with Config.AttestationBasedClientAuthentication set must supply Dependencies.AttesterTrust — New rejects nil. Pass server.RegisteredAttesterKeys{} to keep the previous behaviour, or server.X5CAttesterChain{TrustAnchors: ...} to verify the attestation's x5c certificate chain (HAIP 1.0 §4.4.1).

### Features

* **server:** verify client attestations by their x5c certificate chain ([325f5ec](https://github.com/IDFoundry/FAPIgo/commit/325f5ec0dde79c5f3cc1efb40fe8a9b7682479ab))

## [0.33.0](https://github.com/IDFoundry/FAPIgo/compare/v0.32.0...v0.33.0) (2026-09-26)


### ⚠ BREAKING CHANGES

* **server:** Limits.MaxIDTokenClaimsBytes is required unless Config.OAuthOnly is set — New rejects a zero value, like every other Limits field. Configs built from RecommendedLimits() get 4096; a hand-built Limits must set it.
* **storage:** custom TransactionStore, GrantStore and BackchannelAuthenticationStore implementations must replace the removed per-field columns with a single Request or Grant value, persisted and returned unmodified. Records written by a previous version cannot be read after upgrading; they are all short-lived (pushed requests, authorization codes, CIBA requests) except refresh tokens, which clients must re-obtain.

### Features

* add client PushedRequestEncoding and fix federation RP conformance ([#371](https://github.com/IDFoundry/FAPIgo/issues/371)) ([28333c3](https://github.com/IDFoundry/FAPIgo/commit/28333c355f584c8b5aff2271c6a349c1ed54bac3))
* **server:** add Limits.MaxIDTokenClaimsBytes to bound ID token size ([dc4e077](https://github.com/IDFoundry/FAPIgo/commit/dc4e077c0e704f2b1429bf0e48d34fb03709283b))
* **server:** application-supplied ID token claims at authorization time ([a09b7cb](https://github.com/IDFoundry/FAPIgo/commit/a09b7cb8936c6fe70386de68522ee54503607e6f))
* **storage:** persist grants and requests as opaque server-owned payloads ([4c23620](https://github.com/IDFoundry/FAPIgo/commit/4c2362062703d77c75b136e8fc17fcb9c2fe95d8))


### Bug Fixes

* **server:** accept loopback http redirect URIs outside production ([fa0be87](https://github.com/IDFoundry/FAPIgo/commit/fa0be8730838b6dbcb23068f0155823ed379898e))
* **server:** reject invalid UTF-8 subject, acr/amr and ID token claim names ([26546be](https://github.com/IDFoundry/FAPIgo/commit/26546be1f949bfaa8ecea469f1ef1b25bc6a8c52))
* treat a bracketed IPv6 loopback host without a port as loopback ([4a52e60](https://github.com/IDFoundry/FAPIgo/commit/4a52e609303afd9c30755e33fd75d00e094f69cc))

## [0.32.0](https://github.com/IDFoundry/FAPIgo/compare/v0.31.0...v0.32.0) (2026-09-23)


### Features

* add AllowedClientAuthMethods to federation automatic registration ([#366](https://github.com/IDFoundry/FAPIgo/issues/366)) ([cdad8e2](https://github.com/IDFoundry/FAPIgo/commit/cdad8e29a2f06d493225ee32d8305d673993262e))


### Bug Fixes

* accept only the issuer as client assertion aud for non-CIBA clients ([#370](https://github.com/IDFoundry/FAPIgo/issues/370)) ([3f94297](https://github.com/IDFoundry/FAPIgo/commit/3f94297fa153f574ad180743ecd739bddf43cfe4))
* return unauthorized_client for clients not permitted to use CIBA ([e598c3c](https://github.com/IDFoundry/FAPIgo/commit/e598c3c5d2e479954417152532c598bc9b8ce3a5))

## [0.31.0](https://github.com/IDFoundry/FAPIgo/compare/v0.30.0...v0.31.0) (2026-09-19)


### ⚠ BREAKING CHANGES

* client.Config.RequireAuthorizationResponseIss (bool) is renamed to AuthorizationResponseIssPolicy (AuthorizationResponseIssPolicy) and is now required. Existing callers must set it explicitly: RequireAuthorizationResponseIss (matches former true) or TolerateAbsentAuthorizationResponseIss (matches former false/zero value).

### Features

* gate ClientKeySource/IssuerKeySource/ClientEncryptionKeySource behind KeySourceAssurance ([54497b9](https://github.com/IDFoundry/FAPIgo/commit/54497b959cb9b3202604dd5c374a9dd1e4e6216b))
* require explicit AuthorizationResponseIssPolicy ([ef83978](https://github.com/IDFoundry/FAPIgo/commit/ef839780c4d304378990a21d08cd1a52545f7c28))


### Bug Fixes

* bump Go toolchain to 1.26.6 for 6 stdlib CVEs ([51804e2](https://github.com/IDFoundry/FAPIgo/commit/51804e250cfc3417579ae8aae9b51cd9315b6149))

## [0.30.0](https://github.com/IDFoundry/FAPIgo/compare/v0.29.0...v0.30.0) (2026-09-18)


### ⚠ BREAKING CHANGES

* server.Dependencies.MTLSClientCAs is renamed to ClientCertificateTrust and is now required. Existing callers that left it unset must add ClientCertificateTrust: server.NoClientCertificateChainTrust{} (matching prior behavior) or server.TrustedClientCAs{Roots: ...} (enabling this package's own chain check); callers that already set MTLSClientCAs should switch to

### Features

* add DPoP claim-mismatch and PAR round-trip fuzz targets ([50259c7](https://github.com/IDFoundry/FAPIgo/commit/50259c7eb5c0999877e53b00bf0dfa83e6362371))
* add DPoP claim-mismatch and PAR round-trip fuzz targets ([ba6fc11](https://github.com/IDFoundry/FAPIgo/commit/ba6fc1147985b8c375f643c59c6320c26609eaba))
* add DPoP/client-attestation header extraction helpers ([125fbdd](https://github.com/IDFoundry/FAPIgo/commit/125fbdd0ca207fae51a426cb63e204b197af4324))
* add DPoP/client-attestation header extraction helpers ([f7b319c](https://github.com/IDFoundry/FAPIgo/commit/f7b319c86d9d1443e2a57be94affd060893cba01))
* add fuzz target for internal/jwe.Decrypt ([#347](https://github.com/IDFoundry/FAPIgo/issues/347)) ([639aebb](https://github.com/IDFoundry/FAPIgo/commit/639aebbee6fde562e9fdad0d40c1f2a0aa497af9))
* add fuzz targets for federation Entity Statement/Trust Mark parsing ([0ae76f2](https://github.com/IDFoundry/FAPIgo/commit/0ae76f2834375a3a78c86b31f7ef4719f6658533))
* add fuzz targets for JARM responses and access/ID tokens ([8ef0de0](https://github.com/IDFoundry/FAPIgo/commit/8ef0de01da63020e731fa034c105c943e1b35846))
* add fuzz targets for PAR form decoding and metadata parsing ([68c857f](https://github.com/IDFoundry/FAPIgo/commit/68c857f1dbd580ff9b6aacd8e2b420b9e4951d6d))
* add fuzz targets for RAR parsing and PAR response decoding ([#351](https://github.com/IDFoundry/FAPIgo/issues/351)) ([fff00c3](https://github.com/IDFoundry/FAPIgo/commit/fff00c3018209d1fe915489ca21065398af7e8cd))
* add fuzz targets for the remaining client-supplied compact JWTs ([4ae502b](https://github.com/IDFoundry/FAPIgo/commit/4ae502b2f4ef9532ebd5c94a7c2b1a5690ab3df9))
* add fuzz targets found in a final security-critical review ([f03085c](https://github.com/IDFoundry/FAPIgo/commit/f03085cc251b39bec8deca4c2f0181142075406f))
* add native Go fuzz targets and a daily fuzz CI job ([#344](https://github.com/IDFoundry/FAPIgo/issues/344)) ([3473b30](https://github.com/IDFoundry/FAPIgo/commit/3473b308534930ec8c67a79b14fefc1ee13e11c1))
* add tamper-detection fuzz targets for jose Sign and jwe Encrypt ([5024eac](https://github.com/IDFoundry/FAPIgo/commit/5024eac4818edda31a93a724cf953fa3a6d5452d))
* add tamper-detection fuzz targets for jose Sign and jwe Encrypt ([1318929](https://github.com/IDFoundry/FAPIgo/commit/131892946d7f0550dabf356449f733666fb3605b))
* **client,server:** defense-in-depth iss/aud/exp checks on signed UserInfo responses ([87f500f](https://github.com/IDFoundry/FAPIgo/commit/87f500f2a36ae3cecdd9a3db9855931cb4a65716))
* **client:** expose validated iss/aud/nonce/azp on IDTokenClaims ([35e7f23](https://github.com/IDFoundry/FAPIgo/commit/35e7f23e8bc98b2004b45edeaa2c4fbbcdfb6ab5))
* complete fuzz coverage for internal/federation's Parse* functions ([46b44cc](https://github.com/IDFoundry/FAPIgo/commit/46b44cc9948c3c927dd6f397f49b6ca2183c5ea7))
* require explicit ClientCertificateTrust for mTLS chain verification ([7e5dc0a](https://github.com/IDFoundry/FAPIgo/commit/7e5dc0ab1e0db3ee00710a1ec451d4b40de6c07b))
* **resource:** expose validated iss/aud/iat on resolved access tokens ([a10d37b](https://github.com/IDFoundry/FAPIgo/commit/a10d37bf2629e13ec40c278416d274bec80eccea))
* **server:** set at_hash when issuing an ID token alongside an access token ([dc81207](https://github.com/IDFoundry/FAPIgo/commit/dc81207d22250edd91f9ee0149b51ae30a817321))


### Bug Fixes

* **client:** verify at_hash when an ID token carries it ([2a7f43c](https://github.com/IDFoundry/FAPIgo/commit/2a7f43c91eb02576fae7f245de00af7fc24ab724))
* recognize a third suite-internal flake signature in retry-flaky-modules ([2929f5a](https://github.com/IDFoundry/FAPIgo/commit/2929f5a1cbca4e07ce537ef9549da1bc04efda80))
* reduce federation.Resolver.finalizeTrustChain's parameter count ([a5bb46e](https://github.com/IDFoundry/FAPIgo/commit/a5bb46e3002044825c7bbd0c2eee05ccbf5e4493))

## [0.29.0](https://github.com/IDFoundry/FAPIgo/compare/v0.28.0...v0.29.0) (2026-09-17)


### ⚠ BREAKING CHANGES

* ignore unrecognized authorization request parameters at PAR/CIBA ([#304](https://github.com/IDFoundry/FAPIgo/issues/304))

### Features

* **client:** add client-side Attestation-Based Client Authentication ([#317](https://github.com/IDFoundry/FAPIgo/issues/317)) ([ca54d10](https://github.com/IDFoundry/FAPIgo/commit/ca54d1019b0300042320f36ba2d8257fa5ff7d9a))
* **client:** add DiscoverViaFederation, the RP-side federation.Resolver consumer ([7d27b57](https://github.com/IDFoundry/FAPIgo/commit/7d27b57dad44b21e4c95df84c5525bdd6e21e619))
* **client:** support the Attestation Challenge claim client-side ([b80054b](https://github.com/IDFoundry/FAPIgo/commit/b80054b777a7e8d5841e8267b48d3dea95817b6b))
* **cmd/conformance-as:** add a runtime Trust Anchor admin endpoint ([e034aed](https://github.com/IDFoundry/FAPIgo/commit/e034aed9e74cf6851d5fdd2a9cac01ba92120ff6))
* **cmd/conformance-client:** add -profile=federation for the OIDF RP test plan ([#321](https://github.com/IDFoundry/FAPIgo/issues/321)) ([7249381](https://github.com/IDFoundry/FAPIgo/commit/7249381d9b51aa21a96e7ba65a9d82c8b6a851fa))
* **conformance:** wire -profile=federation into run-all.sh/CI ([146e44f](https://github.com/IDFoundry/FAPIgo/commit/146e44f9b6696a52e47e0761cc83a11b6e3ecd7b))
* **fapihttp,federation:** serve a live federation_resolve_endpoint ([9d8df42](https://github.com/IDFoundry/FAPIgo/commit/9d8df42693785940510763146f0354469c2b1aa2))
* **fapitest:** add PeerTLSConfig, promoted from cmd/conformance-as ([6553166](https://github.com/IDFoundry/FAPIgo/commit/655316668f296f1596df8b79f35c4b29d19f6c64))
* **fapitest:** add SelfSignedServerCert, promoted from cmd/conformance-client ([d1c7845](https://github.com/IDFoundry/FAPIgo/commit/d1c7845fd51c441cd8a62f2f73ca087b4fb7e717))
* **federation:** add Federation Historical Keys endpoint (§8.7), both sides ([7f66998](https://github.com/IDFoundry/FAPIgo/commit/7f66998b93a8f8d2851a624a8380f2100882176c))
* **federation:** add OpenIDRelyingPartyMetadata, promoted from cmd/conformance-client ([fd20e6a](https://github.com/IDFoundry/FAPIgo/commit/fd20e6a887fd5c954552e16f68a17cbbd9117deb))
* **federation:** add request-parsing support for the Trust Mark endpoint ([fa8a63e](https://github.com/IDFoundry/FAPIgo/commit/fa8a63ece7f8b7998fb5acb44c9be3d1209db883))
* **federation:** add Resolve endpoint (§8.3) support, consumer side ([ccfe4b4](https://github.com/IDFoundry/FAPIgo/commit/ccfe4b4b0f9712ee7b6b8a716df0a9c019b7a3c6))
* **federation:** add ResolveIssuer, the Resolve endpoint producer side ([8211c39](https://github.com/IDFoundry/FAPIgo/commit/8211c39cdb8b30d32978f5dcde7c5a8c97a4a7ec))
* **federation:** add WriteEntityStatement, promoted from 4 conformance binaries ([df72cca](https://github.com/IDFoundry/FAPIgo/commit/df72cca07edabf12b702b3ab6f84cce887af0738))
* **federation:** include verified Trust Marks in a Resolve Response ([6fbf72e](https://github.com/IDFoundry/FAPIgo/commit/6fbf72e808034ed6c9de62b1c2e2872ff26f5e28))
* **federation:** parse and validate Subordinate Listing filter parameters ([8974c1f](https://github.com/IDFoundry/FAPIgo/commit/8974c1f09ea0588db76b75e2fe20ecd1ae3c3d8e))
* **federation:** support every RFC 8705 mTLS method in Automatic Registration ([4012831](https://github.com/IDFoundry/FAPIgo/commit/4012831f9b663b96f478255566f7bd738d7f3e7d))
* implement attestation-based client authentication ([2707dcd](https://github.com/IDFoundry/FAPIgo/commit/2707dcd69529d72dfa752e1d01eb22b732115662))
* **server:** advertise dpop_signing_alg_values_supported and authorization_details_types_supported ([bab2c43](https://github.com/IDFoundry/FAPIgo/commit/bab2c431bf2bc8b952702871bace073c4b8e28af))


### Bug Fixes

* address SonarCloud/CodeQL findings on the trust anchor admin PR ([4d5ed42](https://github.com/IDFoundry/FAPIgo/commit/4d5ed420c3d2d5abd3d6f66bf9ba1fc08a7d537f))
* **client:** stop buildPushedRequestForm mutating its caller's params map ([4756502](https://github.com/IDFoundry/FAPIgo/commit/4756502ed1bc8ee9081f83921225ce8f94935994))
* **cmd/conformance-as:** give the federation resolver its own peer-trusting fetcher ([1cd45be](https://github.com/IDFoundry/FAPIgo/commit/1cd45be98227622ed5f44fbe826e784e91ba85cb))
* **conformance:** detect a silently SKIPPED federation module as unexpected ([#314](https://github.com/IDFoundry/FAPIgo/issues/314)) ([9c58852](https://github.com/IDFoundry/FAPIgo/commit/9c588526deb922c2b04d9e7cc4c4a8725a9da08f))
* deduplicate SelfSignedClientCert/SelfSignedServerCert ([f50594c](https://github.com/IDFoundry/FAPIgo/commit/f50594cf4a71a13d277ec24ceb52ea8e388a27ac))
* **docs:** badge follow-ups from the README refresh ([dcb8a9b](https://github.com/IDFoundry/FAPIgo/commit/dcb8a9be1ce6763155ca4f76bdd85d6de810139e))
* **docs:** drop the retired Go Report Card badge ([61b1a0a](https://github.com/IDFoundry/FAPIgo/commit/61b1a0a9d46f1553654d4be2782c985b258adc98))
* **docs:** serve the OpenID Certified badge with a white background baked in ([ba8d789](https://github.com/IDFoundry/FAPIgo/commit/ba8d789c59269aa084cd613b54cb29f0275f05b3))
* ignore unrecognized authorization request parameters at PAR/CIBA ([#304](https://github.com/IDFoundry/FAPIgo/issues/304)) ([597f2a7](https://github.com/IDFoundry/FAPIgo/commit/597f2a785ed0196b1b1a90e200b4e601f58e6e47))
* move NOSONAR go:S4830 suppression to the line SonarCloud actually reports ([7494381](https://github.com/IDFoundry/FAPIgo/commit/749438105bb40a5fe20928f8b7f23d591480e562))
* place codeql suppression comment on its own line before the alert ([1f0df77](https://github.com/IDFoundry/FAPIgo/commit/1f0df774b41a0a681d1f78ead7db25d417cd04e8))
* **server:** reject a bare request_uri PAR form parameter ([3a3b4df](https://github.com/IDFoundry/FAPIgo/commit/3a3b4dfe252f0ce2fe77d4919e80967fdd9a275d))
* suppress CodeQL's disabled-certificate-check alert on peerTLSConfig ([6ac2903](https://github.com/IDFoundry/FAPIgo/commit/6ac29037d17be703be7bc894bf37ba63b5c487e8))

## [0.28.0](https://github.com/IDFoundry/FAPIgo/compare/v0.27.0...v0.28.0) (2026-09-14)


### ⚠ BREAKING CHANGES

* **client:** add session-store assurance gate mirroring server ([#294](https://github.com/IDFoundry/FAPIgo/issues/294))

### Features

* **backchannelhttp:** add hardened CIBA ping-notification sender ([1cbecc0](https://github.com/IDFoundry/FAPIgo/commit/1cbecc0d421c50b17d27519a759dace17215e2f8))
* **client:** add session-store assurance gate mirroring server ([#294](https://github.com/IDFoundry/FAPIgo/issues/294)) ([ec91ae5](https://github.com/IDFoundry/FAPIgo/commit/ec91ae5745ffa78c48ddf4ad0ae5fd89c7396528))
* **client:** auto-enable RFC 9207 iss enforcement via NewFromDiscovery ([0a2ff9f](https://github.com/IDFoundry/FAPIgo/commit/0a2ff9f9ad4f6a6e490de599c42c1a5b579dbf70))
* **client:** validate declared config against discovery at construction ([ea77381](https://github.com/IDFoundry/FAPIgo/commit/ea77381c50cda9670cecb134388c0efd35df8cd1))
* **fapitest:** export SelfSignedClientCert ([832be68](https://github.com/IDFoundry/FAPIgo/commit/832be6892ab777eb4005146a1d6c9b31bcc5ca27))
* **server:** add AlgorithmSet/KeyManagementAlgorithmSet/ContentEncryptionAlgorithmSet.Strings ([32a346d](https://github.com/IDFoundry/FAPIgo/commit/32a346da4d9bed7c5a008ca8ac431e2a27c479dd))
* **server:** add BackchannelInteractionRequired.WriteJSON ([eadc09c](https://github.com/IDFoundry/FAPIgo/commit/eadc09cd2d81cfdd38c61d8adff66449391566d7))
* **server:** add NewBackchannelNotificationRequest ([77bd584](https://github.com/IDFoundry/FAPIgo/commit/77bd584dff4cff7862ae45f129c44391ea44d991))
* **server:** add optional chain-trust gate for PKI mTLS client auth ([#296](https://github.com/IDFoundry/FAPIgo/issues/296)) ([57d167d](https://github.com/IDFoundry/FAPIgo/commit/57d167dcf84cc4342015936890b23093fccada5c))
* **server:** add ParseInteractionHandle/ParseBackchannelAuthenticationHandle ([#290](https://github.com/IDFoundry/FAPIgo/issues/290)) ([5e2eb37](https://github.com/IDFoundry/FAPIgo/commit/5e2eb37f242cf7ef22da5126a38a05e64b5b72f7))
* **server:** add PushAuthorizationResult.WriteJSON ([1864457](https://github.com/IDFoundry/FAPIgo/commit/1864457af9df76e937cbfff8c62b31357f093a0c))
* **server:** complete AssuranceProduction store-assurance gate ([#295](https://github.com/IDFoundry/FAPIgo/issues/295)) ([f0bd7d9](https://github.com/IDFoundry/FAPIgo/commit/f0bd7d9d9738e48f5904209c348bc71ac031b768))


### Bug Fixes

* **backchannelhttp:** check res.Body.Close error per repo convention ([3c804da](https://github.com/IDFoundry/FAPIgo/commit/3c804da0f57da9856c805325691ebf6476261f29))
* **client:** assert TLS on the PAR/token POST path ([#292](https://github.com/IDFoundry/FAPIgo/issues/292)) ([d5f9c58](https://github.com/IDFoundry/FAPIgo/commit/d5f9c589da3ea01438057ccace94420c03772ace))
* **conformance:** make setup-config self-healing, not a one-time skip ([fa8d898](https://github.com/IDFoundry/FAPIgo/commit/fa8d898b2469fa50e74d88a93c02ea774cdd4b14))
* **conformance:** resync AS test-client public keys with local plan configs ([e9361e4](https://github.com/IDFoundry/FAPIgo/commit/e9361e45010af21b732ea6d5457ce01de4db30b9))
* **jose:** reject RSA keys above a maximum modulus size ([#297](https://github.com/IDFoundry/FAPIgo/issues/297)) ([67afd6f](https://github.com/IDFoundry/FAPIgo/commit/67afd6fad843b85c3862c9772efc77fce524055f))
* **server:** close codecov coverage gap in NewBackchannelNotificationRequest ([79e1c76](https://github.com/IDFoundry/FAPIgo/commit/79e1c7621c6bb526ce355ae340cb8904c59e6f71))

## [0.27.0](https://github.com/IDFoundry/FAPIgo/compare/v0.26.0...v0.27.0) (2026-09-12)


### ⚠ BREAKING CHANGES

* **server:** server.Metadata.BackchannelAuthenticationEndpoint and every field of server.MTLSEndpointAliases are now *fapi.URL, not fapi.URL.

### Features

* **client:** add MTLSEndpoints.ApplyForSenderConstrain/ApplyForClientAuth ([5b1b91f](https://github.com/IDFoundry/FAPIgo/commit/5b1b91faed5e56cacfdc2f84baedf92ed7718e3c))
* **client:** wire OpenID Federation self-issuance into client.Config ([#257](https://github.com/IDFoundry/FAPIgo/issues/257)) ([d01a08c](https://github.com/IDFoundry/FAPIgo/commit/d01a08caa62858ddc4d7e128a3c3c79f9ca1fcf5))
* **conformance-as:** add OpenID Federation self-issuance support ([#261](https://github.com/IDFoundry/FAPIgo/issues/261)) ([e1ccc23](https://github.com/IDFoundry/FAPIgo/commit/e1ccc239a6ffdcc3c0aa6c6f8f7cd2997eda033f))
* **conformance:** add a standing OpenID Federation Trust Anchor ([#263](https://github.com/IDFoundry/FAPIgo/issues/263)) ([61013f0](https://github.com/IDFoundry/FAPIgo/commit/61013f0ba1dcb627fbcc31112385ecf896ea2358))
* enforce OpenID Federation §12.1.1 request object rules for automatically-registered clients ([1b90464](https://github.com/IDFoundry/FAPIgo/commit/1b90464310a706f905c74161f19d075923032166))
* **errors:** add resource.Error.WriteJSON/NewError and WriteError helpers ([7d9574d](https://github.com/IDFoundry/FAPIgo/commit/7d9574d9c0d0adbe7a1a5310f9895febb6f57db7))
* **federation:** add automatic client registration (OpenID Federation 1.0 §12.1) ([fdba8f0](https://github.com/IDFoundry/FAPIgo/commit/fdba8f0228d41d0b92dbd2f9a4e9c38a1a29bc4b))
* **federation:** add internal Entity Statement primitives (OpenID Federation 1.0) ([25d8eca](https://github.com/IDFoundry/FAPIgo/commit/25d8ecaade1d87e834bbac59f7ee7f369bcfea38))
* **federation:** add SelfIssuer for self-issuing an Entity Configuration ([ebbba04](https://github.com/IDFoundry/FAPIgo/commit/ebbba0435a9970551569b6ec9ea42178d328fbb9))
* **federation:** add SubordinateIssuer for entities acting as a Trust Anchor/Intermediate ([#273](https://github.com/IDFoundry/FAPIgo/issues/273)) ([a79516b](https://github.com/IDFoundry/FAPIgo/commit/a79516ba2d1688e2f667f85f4441d283357ef5b5))
* **federation:** add trust chain resolver (OpenID Federation 1.0 Phase 2) ([784f1b0](https://github.com/IDFoundry/FAPIgo/commit/784f1b00802c704eb8d6488ac0c0e29e5ad9e5e7))
* **federation:** add Trust Mark Status and Trust Marked Entities Listing ([21c9409](https://github.com/IDFoundry/FAPIgo/commit/21c94098179e465c14ef51327975e39fedc2c5b9))
* **federation:** enforce naming_constraints and allowed_entity_types ([4c913e5](https://github.com/IDFoundry/FAPIgo/commit/4c913e5d60c11afcb4b2eae2c0c4023c4da5e351))
* **federation:** enforce per-statement max_path_length constraint ([c214e99](https://github.com/IDFoundry/FAPIgo/commit/c214e990a41e2b950a675779d3ee8bba272f807f))
* **federation:** support CIBA and client_credentials for automatically-registered clients ([46ec0f7](https://github.com/IDFoundry/FAPIgo/commit/46ec0f7d53190a84e5ebbec449487fad428eaa7f))
* **federation:** support jwks_uri in automatic client registration ([0b27a74](https://github.com/IDFoundry/FAPIgo/commit/0b27a7464a65b0541a4f4bc28752843df3c43ebb))
* **federation:** validate Trust Mark delegation (OpenID Federation 1.0 §7.2) ([0a14dc7](https://github.com/IDFoundry/FAPIgo/commit/0a14dc723ea27880016e2d8222e62a452f5814de))
* **federation:** verify Trust Marks (OpenID Federation 1.0 §7) ([00356a2](https://github.com/IDFoundry/FAPIgo/commit/00356a232ef02cfd5dea9eb03b75e01ee61ca8af))
* **server:** add FormRequest.Get ([#282](https://github.com/IDFoundry/FAPIgo/issues/282)) ([39be5ca](https://github.com/IDFoundry/FAPIgo/commit/39be5cad5c98e6b918079c77f01eefef5760bb1b))
* **server:** add TokenResult.WriteJSON ([5addc46](https://github.com/IDFoundry/FAPIgo/commit/5addc46393f9f9e892ea96a069c5c1662a6451d9))
* **server:** export FAPIRWTLSCipherSuites ([a3b5451](https://github.com/IDFoundry/FAPIgo/commit/a3b54518b2637faf37e0bb6db5643e966a5b9a01))
* **server:** wire automatic client registration into server.Config ([73e4633](https://github.com/IDFoundry/FAPIgo/commit/73e46335f67bbf3b7e6beb9038497aefb8493989))
* **server:** wire OpenID Federation self-issuance into server.Config ([aab3d61](https://github.com/IDFoundry/FAPIgo/commit/aab3d61d7547e6e22b4346b5613503a0cc9bccb4))


### Bug Fixes

* **conformance:** fix /api/runner call and record a second known warning ([#272](https://github.com/IDFoundry/FAPIgo/issues/272)) ([8251799](https://github.com/IDFoundry/FAPIgo/commit/825179958cf3adf53dfafa915bca5a7b27160b00))
* remove dead store flagged by staticcheck in Resolve ([6082e64](https://github.com/IDFoundry/FAPIgo/commit/6082e64aab6a57fb91846f9577ccfb9e29f7392d))
* resolve CodeQL allocation-size-overflow finding, raise test coverage ([a162603](https://github.com/IDFoundry/FAPIgo/commit/a162603c1c01ef8a26178826d23746703de96a83))
* **server:** omit optional metadata URL fields instead of empty strings ([d8584e0](https://github.com/IDFoundry/FAPIgo/commit/d8584e089e6967e49e2696014470422138070506))
* **server:** suppress gosec G117 false positive on TokenResult.WriteJSON ([e7d32f0](https://github.com/IDFoundry/FAPIgo/commit/e7d32f004af9cc511b9fe0375ac492630854dd98))

## [0.26.0](https://github.com/IDFoundry/FAPIgo/compare/v0.25.0...v0.26.0) (2026-09-10)


### Features

* add RequestClientCredentialsToken (RFC 6749 §4.4) ([#249](https://github.com/IDFoundry/FAPIgo/issues/249)) ([8c7de04](https://github.com/IDFoundry/FAPIgo/commit/8c7de0446e537f7e76690b63e43f1ea75d515188))
* **server:** add Config.OAuthOnly for a pure OAuth 2.0 + FAPI 2.0 AS ([#250](https://github.com/IDFoundry/FAPIgo/issues/250)) ([e62a392](https://github.com/IDFoundry/FAPIgo/commit/e62a3920d7af4d18c5935a393ab8d30bf152d92f))

## [0.25.0](https://github.com/IDFoundry/FAPIgo/compare/v0.24.0...v0.25.0) (2026-09-01)


### Features

* add token-gated manual CIBA approve/deny UI ([f05e5b6](https://github.com/IDFoundry/FAPIgo/commit/f05e5b6a5cea6d4e9116288bae40d46529d064ac))

## [0.24.0](https://github.com/IDFoundry/FAPIgo/compare/v0.23.0...v0.24.0) (2026-08-31)


### Features

* add memstore.SessionStore, the one storage.SessionStore gap ([dafd118](https://github.com/IDFoundry/FAPIgo/commit/dafd118e7f73f52c6718fd5c415ad596fa30733e))
* add PeerCertificateFromHTTP to server and resource ([f099dd1](https://github.com/IDFoundry/FAPIgo/commit/f099dd1077d8cf6c818e22e9db47c21361b3f878))
* add storage.RegisteredClientConfig.NeedsJWKS ([7ef35b4](https://github.com/IDFoundry/FAPIgo/commit/7ef35b44e6bf1c61d980acb541a11ed31cd65ceb))


### Bug Fixes

* derive dpop_signing_alg_values_supported from fapi.SignatureAlgorithm ([69ce782](https://github.com/IDFoundry/FAPIgo/commit/69ce7821eb4c77c4dc7a82db964dea9aa7a3c937))

## [0.23.0](https://github.com/IDFoundry/FAPIgo/compare/v0.22.2...v0.23.0) (2026-08-31)


### Features

* add canonical String/Parse pairs for storage's enum types ([c3ae0e1](https://github.com/IDFoundry/FAPIgo/commit/c3ae0e1f41e0807d454e02de72201c960aea6c55))
* export server.Error.WriteJSON and NewError ([79fe156](https://github.com/IDFoundry/FAPIgo/commit/79fe156eb11058255ccecb748faa49af4e950d8a))


### Bug Fixes

* reject multiple DPoP header values instead of trusting adapters ([c958b5c](https://github.com/IDFoundry/FAPIgo/commit/c958b5cdbb02b5163ef608a8c8ad89602fac1abd))

## [0.22.2](https://github.com/IDFoundry/FAPIgo/compare/v0.22.1...v0.22.2) (2026-08-31)


### Bug Fixes

* regenerate client_credentials plan configs on a fresh checkout ([#230](https://github.com/IDFoundry/FAPIgo/issues/230)) ([712845d](https://github.com/IDFoundry/FAPIgo/commit/712845d8f3064ea7a166e84c10792bbec2ff8283))

## [0.22.1](https://github.com/IDFoundry/FAPIgo/compare/v0.22.0...v0.22.1) (2026-08-30)


### Bug Fixes

* relax setup-config's stale exact client-count checks ([#228](https://github.com/IDFoundry/FAPIgo/issues/228)) ([848f997](https://github.com/IDFoundry/FAPIgo/commit/848f997f23bed169cdbeee30613b723b7a191755))

## [0.22.0](https://github.com/IDFoundry/FAPIgo/compare/v0.21.0...v0.22.0) (2026-08-30)


### Features

* add request-time RAR entitlement gate for PAR and CIBA ([d2d8b5e](https://github.com/IDFoundry/FAPIgo/commit/d2d8b5e460e7e58af6b415296d811d17f6a7531d))
* add RFC 6749 §4.4 client_credentials grant support ([aaeb9f6](https://github.com/IDFoundry/FAPIgo/commit/aaeb9f60da6ddc50d0f43bf10e7ef45a7e91665b))
* close AS MTLS+MTLS and CIBA client-auth-mTLS conformance gaps ([c399e26](https://github.com/IDFoundry/FAPIgo/commit/c399e26c88ad84d30a8c857453bab29f8d6c8b96))
* close RP mTLS sender-constrain gap, add per-test evidence output ([#219](https://github.com/IDFoundry/FAPIgo/issues/219)) ([be6e2ef](https://github.com/IDFoundry/FAPIgo/commit/be6e2efa55087c091eb9567134e1efa9e72f102b))
* support Rich Authorization Requests on the client_credentials grant ([f5b6604](https://github.com/IDFoundry/FAPIgo/commit/f5b66044f26d536e59a61c8192d98f1845d58cce))


### Bug Fixes

* rename PARRARPolicy to AuthorizationCodeRARPolicy ([6744eb8](https://github.com/IDFoundry/FAPIgo/commit/6744eb8ab98def1697c4656dd8eeed909966e66f))
* require an explicit client policy for client_credentials RAR grants ([256aa13](https://github.com/IDFoundry/FAPIgo/commit/256aa1387562cf369079242349d87a31d1689868))
* split RARRequestPolicy into independent PAR/CIBA policies ([1491ea2](https://github.com/IDFoundry/FAPIgo/commit/1491ea2cb87334d2278583be1436a6d488bd7116))
* stop silently dropping 9 legs from the conformance summary ([c234c95](https://github.com/IDFoundry/FAPIgo/commit/c234c956ad1f3f3b3187674e6dc8cf421562de83))

## [0.21.0](https://github.com/IDFoundry/FAPIgo/compare/v0.20.0...v0.21.0) (2026-08-30)


### Features

* add SAN-based mTLS client authentication bindings (RFC 8705 §2.1) ([#216](https://github.com/IDFoundry/FAPIgo/issues/216)) ([7655ed2](https://github.com/IDFoundry/FAPIgo/commit/7655ed22a4c98bfe39b7baa858889c03eafb97c0))


### Bug Fixes

* address staticcheck ST1023 lint failure ([2eecffa](https://github.com/IDFoundry/FAPIgo/commit/2eecffa5883101231327c196f871ccf18523e1bc))
* bound resource.JWTAccessTokens' key-candidate loop ([a2c98be](https://github.com/IDFoundry/FAPIgo/commit/a2c98be0ee5f04a684891b7921455c16659fa9f5))

## [0.20.0](https://github.com/IDFoundry/FAPIgo/compare/v0.19.0...v0.20.0) (2026-08-30)


### Features

* add first-class Rich Authorization Requests (RFC 9396) support ([#206](https://github.com/IDFoundry/FAPIgo/issues/206)) ([9408d3f](https://github.com/IDFoundry/FAPIgo/commit/9408d3f49792cac99a87f7b613abd3bf6fd797bf))
* add per-type narrowing to RAR authorization_details grants ([c144c2e](https://github.com/IDFoundry/FAPIgo/commit/c144c2e73e142a7fc030173e01d59e8120e8a8e6))
* add RARSet, the write-side counterpart to RARGet ([#209](https://github.com/IDFoundry/FAPIgo/issues/209)) ([7a25f44](https://github.com/IDFoundry/FAPIgo/commit/7a25f44f7cc12a214864a149062b3911318f8cca))
* add Rich Authorization Requests support to the client package ([c7c2f4c](https://github.com/IDFoundry/FAPIgo/commit/c7c2f4c4dae5597bc8b02c723d95851f73ae8634))
* thread Rich Authorization Requests through PAR and CIBA ([2400747](https://github.com/IDFoundry/FAPIgo/commit/2400747d87b1aa54c35f3a27b2e2b1156d0487c1))
* wire Rich Authorization Requests into the reference AS and fapitest ([8fd28b8](https://github.com/IDFoundry/FAPIgo/commit/8fd28b86ec74f38a24e77c1efec0e1dba899a767))


### Bug Fixes

* validate granted scope against requested scope in CIBA ([#208](https://github.com/IDFoundry/FAPIgo/issues/208)) ([2445c3c](https://github.com/IDFoundry/FAPIgo/commit/2445c3cb610a7090f8581069dc9bcce393d4e552))


### Reverts

* undo direct-to-main RAR commits, pending PR ([2e5f1b9](https://github.com/IDFoundry/FAPIgo/commit/2e5f1b9791600d674d1720bff57f81c1e198ba7d))

## [0.19.0](https://github.com/IDFoundry/FAPIgo/compare/v0.18.2...v0.19.0) (2026-08-29)


### Features

* add mTLS sender-constrain conformance for baseline and message-signing ([a542f8a](https://github.com/IDFoundry/FAPIgo/commit/a542f8a1042a068ca4f74aba1e60d33ea821392e))
* add mTLS sender-constrain conformance for baseline and message-signing ([135f2e5](https://github.com/IDFoundry/FAPIgo/commit/135f2e51a596aaf49b265016dca5e39864bc13ee))

## [0.18.2](https://github.com/IDFoundry/FAPIgo/compare/v0.18.1...v0.18.2) (2026-08-29)


### Bug Fixes

* keep ciba-ping client jwks in sync with freshly generated plan ([74b4c60](https://github.com/IDFoundry/FAPIgo/commit/74b4c6013cd5d5898c124fdd8d5ef7422218e087))

## [0.18.1](https://github.com/IDFoundry/FAPIgo/compare/v0.18.0...v0.18.1) (2026-08-29)


### Bug Fixes

* allow ciba-mtls setup-config to tolerate appended ciba-ping clients ([#193](https://github.com/IDFoundry/FAPIgo/issues/193)) ([cd7a1b1](https://github.com/IDFoundry/FAPIgo/commit/cd7a1b10a6fc3abb85331854afc097ac6d2e831e))

## [0.18.0](https://github.com/IDFoundry/FAPIgo/compare/v0.17.0...v0.18.0) (2026-08-29)


### Features

* add CIBA backchannel authentication (poll mode) ([bb6b447](https://github.com/IDFoundry/FAPIgo/commit/bb6b447afe5779f23fa7f0f33745c1e67200b6e6))
* add CIBA client-side support (BeginBackchannelAuthentication/PollBackchannelAuthentication) ([929dd7d](https://github.com/IDFoundry/FAPIgo/commit/929dd7d4479f4556a86e7406f51f7d620376ab45))
* add CIBA ping-mode delivery (OIDC CIBA Core 1.0 §7-§10) ([8885be0](https://github.com/IDFoundry/FAPIgo/commit/8885be05da3577690156c39dbec1bf718f4762fc))
* add live conformance coverage for RFC 8705 client-auth mTLS ([#186](https://github.com/IDFoundry/FAPIgo/issues/186)) ([1d66ea2](https://github.com/IDFoundry/FAPIgo/commit/1d66ea23325675286e5267d0e44cc0a8de82e99c))
* add mTLS-bound access tokens (RFC 8705 §3) as an alternative to DPoP ([77b0cd9](https://github.com/IDFoundry/FAPIgo/commit/77b0cd9557eb473aa374bf71ea50af125efd8504))
* add RP-side conformance coverage for RFC 8705 client-auth mTLS ([01aaaf6](https://github.com/IDFoundry/FAPIgo/commit/01aaaf6e93095310710eb6da2ddd5e2a1bc09b56))
* add tls_client_auth and self_signed_tls_client_auth client authentication ([edd7c6c](https://github.com/IDFoundry/FAPIgo/commit/edd7c6cc58c917decf4547009fb233be4854b65d))
* wire CIBA ping delivery mode into AS conformance suite ([96759e4](https://github.com/IDFoundry/FAPIgo/commit/96759e4b281ae204280d674d29060fa64a0d1a6a))
* wire CIBA-mTLS conformance into run-all.sh and the daily CI job ([e102805](https://github.com/IDFoundry/FAPIgo/commit/e1028050319a7c75f1d259722ff9458bfa2f5f0d))
* wire mTLS into the conformance binaries and re-attempt CIBA live ([8e8b473](https://github.com/IDFoundry/FAPIgo/commit/8e8b4730dc7c2feb9150db5f8d5dfcddc5214918))


### Bug Fixes

* avoid comparing identical expressions in mTLS thumbprint determinism test ([28529fa](https://github.com/IDFoundry/FAPIgo/commit/28529fad7790dfe3643cdd9434b18ee1f65fcefe))
* dedupe InsecureSkipVerify site and add unit coverage for mTLS AS config/endpoints ([998c4f1](https://github.com/IDFoundry/FAPIgo/commit/998c4f1cf646310f64c16d9749e5c989946b4b26))
* include auth_req_id in CIBA ping notifications (CIBA Core 1.0 §10.2) ([#189](https://github.com/IDFoundry/FAPIgo/issues/189)) ([dcd24e7](https://github.com/IDFoundry/FAPIgo/commit/dcd24e715d0ec09aabbf88a5f25fd4365364c82c))
* reject unacceptable binding_message with invalid_binding_message ([9b51d9e](https://github.com/IDFoundry/FAPIgo/commit/9b51d9e9d9f2e76ce5e393bf53f1b872f33508f9))
* resolve CIBA client conformance driver bugs and iat validation gap ([f12999d](https://github.com/IDFoundry/FAPIgo/commit/f12999db59ca10e311d4b603cd3718a93afefa68))
* resolve CIBA mTLS conformance findings (cipher/cert, interaction-id, error codes) ([#181](https://github.com/IDFoundry/FAPIgo/issues/181)) ([deaaa81](https://github.com/IDFoundry/FAPIgo/commit/deaaa818bd9ce2eb59c4311ff4ca3b1234bfe828))
* scope client-assertion audience acceptance per endpoint ([d30c46c](https://github.com/IDFoundry/FAPIgo/commit/d30c46ccad06c4d4303675db83e700f2f058ce98))
* suppress CodeQL disabled-certificate-check on the ping notifier ([6eaf402](https://github.com/IDFoundry/FAPIgo/commit/6eaf402c51d7ec05114db04a10754c33a1c5b92a))

## [0.17.0](https://github.com/IDFoundry/FAPIgo/compare/v0.16.0...v0.17.0) (2026-08-28)


### Features

* make server.Metadata directly JSON-marshalable ([#172](https://github.com/IDFoundry/FAPIgo/issues/172)) ([e99bf74](https://github.com/IDFoundry/FAPIgo/commit/e99bf74b6774087e738c32749628ba98d86726ff))
* server-side signed and encrypted UserInfo response production ([#174](https://github.com/IDFoundry/FAPIgo/issues/174)) ([2486974](https://github.com/IDFoundry/FAPIgo/commit/2486974024a98cd9af9399d6049cac521604a275))


### Bug Fixes

* avoid arithmetic in withIdentityClaims map size hint ([#175](https://github.com/IDFoundry/FAPIgo/issues/175)) ([11ff67a](https://github.com/IDFoundry/FAPIgo/commit/11ff67a4ed42bbf80f02d93b97ca8e65d63cc7d3))

## [0.16.0](https://github.com/IDFoundry/FAPIgo/compare/v0.15.0...v0.16.0) (2026-08-27)


### Features

* DPoP nonce-challenge support for PAR and the token endpoint ([#168](https://github.com/IDFoundry/FAPIgo/issues/168)) ([88b45df](https://github.com/IDFoundry/FAPIgo/commit/88b45df5789d6fbc0b57097005035af0e32991ac))
* DPoP nonce-challenge support for the resource server ([#166](https://github.com/IDFoundry/FAPIgo/issues/166)) ([b2c3bf8](https://github.com/IDFoundry/FAPIgo/commit/b2c3bf8f9257e4b7265e99e355f9e562887d6723))
* reuse a cached DPoP nonce across calls instead of always challenging ([#170](https://github.com/IDFoundry/FAPIgo/issues/170)) ([5c37f06](https://github.com/IDFoundry/FAPIgo/commit/5c37f0658d6c09ceb6f9f8d6f662a484d7cc1e55))
* send a DPoP proof at PAR by default, per RFC 9449 §10.1 ([a3a052a](https://github.com/IDFoundry/FAPIgo/commit/a3a052a0773beabd0f08220ced3637e216d4b5ed))

## [0.15.0](https://github.com/IDFoundry/FAPIgo/compare/v0.14.0...v0.15.0) (2026-08-26)


### Features

* add IDTokenClaims.AsMap and UserInfo.AsMap ([cd9a000](https://github.com/IDFoundry/FAPIgo/commit/cd9a0001561829cf1cfff82b09a2e348b7633cbc))
* discover and validate UserInfo signing/encryption algorithms ([66202c4](https://github.com/IDFoundry/FAPIgo/commit/66202c417f6c6b2e57c8c7249f8a217e87cf3d0c))

## [0.14.0](https://github.com/IDFoundry/FAPIgo/compare/v0.13.0...v0.14.0) (2026-08-26)


### Features

* add client.Limits.MaxJOSECompactBytes for ID token/UserInfo size caps ([26228b6](https://github.com/IDFoundry/FAPIgo/commit/26228b6f3ae7f0208c05af9794481e9ee582c580))

## [0.13.0](https://github.com/IDFoundry/FAPIgo/compare/v0.12.0...v0.13.0) (2026-08-26)


### Features

* add client.RecommendedLimits/RecommendedAlgorithms ([839a95d](https://github.com/IDFoundry/FAPIgo/commit/839a95d76927637b5fffcd3e26482fa4b355390a))
* add DiscoveredMetadata.IssuerKeySource ([43afb73](https://github.com/IDFoundry/FAPIgo/commit/43afb731415f1c4f9bac87614b4f936b3e964588))
* add DiscoveredMetadata.SupportsAlgorithms ([abccccf](https://github.com/IDFoundry/FAPIgo/commit/abccccf595f263568e3b4af068154cd2574c1fc6))
* add keys.PublicJWKS, a shared core for client/server.PublicJWKS ([7d04816](https://github.com/IDFoundry/FAPIgo/commit/7d04816541184033601a79c569176a319c1ff6fe))
* expose IssuedAt on client.IDTokenClaims ([2058520](https://github.com/IDFoundry/FAPIgo/commit/2058520d4c0a6dac7463518b0b73468bb2410f57))

## [0.12.0](https://github.com/IDFoundry/FAPIgo/compare/v0.11.0...v0.12.0) (2026-08-26)


### Features

* publish this client's own JWKS ([cecc67e](https://github.com/IDFoundry/FAPIgo/commit/cecc67eae60c54e18fe11b47b30de3b5455f6356))

## [0.11.0](https://github.com/IDFoundry/FAPIgo/compare/v0.10.0...v0.11.0) (2026-08-25)


### ⚠ BREAKING CHANGES

* keys.ECDHAgreer.AgreeSharedSecret and keys.KeyDecrypter.DecryptKey (added in #141, unreleased) each gain a keyID string parameter as their second argument. An existing implementation that doesn't need multi-key support can add the parameter and ignore it.

### Features

* adapt any crypto.Signer into a keys.KeyManager ([3c4f30c](https://github.com/IDFoundry/FAPIgo/commit/3c4f30cd1fedac1a71495726cf4fd4d783b1a0ff))
* add a capability-based, KMS/HSM-friendly keys.Decrypter ([#141](https://github.com/IDFoundry/FAPIgo/issues/141)) ([c2dc847](https://github.com/IDFoundry/FAPIgo/commit/c2dc84736bae12fe03d403687966f06235128d4f))
* support graceful key rotation — multi-key JWKS publishing, kid-aware decryption ([14d44e7](https://github.com/IDFoundry/FAPIgo/commit/14d44e7c91d269a263f514fb4f58ff738b8da2d8))

## [0.10.0](https://github.com/IDFoundry/FAPIgo/compare/v0.9.2...v0.10.0) (2026-08-25)


### Features

* accept the registered JWK Set media type alongside application/json ([#136](https://github.com/IDFoundry/FAPIgo/issues/136)) ([9213afc](https://github.com/IDFoundry/FAPIgo/commit/9213afc741b80274d52a98452d0b9f93ab17c45d))
* add opt-in tolerance for a UserInfo sub-equals-client_id defect ([#139](https://github.com/IDFoundry/FAPIgo/issues/139)) ([1cdcdc3](https://github.com/IDFoundry/FAPIgo/commit/1cdcdc3ec43b6ab127de23260be5230f000d8704))
* allow multi-valued access-token aud, trusted ID-token audiences, and azp checks ([e6612a5](https://github.com/IDFoundry/FAPIgo/commit/e6612a59e35645731cbde1f65bcfe3b1c32156a2))
* implement crit-based ignore-unknown for JWS/JWE header parsing ([f7bd537](https://github.com/IDFoundry/FAPIgo/commit/f7bd5373097f37b9123c39ecb0d939521a96b3ac))
* tolerate unrecognized members in AS-originated JSON documents ([ce16852](https://github.com/IDFoundry/FAPIgo/commit/ce168524c3b90d94bad310ebe4735ba99bd90842))


### Bug Fixes

* accept a nested JWT payload with a missing (not just correct) cty ([#137](https://github.com/IDFoundry/FAPIgo/issues/137)) ([f506385](https://github.com/IDFoundry/FAPIgo/commit/f506385b19ba95317ebbd1608ef32a4df017927d))
* exclude internal/jose|jwe header.go from copy-paste detection ([a8d41b2](https://github.com/IDFoundry/FAPIgo/commit/a8d41b247d8ca9213ac7e6b9e5ca1ced40555a90))
* extract the shared crit-check loop into internal/critical ([1a9fdfa](https://github.com/IDFoundry/FAPIgo/commit/1a9fdfa96cf96507bb83340ca105db8c4bf1a565))
* use a live clock in client test setup, not one frozen before token issuance ([299f81b](https://github.com/IDFoundry/FAPIgo/commit/299f81bce7066115c6692b19d046b3e99cd944c4))

## [0.9.2](https://github.com/IDFoundry/FAPIgo/compare/v0.9.1...v0.9.2) (2026-08-24)


### Bug Fixes

* resolve remaining SonarCloud findings (empty-function comments, param grouping, duplicate literals) ([61a0ad3](https://github.com/IDFoundry/FAPIgo/commit/61a0ad3b7130b1d5cbcc839a394d1d4d0e202e3e))
* resolve the new_coverage regression from the S1186/S107/S1192 fixes ([85139c1](https://github.com/IDFoundry/FAPIgo/commit/85139c1ec45c6c3d7fc8bb9bfc17985e73e1e72e))
* revert the go:S1186 marker-method changes entirely ([b90c7c1](https://github.com/IDFoundry/FAPIgo/commit/b90c7c1b73e8b855d45eaae9e87f60d9e3903454))
* switch the go:S1186 marker-method fix to NOSONAR, resolving the coverage gate for good ([92f7149](https://github.com/IDFoundry/FAPIgo/commit/92f7149fd318956bcfe4749956c97331416f0bd0))

## [0.9.1](https://github.com/IDFoundry/FAPIgo/compare/v0.9.0...v0.9.1) (2026-08-24)


### Bug Fixes

* correct NOSONAR comment syntax for python:S4830/S5527 ([14f8643](https://github.com/IDFoundry/FAPIgo/commit/14f86434262fa0d9843a2f5a22785f63f517e42f))
* pin TLS 1.2 minimum, deduplicate the SSL-context helper, exclude conformance/ Python from coverage gate ([229d8e5](https://github.com/IDFoundry/FAPIgo/commit/229d8e5c916bf730f678bb8b08e97c083861e5c1))
* populate Endpoints.UserInfo from Discover, remove the redundant field ([589b1c1](https://github.com/IDFoundry/FAPIgo/commit/589b1c163ca236c1277d5dd3e671219c2a43295c))
* resolve SonarCloud's 14 security-impact findings ([c1b0518](https://github.com/IDFoundry/FAPIgo/commit/c1b05188a0996f09a0c9671ccef94b78699d4dff))
* suppress python:S5527 on the loopback-only unverified context ([f8a38fe](https://github.com/IDFoundry/FAPIgo/commit/f8a38fe7abbaa8b9986a94a9ae6214616cb7dbb7))

## [0.9.0](https://github.com/IDFoundry/FAPIgo/compare/v0.8.0...v0.9.0) (2026-08-24)


### Features

* add FetchUserInfo for validated OIDC UserInfo claims ([f2b0177](https://github.com/IDFoundry/FAPIgo/commit/f2b0177352f6d5ad22a374bda028e20d64985f87))
* add ProtectedResource for DPoP-bound protected-resource calls ([d0b5569](https://github.com/IDFoundry/FAPIgo/commit/d0b556926617177b792197bb86e4d3432b0838ec))
* add VerifyIssuerJWS for issuer-signed artifacts beyond the ID token ([#123](https://github.com/IDFoundry/FAPIgo/issues/123)) ([fcd1ae1](https://github.com/IDFoundry/FAPIgo/commit/fcd1ae169224839836df98228fecbe724c279846))

## [0.8.0](https://github.com/IDFoundry/FAPIgo/compare/v0.7.0...v0.8.0) (2026-08-23)


### Features

* expose the full validated ID token, not just Subject ([2ae6511](https://github.com/IDFoundry/FAPIgo/commit/2ae6511551c7197a5e74e31fc403f3ce9b6d0e40))
* expose the full validated ID token, not just Subject ([da163a1](https://github.com/IDFoundry/FAPIgo/commit/da163a17736842c4edaa40ed8983bae09e3edecd))


### Bug Fixes

* extract populateIDToken helper and add missing ID token error-path coverage ([dae4480](https://github.com/IDFoundry/FAPIgo/commit/dae4480201462672f6dbc16e5665195369cd85a2))

## [0.7.0](https://github.com/IDFoundry/FAPIgo/compare/v0.6.0...v0.7.0) (2026-08-23)


### Features

* parse userinfo_endpoint from OIDC discovery ([d54a5e6](https://github.com/IDFoundry/FAPIgo/commit/d54a5e60c88c040eda31e64bbda4a12e973bd3e3))

## [0.6.0](https://github.com/IDFoundry/FAPIgo/compare/v0.5.0...v0.6.0) (2026-08-23)


### Features

* add EdDSA (Ed25519) signature algorithm support ([c71e121](https://github.com/IDFoundry/FAPIgo/commit/c71e12156cbe6eeaba7bdfec4f13f0b1875fad4c))
* include EdDSA in recommended client algorithms and DPoP discovery ([b90907d](https://github.com/IDFoundry/FAPIgo/commit/b90907d7a243fa044a3b986daa1f354232fa5f79))
* wire EdDSA into keys.KeyManager and its signer adapters ([ea4bde8](https://github.com/IDFoundry/FAPIgo/commit/ea4bde8121253b6bfbf6f2fa3d0deec1a7210b53))


### Bug Fixes

* de-duplicate signer routing tests to satisfy SonarCloud gate ([5e4457c](https://github.com/IDFoundry/FAPIgo/commit/5e4457c9e9fc7504488eeaf0c811af22165fc6d8))

## [0.5.0](https://github.com/IDFoundry/FAPIgo/compare/v0.4.0...v0.5.0) (2026-08-23)


### Features

* add A256CBC-HS512 content encryption algorithm type ([a0fc943](https://github.com/IDFoundry/FAPIgo/commit/a0fc94304cf9864cec3b90cfedead8b1dbce4ba6))
* implement AES_256_CBC_HMAC_SHA_512 content encryption ([1c8884c](https://github.com/IDFoundry/FAPIgo/commit/1c8884cd8ca6e6666948f04c9ef37b9bc1c90d75))


### Bug Fixes

* suppress SonarCloud false positive on CBC-HMAC's raw CBC mode ([4e1a75b](https://github.com/IDFoundry/FAPIgo/commit/4e1a75b108da3b691106051b09d017de7a335e65))

## [0.4.0](https://github.com/IDFoundry/FAPIgo/compare/v0.3.0...v0.4.0) (2026-08-23)


### Features

* add client config and discovery surface for encrypted ID tokens ([c66394b](https://github.com/IDFoundry/FAPIgo/commit/c66394b769e9813260f78d6ad1f1c10508365924))
* add closed KeyManagementAlgorithm/ContentEncryptionAlgorithm types ([fc3f2b7](https://github.com/IDFoundry/FAPIgo/commit/fc3f2b7693e60a5f7cb016c3d72f8acce76c9482))
* add closed KeyManagementAlgorithm/ContentEncryptionAlgorithm types ([f16b8a0](https://github.com/IDFoundry/FAPIgo/commit/f16b8a03a9e1c0cfc80db4b98e2907a9f757b42d))
* add internal/jwe package for JWE encrypt/decrypt ([8d945a8](https://github.com/IDFoundry/FAPIgo/commit/8d945a8df55e189ab1568ce15466764c412fa2f1))
* add keys.Decrypter for opaque ID-token decryption key management ([e3fc80c](https://github.com/IDFoundry/FAPIgo/commit/e3fc80c28d7cbc047ee068f8052ede69e4194878))
* add server-side config, storage and key-resolution for encrypted ID tokens ([cd0443f](https://github.com/IDFoundry/FAPIgo/commit/cd0443f693bf658439f9c1a86e00d7db0242de39))
* decrypt encrypted ID tokens in validateIDToken ([12ab883](https://github.com/IDFoundry/FAPIgo/commit/12ab883d7c3152b8ecf5a96235d1e1bcd24265a3))
* encrypt ID tokens at issuance when client and server agree ([#108](https://github.com/IDFoundry/FAPIgo/issues/108)) ([36de247](https://github.com/IDFoundry/FAPIgo/commit/36de2477b963a962b663450690d5f365f2eb6bb8))
* support both RSA-OAEP-256 and ECDH-ES+A256KW for JWE key management ([e3dc3d9](https://github.com/IDFoundry/FAPIgo/commit/e3dc3d92c8d99d0e627516561b25ff4b0aebd3eb))


### Bug Fixes

* satisfy CI lint/Sonar findings in internal/jwe ([1c07120](https://github.com/IDFoundry/FAPIgo/commit/1c0712032f7af81b0636aa834027389c13074976))

## [0.3.0](https://github.com/IDFoundry/FAPIgo/compare/v0.2.4...v0.3.0) (2026-08-23)


### Features

* send client_id and dpop_jkt on PAR, allow string extensions on the plain path ([0a386e7](https://github.com/IDFoundry/FAPIgo/commit/0a386e75f84305b802a2d69b703ca11808b5e084))
* send client_id and dpop_jkt on PAR, allow string extensions on the plain path ([34fbb0e](https://github.com/IDFoundry/FAPIgo/commit/34fbb0e49c1f7af9ccfa4aec0439e6cdef50c4e3))

## [0.2.4](https://github.com/IDFoundry/FAPIgo/compare/v0.2.3...v0.2.4) (2026-08-23)


### Bug Fixes

* re-assert key parameters in JOSE verify; make identity claims win over extension-claim collisions ([9644d64](https://github.com/IDFoundry/FAPIgo/commit/9644d6494a8d9a08519c689867a7143a3029c06d))

## [0.2.3](https://github.com/IDFoundry/FAPIgo/compare/v0.2.2...v0.2.3) (2026-08-22)


### Bug Fixes

* harden SSRF transition-address coverage; close latent fail-open pattern in JARM key resolution ([9a09b2c](https://github.com/IDFoundry/FAPIgo/commit/9a09b2c4851595eceafd1df63750b036c195a82f))
* harden SSRF transition-address coverage; close latent fail-open pattern in JARM key resolution ([80b0879](https://github.com/IDFoundry/FAPIgo/commit/80b087905f0302213c8834e3e890a0ba7c7636d1))

## [0.2.2](https://github.com/IDFoundry/FAPIgo/compare/v0.2.1...v0.2.2) (2026-08-22)


### Bug Fixes

* close two residual JWKS single-flight gaps (L-A, L-B) ([6d8d877](https://github.com/IDFoundry/FAPIgo/commit/6d8d877eabfe2c7b8c6df602f8ea4ebee842836e))
* close two residual JWKS single-flight gaps (L-A, L-B) ([e888b9b](https://github.com/IDFoundry/FAPIgo/commit/e888b9bd26e5bf404690b0068b65ac1b324b1830))
* unwrap IPv6 transition addresses in SSRF checks; fix replay TTL skew gap ([c26ca4d](https://github.com/IDFoundry/FAPIgo/commit/c26ca4da652a759fa0696b4095b1fd974d543695))
* unwrap IPv6 transition addresses in SSRF checks; fix replay TTL skew gap ([9ad76f6](https://github.com/IDFoundry/FAPIgo/commit/9ad76f60eeace4c0816334b61da55c03b33bd493))

## [0.2.1](https://github.com/IDFoundry/FAPIgo/compare/v0.2.0...v0.2.1) (2026-08-22)


### Bug Fixes

* allow loopback in cmd/conformance-client's fapihttp.Config ([2d5de00](https://github.com/IDFoundry/FAPIgo/commit/2d5de00fc338ece2494e6f34fe8b516a353a5e31))

## [0.2.0](https://github.com/IDFoundry/FAPIgo/compare/v0.1.1...v0.2.0) (2026-08-22)


### ⚠ BREAKING CHANGES

* BuildAuthorizationErrorRedirect's second parameter is now storage.RegisteredClient instead of fapi.ClientID. A caller must resolve the client (e.g. via ClientRepository.ResolveClient) before calling this method, rather than passing the bare client ID.

### Bug Fixes

* check redirect_uri against the registered client in BuildAuthorizationErrorRedirect (L-3) ([ce7fe0f](https://github.com/IDFoundry/FAPIgo/commit/ce7fe0fdc67a75ffd3faa77a5d7dd5a8e97107aa))
* satisfy staticcheck QF1008 on embedded PublicKey selectors ([ae8c4e4](https://github.com/IDFoundry/FAPIgo/commit/ae8c4e4710286158bfb8fee6a4861ff6109ab6dc))

## [0.1.1](https://github.com/IDFoundry/FAPIgo/compare/v0.1.0...v0.1.1) (2026-08-20)


### Bug Fixes

* address real findings from Sonar security review ([0c4113e](https://github.com/IDFoundry/FAPIgo/commit/0c4113e5569280a796dc7cc7cb7f0e18c9ed9013))
* exclude _test.go from Sonar's coverage denominator ([7d31b21](https://github.com/IDFoundry/FAPIgo/commit/7d31b21a169c5e8dc4784c7f135394eae3932e6b))
* pin SonarQube scan action to a commit SHA ([#72](https://github.com/IDFoundry/FAPIgo/issues/72)) ([852206a](https://github.com/IDFoundry/FAPIgo/commit/852206abddf5307f77028f80cb3fb29d5aacbaf4))
* use [[ instead of [ for conditional tests in run-all.sh ([3bc1ee7](https://github.com/IDFoundry/FAPIgo/commit/3bc1ee79bbfb27cb3742dd9b0e408741f62947ac))
