//! The legs. Each mirrors the interop/openid-client leg with the same
//! number and client ID; see interop/README.md.
use std::{sync::Arc, time::Duration};

use huskarl::{
    core::{
        AuthorizationDetail, Error, OAuthErrorCode,
        client_auth::{ClientAuthentication, NoAuth},
        crypto::verifier::JwsVerifierFactory,
        dpop::{AuthorizationServerDPoP, DPoP, NoDPoP},
        jwk::JwksSource,
        server_metadata::AuthorizationServerMetadata,
    },
    grant::{
        authorization_code::{
            AuthorizationCodeGrant, CompleteInput, CompleteOutput, Jar, NoJar, ResponseMode,
            StartInput,
        },
        ciba::{CibaHint, CibaPollGrant, PollError, PollResult, StartInput as CibaStartInput},
        client_credentials::{ClientCredentialsGrant, ClientCredentialsGrantParameters},
        core::{OAuth2ExchangeGrant, TokenResponse},
        refresh::RefreshGrantParameters,
    },
    revocation::TokenRevocation,
    token::AccessToken,
    userinfo::UserInfoClient,
};
use huskarl_crypto_native::{
    NativeVerifierPlatform,
    asymmetric::signer::{GenerateAlgorithm, PrivateKey},
};
use huskarl_reqwest::ReqwestClient;

use crate::harness::{Result, Run, SUBJECT, discover, ensure, get_resource};

const SCOPES: [&str; 3] = ["openid", "offline_access", "accounts"];

fn scopes() -> Vec<String> {
    SCOPES.iter().map(|scope| (*scope).to_owned()).collect()
}

fn dpop() -> Result<DPoP> {
    Ok(DPoP::builder()
        .signer(PrivateKey::generate(GenerateAlgorithm::Es256, None)?)
        .build())
}

/// DPoP with the client's own key from clients.json.
fn dpop_with(signer: PrivateKey) -> DPoP {
    DPoP::builder().signer(signer).build()
}

/// One authorization-code flow: `start` (PAR, PKCE, and with `jar` a
/// signed request object), the user's consent at conformance-as, then
/// `complete` (state, `iss`, JARM if requested, code exchange and ID-token
/// validation). Returns the grant, the authorization URL and the callback
/// for the leg's own assertions.
struct Flow {
    grant: AuthorizationCodeGrant,
    authorization_url: String,
    callback: String,
    output: CompleteOutput,
}

impl Flow {
    async fn run<Auth, D, J>(
        run: &Run,
        http_client: &ReqwestClient,
        issuer: &str,
        client_id: &str,
        setup: FlowSetup<Auth, D, J>,
    ) -> Result<Self>
    where
        Auth: ClientAuthentication + 'static,
        D: AuthorizationServerDPoP + 'static,
        J: Jar + 'static,
    {
        Self::run_with(
            run,
            http_client,
            issuer,
            client_id,
            setup,
            StartInput::scope(scopes()),
        )
        .await
    }

    /// As [`Flow::run`], asking for `input` in place of the scopes alone.
    async fn run_with<Auth, D, J>(
        run: &Run,
        http_client: &ReqwestClient,
        issuer: &str,
        client_id: &str,
        setup: FlowSetup<Auth, D, J>,
        input: StartInput,
    ) -> Result<Self>
    where
        Auth: ClientAuthentication + 'static,
        D: AuthorizationServerDPoP + 'static,
        J: Jar + 'static,
    {
        let grant = build_grant(run, http_client, issuer, client_id, setup).await?;
        let start = grant.start(input).await?;
        let authorization_url = start.authorization_url.to_string();
        let callback = run.approve_consent(issuer, &authorization_url).await?;
        let output = grant
            .complete(&start.pending_state, callback.parse::<CompleteInput>()?)
            .await?;
        Ok(Self {
            grant,
            authorization_url,
            callback,
            output,
        })
    }

    fn query_has(url: &str, name: &str) -> bool {
        url.split_once('?').is_some_and(|(_, query)| {
            query
                .split('&')
                .any(|pair| pair.split_once('=').map_or(pair, |(key, _)| key) == name)
        })
    }

    fn sub(&self) -> Result<String> {
        self.output
            .id_token
            .as_ref()
            .and_then(|token| token.sub.clone())
            .ok_or_else(|| "huskarl returned no validated ID token with a sub".into())
    }

    async fn userinfo(&self, http_client: &ReqwestClient, issuer: &str) -> Result<()> {
        let metadata = discover(http_client, issuer).await?;
        let access_token = self.output.token_response.access_token();
        userinfo(
            http_client,
            &self.grant,
            &metadata,
            access_token,
            &self.sub()?,
        )
        .await
    }
}

/// The authorization-code grant for `client_id` at `issuer`, built from
/// the server's metadata.
async fn build_grant<Auth, D, J>(
    run: &Run,
    http_client: &ReqwestClient,
    issuer: &str,
    client_id: &str,
    setup: FlowSetup<Auth, D, J>,
) -> Result<AuthorizationCodeGrant>
where
    Auth: ClientAuthentication + 'static,
    D: AuthorizationServerDPoP + 'static,
    J: Jar + 'static,
{
    let metadata = discover(http_client, issuer).await?;
    let grant: AuthorizationCodeGrant = AuthorizationCodeGrant::builder_from_metadata(&metadata)?
        .client_id(client_id)
        .http_client(http_client.clone())
        .client_auth(setup.client_auth)
        .redirect_uri(&run.redirect_uri)
        .maybe_response_mode(setup.response_mode)
        .dpop(setup.dpop)
        .jar(setup.jar)
        .build()
        .await?;
    Ok(grant)
}

/// As [`Flow::run`] with the user refusing consent: the callback
/// conformance-as redirects with, and the error huskarl's `complete`
/// reports for it.
async fn denied_flow<Auth, D, J>(
    run: &Run,
    http_client: &ReqwestClient,
    issuer: &str,
    client_id: &str,
    setup: FlowSetup<Auth, D, J>,
) -> Result<(String, Error)>
where
    Auth: ClientAuthentication + 'static,
    D: AuthorizationServerDPoP + 'static,
    J: Jar + 'static,
{
    let grant = build_grant(run, http_client, issuer, client_id, setup).await?;
    let start = grant.start(StartInput::scope(scopes())).await?;
    let callback = run
        .deny_consent(issuer, &start.authorization_url.to_string())
        .await?;
    match grant
        .complete(&start.pending_state, callback.parse::<CompleteInput>()?)
        .await
    {
        Ok(_) => Err("huskarl completed an authorization the user denied".into()),
        Err(error) => Ok((callback, error)),
    }
}

/// Fails the leg unless `error` is the authorization server's rejection
/// with `code`, which huskarl reports as the error's verdict.
fn ensure_rejected(error: &Error, code: &OAuthErrorCode, what: &str) -> Result<()> {
    match error.verdict() {
        Some(verdict) if verdict.code() == code => Ok(()),
        _ => Err(format!("{what}: {error}, want the server's {}", code.as_str()).into()),
    }
}

/// UserInfo through huskarl's `UserInfoClient`, which checks the
/// response's `sub` against `sub`, the ID token's (OIDC Core §5.3.2).
async fn userinfo(
    http_client: &ReqwestClient,
    grant: &impl OAuth2ExchangeGrant,
    metadata: &AuthorizationServerMetadata,
    access_token: &AccessToken,
    sub: &str,
) -> Result<()> {
    let client = UserInfoClient::builder_from_grant(grant, metadata)?
        .build()
        .await?;
    let userinfo = client.get(http_client, access_token, sub).await?;
    ensure(userinfo.sub == sub, "UserInfo sub matches the ID token's")
}

struct FlowSetup<Auth, D, J> {
    client_auth: Auth,
    dpop: D,
    jar: J,
    response_mode: Option<ResponseMode>,
}

/// Leg 1: authorization code + PAR + PKCE (S256) + `private_key_jwt` +
/// DPoP-bound tokens; UserInfo, `/accounts` and the refresh-token grant,
/// all with DPoP. huskarl answers `use_dpop_nonce` at the authorization
/// server itself; the resource call re-sends once on the challenge.
pub async fn authorization_code_dpop(run: &Run) -> Result<()> {
    const CLIENT_ID: &str = "fapigo-sp-pkjwt-dpop";
    let issuer = &run.urls.authorization_server;
    let http_client = run.http_client().await?;
    let flow = Flow::run(
        run,
        &http_client,
        issuer,
        CLIENT_ID,
        FlowSetup {
            client_auth: run.private_key_jwt(CLIENT_ID)?,
            dpop: dpop()?,
            jar: NoJar,
            response_mode: None,
        },
    )
    .await?;
    ensure(
        Flow::query_has(&flow.authorization_url, "request_uri"),
        "authorization URL carries a PAR request_uri",
    )?;
    let tokens = &flow.output.token_response;
    ensure(
        matches!(tokens.access_token(), AccessToken::DPoP(_)),
        "access token is DPoP-bound",
    )?;
    flow.userinfo(&http_client, issuer).await?;

    let accounts = format!("{issuer}/accounts");
    let status = get_resource(
        &http_client,
        flow.grant.to_refresh_grant(),
        tokens,
        &accounts,
    )
    .await?;
    ensure(
        status == 200,
        format!("resource call with the DPoP-bound token: HTTP {status}"),
    )?;

    let refresh_token = tokens
        .refresh_token()
        .ok_or("offline_access granted no refresh token")?
        .clone();
    let refresh_grant = flow.grant.to_refresh_grant();
    let refreshed = refresh_grant
        .exchange(RefreshGrantParameters::refresh_token(refresh_token))
        .await?;
    ensure(
        matches!(refreshed.access_token(), AccessToken::DPoP(_)),
        "refreshed access token is DPoP-bound",
    )?;
    let status = get_resource(&http_client, refresh_grant, &refreshed, &accounts).await?;
    ensure(
        status == 200,
        format!("resource call with the refreshed token: HTTP {status}"),
    )
}

/// Leg 2: authorization code + PAR + PKCE with `self_signed_tls_client_auth`
/// (huskarl's `NoAuth` over an mTLS HTTP client) and certificate-bound
/// tokens (RFC 8705); huskarl sends PAR, token, UserInfo and refresh to the
/// `mtls_endpoint_aliases` because the client presents a certificate.
pub async fn authorization_code_mtls(run: &Run) -> Result<()> {
    const CLIENT_ID: &str = "fapigo-sp-mtls-mtls";
    let issuer = &run.urls.authorization_server;
    let http_client = run.mtls_http_client("client-mtls").await?;
    let metadata = discover(&http_client, issuer).await?;
    ensure(
        metadata.tls_client_certificate_bound_access_tokens,
        "server advertises certificate-bound tokens",
    )?;
    ensure(
        metadata
            .mtls_endpoint_aliases
            .as_ref()
            .is_some_and(|aliases| aliases.token_endpoint.is_some()),
        "server advertises mtls_endpoint_aliases",
    )?;

    let flow = Flow::run(
        run,
        &http_client,
        issuer,
        CLIENT_ID,
        FlowSetup {
            client_auth: NoAuth,
            dpop: NoDPoP,
            jar: NoJar,
            response_mode: None,
        },
    )
    .await?;
    let tokens = &flow.output.token_response;
    ensure(
        matches!(tokens.access_token(), AccessToken::Bearer(_)),
        "certificate-bound access token has token_type Bearer",
    )?;
    flow.userinfo(&http_client, issuer).await?;

    let accounts = format!("{}/accounts", run.urls.authorization_server_mtls);
    let status = get_resource(
        &http_client,
        flow.grant.to_refresh_grant(),
        tokens,
        &accounts,
    )
    .await?;
    ensure(
        status == 200,
        format!("resource call over mTLS with the certificate-bound token: HTTP {status}"),
    )?;

    let refresh_token = tokens
        .refresh_token()
        .ok_or("offline_access granted no refresh token")?
        .clone();
    flow.grant
        .to_refresh_grant()
        .exchange(RefreshGrantParameters::refresh_token(refresh_token))
        .await?;
    Ok(())
}

/// Leg 3: FAPI 2.0 Message Signing: a signed request object (JAR, RFC 9101)
/// pushed via PAR, and a JARM response (`response_mode=jwt`) that huskarl
/// verifies, with `private_key_jwt` and DPoP-bound tokens. This client
/// signs with PS256 throughout (client assertion, request object and DPoP
/// proofs), the other legs with ES256.
pub async fn message_signing(run: &Run) -> Result<()> {
    const CLIENT_ID: &str = "fapigo-ms-pkjwt-dpop";
    let issuer = &run.urls.message_signing;
    let http_client = run.http_client().await?;
    let flow = Flow::run(
        run,
        &http_client,
        issuer,
        CLIENT_ID,
        FlowSetup {
            client_auth: run.private_key_jwt(CLIENT_ID)?,
            dpop: dpop_with(run.dpop_key(CLIENT_ID)?),
            jar: run.signing_key(CLIENT_ID)?,
            response_mode: Some(ResponseMode::Jwt),
        },
    )
    .await?;
    ensure(
        Flow::query_has(&flow.authorization_url, "request_uri"),
        "the signed request object went via PAR",
    )?;
    ensure(
        Flow::query_has(&flow.callback, "response") && !Flow::query_has(&flow.callback, "code"),
        "authorization response is a JARM JWT with no bare code",
    )?;
    let tokens = &flow.output.token_response;
    ensure(
        matches!(tokens.access_token(), AccessToken::DPoP(_)),
        "access token is DPoP-bound",
    )?;
    flow.userinfo(&http_client, issuer).await?;

    let accounts = format!("{issuer}/accounts");
    let status = get_resource(
        &http_client,
        flow.grant.to_refresh_grant(),
        tokens,
        &accounts,
    )
    .await?;
    ensure(status == 200, format!("resource call: HTTP {status}"))
}

/// Leg 4: `client_credentials` (RFC 6749 §4.4) with `private_key_jwt` and a
/// DPoP-bound access token, then a resource call with it.
pub async fn client_credentials(run: &Run) -> Result<()> {
    const CLIENT_ID: &str = "fapigo-sp-cc-pkjwt-dpop";
    let issuer = &run.urls.authorization_server;
    let http_client = run.http_client().await?;
    let metadata = discover(&http_client, issuer).await?;
    let grant = ClientCredentialsGrant::builder_from_metadata(&metadata)
        .client_id(CLIENT_ID)
        .http_client(http_client.clone())
        .client_auth(run.private_key_jwt(CLIENT_ID)?)
        .dpop(dpop()?)
        .build();
    let tokens = grant
        .exchange(
            ClientCredentialsGrantParameters::builder()
                .scope(vec!["accounts".to_owned()])
                .build(),
        )
        .await?;
    ensure(
        matches!(tokens.access_token(), AccessToken::DPoP(_)),
        "access token is DPoP-bound",
    )?;
    ensure(
        tokens.refresh_token().is_none(),
        "no refresh token for client_credentials",
    )?;

    let accounts = format!("{issuer}/accounts");
    let status = get_resource(&http_client, grant.to_refresh_grant(), &tokens, &accounts).await?;
    ensure(status == 200, format!("resource call: HTTP {status}"))
}

/// Leg 5: CIBA poll mode with a signed authentication request (CIBA Core
/// §7.1.1), `private_key_jwt` and certificate-bound tokens, FAPI-CIBA's
/// sender constraint, so huskarl calls the `mtls_endpoint_aliases`. The
/// first poll is answered `authorization_pending`; the user then approves
/// on their device (conformance-as's /backchannel-approve), and huskarl's
/// own polling redeems the `auth_req_id`. UserInfo, `/accounts` and a
/// refresh follow, over mTLS.
pub async fn ciba_poll(run: &Run) -> Result<()> {
    const CLIENT_ID: &str = "fapigo-ciba-poll-pkjwt";
    let issuer = &run.urls.authorization_server;
    let http_client = run.mtls_http_client("client-ciba").await?;
    let metadata = discover(&http_client, issuer).await?;
    let id_token_keys = JwksSource::builder()
        .http_client(http_client.clone())
        .build()
        .build(metadata.jwks_uri.as_ref(), Arc::new(NativeVerifierPlatform))
        .await?;
    let grant = CibaPollGrant::builder_from_metadata(&metadata)?
        .client_id(CLIENT_ID)
        .http_client(http_client.clone())
        .client_auth(run.private_key_jwt(CLIENT_ID)?)
        .request_signer(run.signing_key(CLIENT_ID)?)
        .jws_verifier(id_token_keys)
        .build()?;

    let started = grant
        .start(
            CibaStartInput::builder()
                .hint(CibaHint::login_hint(SUBJECT))
                .expected_sub(SUBJECT)
                .scope(scopes())
                .binding_message("interop test")
                .build(),
        )
        .await?;
    let mut pending = started.pending_state;
    tokio::time::sleep(Duration::from_secs(pending.interval_secs.into())).await;
    ensure(
        matches!(grant.poll(&mut pending, None).await?, PollResult::Pending),
        "a poll before the user's approval is answered authorization_pending",
    )?;
    run.approve_backchannel(&pending.auth_req_id).await?;
    let output = grant.poll_to_completion(&mut pending, None).await?;

    let tokens = &output.token_response;
    ensure(
        matches!(tokens.access_token(), AccessToken::Bearer(_)),
        "certificate-bound access token has token_type Bearer",
    )?;
    userinfo(
        &http_client,
        &grant,
        &metadata,
        tokens.access_token(),
        SUBJECT,
    )
    .await?;

    let accounts = format!("{}/accounts", run.urls.authorization_server_mtls);
    let status = get_resource(&http_client, grant.to_refresh_grant(), tokens, &accounts).await?;
    ensure(
        status == 200,
        format!("resource call over mTLS with the certificate-bound token: HTTP {status}"),
    )?;

    let refresh_token = tokens
        .refresh_token()
        .ok_or("offline_access granted no refresh token")?
        .clone();
    grant
        .to_refresh_grant()
        .exchange(RefreshGrantParameters::refresh_token(refresh_token))
        .await?;
    Ok(())
}

/// One authorization-code flow with `private_key_jwt` and DPoP at
/// `issuer`, whose ID token huskarl validates, then a refresh.
async fn sign_in_and_refresh(run: &Run, issuer: &str, client_id: &str) -> Result<()> {
    let http_client = run.http_client().await?;
    let flow = Flow::run(
        run,
        &http_client,
        issuer,
        client_id,
        FlowSetup {
            client_auth: run.private_key_jwt(client_id)?,
            dpop: dpop()?,
            jar: NoJar,
            response_mode: None,
        },
    )
    .await?;
    flow.sub()?;
    let refresh_token = flow
        .output
        .token_response
        .refresh_token()
        .ok_or("offline_access granted no refresh token")?
        .clone();
    flow.grant
        .to_refresh_grant()
        .exchange(RefreshGrantParameters::refresh_token(refresh_token))
        .await?;
    Ok(())
}

/// Leg 7: an ID token signed with ES384, from the instance offering
/// ES256, ES384 and ES512, each client naming its own. The server signs a
/// client's ID tokens with the algorithm it names and never another, so
/// huskarl validating one is huskarl validating ES384. Then a refresh.
pub async fn id_token_es384(run: &Run) -> Result<()> {
    sign_in_and_refresh(run, &run.urls.extension, "fapigo-sp-pkjwt-dpop-es384").await
}

/// Leg 8: an ID token signed with ES512, from the same instance. It runs
/// as an expected failure (see EXPECTED_FAILURES in main.rs):
/// huskarl-crypto-native has no P-521 keys, so huskarl finds no key to
/// verify the ID token with.
pub async fn id_token_es512(run: &Run) -> Result<()> {
    sign_in_and_refresh(run, &run.urls.extension, "fapigo-sp-pkjwt-dpop-es512").await
}

/// Leg 10: an ID token signed with ML-DSA-65, from the same instance.
/// An expected failure too: huskarl-crypto-native implements no ML-DSA.
pub async fn id_token_mldsa65(run: &Run) -> Result<()> {
    sign_in_and_refresh(run, &run.urls.extension, "fapigo-sp-pkjwt-dpop-mldsa65").await
}

/// Leg 12: as leg 10, with ML-DSA-87.
pub async fn id_token_mldsa87(run: &Run) -> Result<()> {
    sign_in_and_refresh(run, &run.urls.extension, "fapigo-sp-pkjwt-dpop-mldsa87").await
}

/// Leg 9: the crypto-agility design's phase 3 gate. The instance's JWKS
/// holds an ML-DSA-65 key (an AKP JWK, RFC 9964) that nothing is signed
/// with, beside its ES256 key; the leg passes when huskarl still
/// validates the ES256 ID token.
pub async fn unused_akp_key(run: &Run) -> Result<()> {
    sign_in_and_refresh(run, &run.urls.akp, "fapigo-sp-pkjwt-dpop-akp").await
}

/// Leg 14: an ID token signed with PS256, from the instance offering
/// FAPI 2.0's three algorithms, each client naming its own. Then a
/// refresh.
pub async fn id_token_ps256(run: &Run) -> Result<()> {
    sign_in_and_refresh(run, &run.urls.algorithms, "fapigo-sp-pkjwt-dpop-ps256").await
}

/// Leg 15: as leg 14, with EdDSA: an Ed25519 signature under the name
/// FAPI 2.0 gives it.
pub async fn id_token_eddsa(run: &Run) -> Result<()> {
    sign_in_and_refresh(run, &run.urls.algorithms, "fapigo-sp-pkjwt-dpop-eddsa").await
}

/// Leg 16: as leg 15, under the name Ed25519, RFC 9864's for the same
/// signature.
pub async fn id_token_ed25519(run: &Run) -> Result<()> {
    sign_in_and_refresh(run, &run.urls.algorithms, "fapigo-sp-pkjwt-dpop-ed25519").await
}

/// One authorization-code flow in which `client_id` signs with the
/// Ed25519 keys setup.mjs gave it: its client assertions and a request
/// object (JAR) pushed via PAR with one, its DPoP proofs with the other.
/// huskarl names the signatures as the keys' JWKs do, and the server
/// accepts only the algorithm the client registered. It requires a signed
/// request object of the client, so the flow completes only if it
/// accepted one. Then a refresh.
async fn client_signs_with_ed25519(run: &Run, client_id: &str) -> Result<()> {
    let issuer = &run.urls.algorithms;
    let http_client = run.http_client().await?;
    let flow = Flow::run(
        run,
        &http_client,
        issuer,
        client_id,
        FlowSetup {
            client_auth: run.private_key_jwt(client_id)?,
            dpop: dpop_with(run.dpop_key(client_id)?),
            jar: run.signing_key(client_id)?,
            response_mode: None,
        },
    )
    .await?;
    ensure(
        Flow::query_has(&flow.authorization_url, "request_uri"),
        "the signed request object went via PAR",
    )?;
    flow.sub()?;
    let tokens = &flow.output.token_response;
    ensure(
        matches!(tokens.access_token(), AccessToken::DPoP(_)),
        "access token is DPoP-bound",
    )?;
    let refresh_token = tokens
        .refresh_token()
        .ok_or("offline_access granted no refresh token")?
        .clone();
    flow.grant
        .to_refresh_grant()
        .exchange(RefreshGrantParameters::refresh_token(refresh_token))
        .await?;
    Ok(())
}

/// Leg 17: the client signs with an Ed25519 key under the name Ed25519
/// (RFC 9864): client assertions, a request object and DPoP proofs.
pub async fn client_signs_ed25519(run: &Run) -> Result<()> {
    client_signs_with_ed25519(run, "fapigo-sp-pkjwt-dpop-ed25519-signing").await
}

/// Leg 24: as leg 17, under the name EdDSA, the one FAPI 2.0 gives the
/// signature. openid-client has no such leg: it names an Ed25519 key's
/// signatures Ed25519 alone.
pub async fn client_signs_eddsa(run: &Run) -> Result<()> {
    client_signs_with_ed25519(run, "fapigo-sp-pkjwt-dpop-eddsa-signing").await
}

/// Revokes `tokens`' refresh token through huskarl's `TokenRevocation`
/// (RFC 7009), then checks what a client whose tokens were revoked meets:
/// the refresh is refused with `invalid_grant`, and the resource at
/// `accounts`, which took the access token before, refuses it, since
/// revoking a refresh token ends the grant it came from (RFC 7009 §2.1).
async fn revoke_and_check(
    http_client: &ReqwestClient,
    issuer: &str,
    client_id: &str,
    client_auth: impl ClientAuthentication + 'static,
    grant: &AuthorizationCodeGrant,
    tokens: &TokenResponse,
    accounts: &str,
) -> Result<()> {
    let status = get_resource(http_client, grant.to_refresh_grant(), tokens, accounts).await?;
    ensure(
        status == 200,
        format!("resource call before the revocation: HTTP {status}"),
    )?;

    let metadata = discover(http_client, issuer).await?;
    let revocation = TokenRevocation::builder_from_metadata(&metadata)?
        .client_id(client_id.to_owned())
        .client_auth(client_auth)
        .build();
    let refresh_token = tokens
        .refresh_token()
        .ok_or("offline_access granted no refresh token")?
        .clone();
    revocation.revoke(http_client, &refresh_token).await?;

    match grant
        .to_refresh_grant()
        .exchange(RefreshGrantParameters::refresh_token(refresh_token.clone()))
        .await
    {
        Ok(_) => return Err("a refresh with the revoked token succeeded".into()),
        Err(error) => ensure_rejected(
            &error,
            &OAuthErrorCode::InvalidGrant,
            "a refresh with the revoked token",
        )?,
    }
    let status = get_resource(http_client, grant.to_refresh_grant(), tokens, accounts).await?;
    ensure(
        status == 401,
        format!("resource call with the revoked grant's access token: HTTP {status}"),
    )?;
    // Revoking it again is answered the same way (RFC 7009 §2.2).
    revocation.revoke(http_client, &refresh_token).await?;
    Ok(())
}

/// Leg 18: token revocation with `private_key_jwt`, at the revocation
/// endpoint the server advertises.
pub async fn revocation(run: &Run) -> Result<()> {
    const CLIENT_ID: &str = "fapigo-sp-pkjwt-dpop";
    let issuer = &run.urls.authorization_server;
    let http_client = run.http_client().await?;
    let flow = Flow::run(
        run,
        &http_client,
        issuer,
        CLIENT_ID,
        FlowSetup {
            client_auth: run.private_key_jwt(CLIENT_ID)?,
            dpop: dpop()?,
            jar: NoJar,
            response_mode: None,
        },
    )
    .await?;
    revoke_and_check(
        &http_client,
        issuer,
        CLIENT_ID,
        run.private_key_jwt(CLIENT_ID)?,
        &flow.grant,
        &flow.output.token_response,
        &format!("{issuer}/accounts"),
    )
    .await
}

/// Leg 19: token revocation with `self_signed_tls_client_auth`: the
/// client presents a certificate, so huskarl calls the revocation
/// endpoint's `mtls_endpoint_aliases` entry.
pub async fn revocation_mtls(run: &Run) -> Result<()> {
    const CLIENT_ID: &str = "fapigo-sp-mtls-mtls";
    let issuer = &run.urls.authorization_server;
    let http_client = run.mtls_http_client("client-mtls").await?;
    let flow = Flow::run(
        run,
        &http_client,
        issuer,
        CLIENT_ID,
        FlowSetup {
            client_auth: NoAuth,
            dpop: NoDPoP,
            jar: NoJar,
            response_mode: None,
        },
    )
    .await?;
    revoke_and_check(
        &http_client,
        issuer,
        CLIENT_ID,
        NoAuth,
        &flow.grant,
        &flow.output.token_response,
        &format!("{}/accounts", run.urls.authorization_server_mtls),
    )
    .await
}

/// Leg 20: the user denies consent in the authorization code flow. The
/// redirect back carries `error=access_denied` with the issuer (RFC
/// 9207), and huskarl's `complete` reports the server's rejection.
pub async fn consent_denied(run: &Run) -> Result<()> {
    const CLIENT_ID: &str = "fapigo-sp-pkjwt-dpop";
    let issuer = &run.urls.authorization_server;
    let http_client = run.http_client().await?;
    let (callback, error) = denied_flow(
        run,
        &http_client,
        issuer,
        CLIENT_ID,
        FlowSetup {
            client_auth: run.private_key_jwt(CLIENT_ID)?,
            dpop: dpop()?,
            jar: NoJar,
            response_mode: None,
        },
    )
    .await?;
    ensure(
        Flow::query_has(&callback, "error")
            && Flow::query_has(&callback, "iss")
            && !Flow::query_has(&callback, "code"),
        "the redirect carries an error and the issuer, and no code",
    )?;
    ensure_rejected(
        &error,
        &OAuthErrorCode::AccessDenied,
        "completing the denied authorization",
    )
}

/// Leg 21: as leg 20 under Message Signing: the error comes inside the
/// signed JARM response, which huskarl verifies first.
pub async fn consent_denied_jarm(run: &Run) -> Result<()> {
    const CLIENT_ID: &str = "fapigo-ms-pkjwt-dpop";
    let issuer = &run.urls.message_signing;
    let http_client = run.http_client().await?;
    let (callback, error) = denied_flow(
        run,
        &http_client,
        issuer,
        CLIENT_ID,
        FlowSetup {
            client_auth: run.private_key_jwt(CLIENT_ID)?,
            dpop: dpop_with(run.dpop_key(CLIENT_ID)?),
            jar: run.signing_key(CLIENT_ID)?,
            response_mode: Some(ResponseMode::Jwt),
        },
    )
    .await?;
    ensure(
        Flow::query_has(&callback, "response") && !Flow::query_has(&callback, "error"),
        "the denial is a JARM JWT with no bare error",
    )?;
    ensure_rejected(
        &error,
        &OAuthErrorCode::AccessDenied,
        "completing the denied authorization",
    )
}

/// Leg 22: the user denies a CIBA request on their device
/// (conformance-as's /backchannel-approve with action=deny), and the poll
/// that follows is answered `access_denied` (CIBA Core §11).
pub async fn ciba_poll_denied(run: &Run) -> Result<()> {
    const CLIENT_ID: &str = "fapigo-ciba-poll-pkjwt";
    let issuer = &run.urls.authorization_server;
    let http_client = run.mtls_http_client("client-ciba").await?;
    let metadata = discover(&http_client, issuer).await?;
    let id_token_keys = JwksSource::builder()
        .http_client(http_client.clone())
        .build()
        .build(metadata.jwks_uri.as_ref(), Arc::new(NativeVerifierPlatform))
        .await?;
    let grant = CibaPollGrant::builder_from_metadata(&metadata)?
        .client_id(CLIENT_ID)
        .http_client(http_client.clone())
        .client_auth(run.private_key_jwt(CLIENT_ID)?)
        .request_signer(run.signing_key(CLIENT_ID)?)
        .jws_verifier(id_token_keys)
        .build()?;

    let started = grant
        .start(
            CibaStartInput::builder()
                .hint(CibaHint::login_hint(SUBJECT))
                .expected_sub(SUBJECT)
                .scope(scopes())
                .binding_message("interop test")
                .build(),
        )
        .await?;
    let mut pending = started.pending_state;
    run.deny_backchannel(&pending.auth_req_id).await?;
    tokio::time::sleep(Duration::from_secs(pending.interval_secs.into())).await;
    match grant.poll(&mut pending, None).await {
        Err(PollError::AccessDenied) => Ok(()),
        Err(error) => Err(format!("a poll after the denial: {error}, want access_denied").into()),
        Ok(_) => Err("a poll after the denial was not refused".into()),
    }
}

/// What legs 25 and 26 ask for: two authorization details (RFC 9396) of
/// cmd/conformance-as's one type, whose consent form grants what was
/// asked.
fn transaction_approvals() -> Vec<AuthorizationDetail> {
    vec![
        AuthorizationDetail::builder("transaction_approval")
            .with("actions", serde_json::json!(["approve"]))
            .with("amount", "SGD 10.00")
            .build(),
        AuthorizationDetail::builder("transaction_approval")
            .with("actions", serde_json::json!(["approve", "schedule"]))
            .with("amount", "SGD 250.00")
            .build(),
    ]
}

/// Fails the leg unless `tokens`, a token response, says `details` were
/// granted (RFC 9396 §7), as huskarl read them from it.
fn ensure_granted(
    tokens: &TokenResponse,
    details: &[AuthorizationDetail],
    what: &str,
) -> Result<()> {
    match tokens.authorization_details() {
        Some(granted) if granted == details => Ok(()),
        granted => Err(format!(
            "{what}: the token response's authorization_details are {granted:?}, want {details:?}"
        )
        .into()),
    }
}

/// Leg 25: Rich Authorization Requests (RFC 9396). Leg 1's flow, with
/// two authorization details pushed beside the scope as a form
/// parameter. The token response of the code exchange carries the details
/// granted; a refresh returns them again, and one asking for the first
/// alone is answered with it alone (§6.1).
pub async fn rich_authorization(run: &Run) -> Result<()> {
    const CLIENT_ID: &str = "fapigo-sp-pkjwt-dpop";
    let issuer = &run.urls.authorization_server;
    let http_client = run.http_client().await?;
    let details = transaction_approvals();
    let flow = Flow::run_with(
        run,
        &http_client,
        issuer,
        CLIENT_ID,
        FlowSetup {
            client_auth: run.private_key_jwt(CLIENT_ID)?,
            dpop: dpop()?,
            jar: NoJar,
            response_mode: None,
        },
        StartInput::builder()
            .scope(scopes())
            .authorization_details(details.clone())
            .build(),
    )
    .await?;
    ensure_granted(&flow.output.token_response, &details, "code exchange")?;

    let refresh_token = flow
        .output
        .token_response
        .refresh_token()
        .ok_or("offline_access granted no refresh token")?
        .clone();
    let refreshed = flow
        .grant
        .to_refresh_grant()
        .exchange(RefreshGrantParameters::refresh_token(refresh_token.clone()))
        .await?;
    ensure_granted(&refreshed, &details, "refresh")?;

    let narrowed = flow
        .grant
        .to_refresh_grant()
        .exchange(
            RefreshGrantParameters::builder()
                .refresh_token(refresh_token)
                .authorization_details(details[..1].to_vec())
                .build(),
        )
        .await?;
    ensure_granted(&narrowed, &details[..1], "narrowing refresh")
}

/// Leg 26: as leg 25's flow under Message Signing, where huskarl puts the
/// details in the signed request object it pushes.
pub async fn rich_authorization_jar(run: &Run) -> Result<()> {
    const CLIENT_ID: &str = "fapigo-ms-pkjwt-dpop";
    let issuer = &run.urls.message_signing;
    let http_client = run.http_client().await?;
    let details = transaction_approvals();
    let flow = Flow::run_with(
        run,
        &http_client,
        issuer,
        CLIENT_ID,
        FlowSetup {
            client_auth: run.private_key_jwt(CLIENT_ID)?,
            dpop: dpop_with(run.dpop_key(CLIENT_ID)?),
            jar: run.signing_key(CLIENT_ID)?,
            response_mode: Some(ResponseMode::Jwt),
        },
        StartInput::builder()
            .scope(scopes())
            .authorization_details(details.clone())
            .build(),
    )
    .await?;
    ensure_granted(&flow.output.token_response, &details, "code exchange")?;

    let refresh_token = flow
        .output
        .token_response
        .refresh_token()
        .ok_or("offline_access granted no refresh token")?
        .clone();
    let refreshed = flow
        .grant
        .to_refresh_grant()
        .exchange(RefreshGrantParameters::refresh_token(refresh_token))
        .await?;
    ensure_granted(&refreshed, &details, "refresh")
}
