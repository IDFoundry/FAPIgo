# Changelog

## [0.19.0](https://gitlab.com/idfoundry/fapigo/-/compare/sqlstore/v0.18.0...sqlstore/v0.19.0) (2026-12-28)


### ⚠ BREAKING CHANGES

* **sqlstore:** DB.BatchingGrants is removed; wire DB.Grants, which it returned. The stores' Capabilities no longer set SerializableRedemption or EncryptedAtRest, which FAPIgo never read


### Features

* **sqlstore:** remove DB.BatchingGrants and two capabilities nothing reads ([e40abc6](https://gitlab.com/idfoundry/fapigo/-/commit/e40abc67d29a69acfa8bd9a11b34f312960737cc))


### Bug Fixes

* **sqlstore:** use the names FAPIgo v0.103.0 gave the fetcher and the contract suites ([1b9f403](https://gitlab.com/idfoundry/fapigo/-/commit/1b9f4030362c47c65ff456a7cd544c58e69a04c8))

## [0.18.0](https://gitlab.com/idfoundry/fapigo/-/compare/sqlstore/v0.17.1...sqlstore/v0.18.0) (2026-12-28)


### ⚠ BREAKING CHANGES

* **sqlstore:** sqlstore requires FAPIgo v0.103.0. GrantStore.RecordIssuedAccessToken and RecordIssuedRefreshToken are replaced by RecordIssuedTokens, and RevokeRefreshToken, LookupBackchannelAuthentication, PairwiseSubjectStore.Lookup and ForgetSubject take the structs storage declares. Upgrade the two modules together


### Features

* **sqlstore:** follow FAPIgo v0.103.0's storage interfaces ([966534f](https://gitlab.com/idfoundry/fapigo/-/commit/966534feb5dfd33cdca791f8218c8165da744ba4))

## [0.17.1](https://gitlab.com/idfoundry/fapigo/-/compare/sqlstore/v0.17.0...sqlstore/v0.17.1) (2026-12-27)


### Bug Fixes

* **sqlstore:** list a user's other grants and requests past an unreadable one ([9d8bd7c](https://gitlab.com/idfoundry/fapigo/-/commit/9d8bd7c5b25daf8994e6bc1cd645debd78c39d5b))

## [0.17.0](https://gitlab.com/idfoundry/fapigo/-/compare/sqlstore/v0.16.1...sqlstore/v0.17.0) (2026-12-24)


### ⚠ BREAKING CHANGES

* **sqlstore:** sqlstore requires FAPIgo v0.99.0, so upgrading it brings in FAPIgo's own breaking changes since v0.94.0. See UPGRADING.md for the migration.


### Bug Fixes

* **sqlstore:** require FAPIgo v0.99.0 ([e5a02ef](https://gitlab.com/idfoundry/fapigo/-/commit/e5a02eff4797e46192c7a5a0bcefeb48297b5e87))

## [0.16.1](https://gitlab.com/idfoundry/fapigo/-/compare/sqlstore/v0.16.0...sqlstore/v0.16.1) (2026-12-22)


### Bug Fixes

* **sqlstore:** name each constructor argument in its errors as Go does ([b5a2f14](https://gitlab.com/idfoundry/fapigo/-/commit/b5a2f14f7bf805adad35433b8e59f596a8a984e1))
* **sqlstore:** name what SealRecords and Put refuse as Go does ([17a8876](https://gitlab.com/idfoundry/fapigo/-/commit/17a8876916383b4820d93d489fca5e5732808667))

## [0.16.0](https://gitlab.com/idfoundry/fapigo/-/compare/sqlstore/v0.15.1...sqlstore/v0.16.0) (2026-12-09)


### ⚠ BREAKING CHANGES

* **sqlstore:** require Go 1.27.5
* **sqlstore:** require FAPIgo v0.92.0, whose own breaking changes UPGRADING.md describes


### Features

* **sqlstore:** persist each client's response signing algorithms ([1a73bb7](https://gitlab.com/idfoundry/fapigo/-/commit/1a73bb7d671030efd6d0c6bf94da9a687d15ae94))

## [0.15.1](https://gitlab.com/idfoundry/fapigo/-/compare/sqlstore/v0.15.0...sqlstore/v0.15.1) (2026-12-06)


### Bug Fixes

* **sqlstore:** require FAPIgo v0.91.0, its first release at go.idfoundry.dev/fapigo ([8d8bd99](https://gitlab.com/idfoundry/fapigo/-/commit/8d8bd99a565ab249b5bea96b520893306852b65d))

## [0.15.0](https://gitlab.com/idfoundry/fapigo/-/compare/sqlstore/v0.14.1...sqlstore/v0.15.0) (2026-12-06)


### ⚠ BREAKING CHANGES

* the module path is now `go.idfoundry.dev/fapigo`, and `sqlstore`'s is `go.idfoundry.dev/fapigo/sqlstore`: rewrite import paths and `go.mod` requirements as [UPGRADING.md](https://gitlab.com/idfoundry/fapigo/-/blob/main/UPGRADING.md#v0910) describes


### Features

* move the module path to go.idfoundry.dev/fapigo ([24f045f](https://gitlab.com/idfoundry/fapigo/-/commit/24f045f8121ef66ef184843a97ca4c724cfbd95f))

## [0.14.1](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.14.0...sqlstore/v0.14.1) (2026-12-04)


### Bug Fixes

* **sqlstore:** preserve the signed request requirement in client registrations ([8a3c417](https://github.com/IDFoundry/FAPIgo/commit/8a3c417334b583f911f534e6409c2ca50ceed2c2))
* **sqlstore:** preserve the signed request requirement in client registrations ([edb1d52](https://github.com/IDFoundry/FAPIgo/commit/edb1d52c65c6af805b06868e8a4aceb2146a076a))

## [0.14.0](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.13.1...sqlstore/v0.14.0) (2026-12-02)


### Features

* **sqlstore:** bind registrations to issuers and propagate sealer contexts ([60967dd](https://github.com/IDFoundry/FAPIgo/commit/60967dddd4e7dc7bf9d6d66074128dd80357ef1f))


### Bug Fixes

* address FAPIgo findings from the credential integration audit ([2b41b44](https://github.com/IDFoundry/FAPIgo/commit/2b41b445054609466dc18b506988a1140169eced))

## [0.13.1](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.13.0...sqlstore/v0.13.1) (2026-11-29)


### Bug Fixes

* **sqlstore:** bind PostgreSQL table access to the configured tenant schema ([0987a82](https://github.com/IDFoundry/FAPIgo/commit/0987a822e21ca191b6ad6be5560f3734ec9ed656))

## [0.13.0](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.12.0...sqlstore/v0.13.0) (2026-11-26)


### Features

* **sqlstore:** report an unknown CIBA handle as not found to the server ([570c54f](https://github.com/IDFoundry/FAPIgo/commit/570c54fea6db6c9df0dc6dd8bd6e238b1885a26f))

## [0.12.0](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.11.1...sqlstore/v0.12.0) (2026-11-25)


### Features

* **sqlstore:** report an already-decided CIBA request ([d7835ab](https://github.com/IDFoundry/FAPIgo/commit/d7835ab26aed0002895e74b4ec1b377c7cae98e6))


### Bug Fixes

* **sqlstore:** leave an unknown client_id out of the not-found error ([a969d9a](https://github.com/IDFoundry/FAPIgo/commit/a969d9aeebbe01cabe7e50089aebc284e29d7d40))

## [0.11.1](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.11.0...sqlstore/v0.11.1) (2026-11-24)


### Bug Fixes

* **sqlstore:** refuse a ClientCacheTTL over a minute ([cbd219d](https://github.com/IDFoundry/FAPIgo/commit/cbd219d92f4991414095844dcb9232708fbca9ea))

## [0.11.0](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.10.0...sqlstore/v0.11.0) (2026-11-24)


### Features

* **sqlstore:** sqlstore implements storage.PushedRequestLookup ([3f6ad97](https://github.com/IDFoundry/FAPIgo/commit/3f6ad9774bbe665c5e616554b24812e4b80c383c))

## [0.10.0](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.9.2...sqlstore/v0.10.0) (2026-11-23)


### Features

* **sqlstore:** sqlstore implements storage.GrantRefreshTokenRevoker ([bbc4e7f](https://github.com/IDFoundry/FAPIgo/commit/bbc4e7f4b639aee539b9048d47f754b9cfe579c5))


### Bug Fixes

* **sqlstore:** tombstone a refresh token revoked before it is stored ([276f3c4](https://github.com/IDFoundry/FAPIgo/commit/276f3c4babba4d7a677c146b4de4053df3af0ca0))

## [0.9.2](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.9.1...sqlstore/v0.9.2) (2026-11-22)


### Bug Fixes

* **sqlstore:** copy the client ID the client cache keeps ([d06112b](https://github.com/IDFoundry/FAPIgo/commit/d06112b0cb82e463ab335824c625282adea1bf4a))

## [0.9.1](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.9.0...sqlstore/v0.9.1) (2026-11-19)


### Bug Fixes

* **sqlstore:** read a keyed grant listing by its primary key ([15046fc](https://github.com/IDFoundry/FAPIgo/commit/15046fc2e56f8a582c03b7215f8ad3890f99fe1c))

## [0.9.0](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.8.1...sqlstore/v0.9.0) (2026-11-15)


### Features

* **sqlstore:** grant registry, CIBA inbox and pairwise erasure ([57be0c6](https://github.com/IDFoundry/FAPIgo/commit/57be0c62506f8157cf44af9b793e84e85d739b8b))
* **sqlstore:** look up an in-progress interaction ([bfd3d36](https://github.com/IDFoundry/FAPIgo/commit/bfd3d36b6d3b4b2fca9ef226a70f8a383af09ec2))

## [0.8.1](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.8.0...sqlstore/v0.8.1) (2026-11-11)


### Bug Fixes

* bump Go toolchain to 1.26.11 for GO-2026-6859 ([c369da5](https://github.com/IDFoundry/FAPIgo/commit/c369da5be85e54815cfcf2e64bc6eca41627d22a))

## [0.8.0](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.7.0...sqlstore/v0.8.0) (2026-11-08)


### ⚠ BREAKING CHANGES

* **sqlstore:** RevocationStore.Batching and GrantStore.Batching are removed. Use db.BatchingRevocation() and db.BatchingGrants() instead, and stores.BatchingRevocation on a standalone resource server.

### Bug Fixes

* **sqlstore:** key the Postgres migration lock by schema and prefix ([c5c1b07](https://github.com/IDFoundry/FAPIgo/commit/c5c1b07bb8ddc9f941eff3bfdb57342c1a847b52))
* **sqlstore:** move the batching adapters from the stores to DB ([b201a36](https://github.com/IDFoundry/FAPIgo/commit/b201a36fe7cdb32d54ad8b533aadf7c1f26c9c83))

## [0.7.0](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.6.0...sqlstore/v0.7.0) (2026-11-07)


### ⚠ BREAKING CHANGES

* **sqlstore:** RevocationStore.IsAnyRevoked and GrantStore.RecordIssuedTokens are removed. Wire db.Revocation().Batching() and db.Grants().Batching() to keep the batched calls; the plain stores still work, with one IsRevoked per key and two RecordIssued* calls.

### Features

* **sqlstore:** move the batch methods onto explicit Batching adapters ([47fb10a](https://github.com/IDFoundry/FAPIgo/commit/47fb10ae0777c2b5ee02b3cccef0700d7c548392))


### Bug Fixes

* **sqlstore:** keep a late client-cache read from replacing a newer one ([944f6c5](https://github.com/IDFoundry/FAPIgo/commit/944f6c503fcd8daa1f2c673bd42604365e3f02bf))
* **sqlstore:** key the Postgres sweep lock by schema too ([3b173aa](https://github.com/IDFoundry/FAPIgo/commit/3b173aa3bd2a3fd11e46909bd7487bd8c2524660))
* **sqlstore:** never wait in Sweep's SQLite checkpoint ([9e25fc1](https://github.com/IDFoundry/FAPIgo/commit/9e25fc113290031249ede87f70764ffa143d00e7))

## [0.6.0](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.5.0...sqlstore/v0.6.0) (2026-11-07)


### Features

* **sqlstore:** check revocation keys and record issued tokens in one statement ([96a958e](https://github.com/IDFoundry/FAPIgo/commit/96a958ea77446aa6f46b29eeb9ca91a43b6b8d04))


### Bug Fixes

* **sqlstore:** lock a polled CIBA request with SELECT … FOR UPDATE ([d73a0b8](https://github.com/IDFoundry/FAPIgo/commit/d73a0b8c0845cc5ac8e0fdc8bc1db4d1cb47510e))
* **sqlstore:** read a returning user's pairwise subject without a write ([0f7a93c](https://github.com/IDFoundry/FAPIgo/commit/0f7a93c365af22e3bceffc60d50bf967b20aff68))
* **sqlstore:** require fapigo v0.70.0 ([d4f767c](https://github.com/IDFoundry/FAPIgo/commit/d4f767c0fc3fde8205b83b211e8da13836b75c2f))

## [0.5.0](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.4.0...sqlstore/v0.5.0) (2026-11-07)


### Features

* **sqlstore:** cache parsed client configuration, with optional ClientCacheTTL ([75e5b38](https://github.com/IDFoundry/FAPIgo/commit/75e5b38c244f81ad7f7148f12a39aa62b9e028a8))


### Bug Fixes

* **sqlstore:** let a waiting SQLite write give up with its context ([941eb08](https://github.com/IDFoundry/FAPIgo/commit/941eb08e48bb5fe933133d0df191524d423db442))
* **sqlstore:** page SealRecords through each table by key ([dba8a12](https://github.com/IDFoundry/FAPIgo/commit/dba8a122b0a96a82e7dccde544efd6bd3e64e9f8))
* **sqlstore:** run single-statement Postgres writes without BEGIN/COMMIT ([5b4308a](https://github.com/IDFoundry/FAPIgo/commit/5b4308a7948603ba5d335d4274d7a3e67dc33637))
* **sqlstore:** seal new records before starting their write ([5d6a9b3](https://github.com/IDFoundry/FAPIgo/commit/5d6a9b3f60037b51efd55eb9962865ed8632a63d))
* **sqlstore:** sweep expired rows in short batches ([6d4f28b](https://github.com/IDFoundry/FAPIgo/commit/6d4f28b711acecd208a38b68a20fa049336f3d46))

## [0.4.0](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.3.0...sqlstore/v0.4.0) (2026-11-02)


### ⚠ BREAKING CHANGES

* **sqlstore:** on SQLite, Migrate and CheckSchema return an error unless the database is in WAL mode, which v0.3 accepted. Open the file with both pragmas in its DSN, busy_timeout first, as in
* **sqlstore:** AESGCMSealer returns an error for a key that is one byte repeated or made entirely of printable text, which v0.3 accepted. Generate the key with crypto/rand and decode an encoded key before passing it. The README's Upgrading from v0.3 section shows how to keep reading the records sealed under the old key.

### Features

* **sqlstore:** add ResourceServer for a standalone resource server's stores ([0989577](https://github.com/IDFoundry/FAPIgo/commit/09895771113c9a5db855c0883afad8065e95e627))
* **sqlstore:** keep clients' keys in the clients table ([2cc26db](https://github.com/IDFoundry/FAPIgo/commit/2cc26dbb9725580c0577e0589ecc3f2f1fb8d417))
* **sqlstore:** list clients, and document CheckClientRegistration ([d4665ca](https://github.com/IDFoundry/FAPIgo/commit/d4665ca622346811f1c81647747b7979024a1b0a))


### Bug Fixes

* **sqlstore:** refuse a sealing key that isn't random ([963cfdc](https://github.com/IDFoundry/FAPIgo/commit/963cfdc815f207a68dbb804c3b3757b68d404802))
* **sqlstore:** refuse a SQLite database that isn't in WAL mode ([49c8d39](https://github.com/IDFoundry/FAPIgo/commit/49c8d3989573d1ad5206904dab5ef0b496080074))

## [0.3.0](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.2.0...sqlstore/v0.3.0) (2026-11-01)


### Features

* **sqlstore:** add RotatingSealer and document AESGCMSealer's key limit ([7c9b402](https://github.com/IDFoundry/FAPIgo/commit/7c9b402b244917e680f94e4c186f07475bef723a))


### Bug Fixes

* **sqlstore:** bind sealed records to their expiry and other fixed columns ([d142729](https://github.com/IDFoundry/FAPIgo/commit/d142729da92413ee4a85f279ac3d87fd19eb700f))
* **sqlstore:** keep a redeemed code until the server records its tokens ([a65ea56](https://github.com/IDFoundry/FAPIgo/commit/a65ea56fe2cc214fb24c077c9d5075c418a92a00))
* **sqlstore:** let concurrent first Migrates of a new SQLite file succeed ([448e537](https://github.com/IDFoundry/FAPIgo/commit/448e537cd4e6a4b25e80f29380e9e14188200290))
* **sqlstore:** pin READ COMMITTED for every PostgreSQL write ([a88dda8](https://github.com/IDFoundry/FAPIgo/commit/a88dda843e7783f408844407919a41d67b9b3838))
* **sqlstore:** refuse duplicate, case-variant and lossy client config members ([f7c87bd](https://github.com/IDFoundry/FAPIgo/commit/f7c87bd56030ac2bdbdbb5176660e428f2adc52c))
* **sqlstore:** require golang.org/x/text v0.41.0 and fapigo v0.67.2 ([e11145e](https://github.com/IDFoundry/FAPIgo/commit/e11145e0c5503f432033284e7294f64292c4f3b7))

## [0.2.0](https://github.com/IDFoundry/FAPIgo/compare/sqlstore/v0.1.0...sqlstore/v0.2.0) (2026-10-30)


### Features

* **sqlstore:** add the client's SessionStore ([8f98d56](https://github.com/IDFoundry/FAPIgo/commit/8f98d5682fab01ab1187934b89b44917e5ebb392))


### Bug Fixes

* **sqlstore:** keep a resource server's DPoP nonces apart from the server's ([8f98d56](https://github.com/IDFoundry/FAPIgo/commit/8f98d5682fab01ab1187934b89b44917e5ebb392))

## 0.1.0 (2026-10-30)


### Features

* **sqlstore:** add access token, CIBA and pairwise subject stores, and record sealing ([688cdca](https://github.com/IDFoundry/FAPIgo/commit/688cdca1a7bc8e7220e7c6de5929ab325f491a87))
* **sqlstore:** durable PostgreSQL and SQLite storage for the server ([b5638d9](https://github.com/IDFoundry/FAPIgo/commit/b5638d9afd6700eac7d3ea80b7fce56713e02b8a))


### Bug Fixes

* **sqlstore:** keep CIBA requests an hour past their expiry ([62b997c](https://github.com/IDFoundry/FAPIgo/commit/62b997ca0aec7b5fb65e40c893de3ca44fcc1886))
