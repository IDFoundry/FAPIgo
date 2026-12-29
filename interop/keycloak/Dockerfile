# Never built. interop/run-keycloak.sh runs this image with docker run,
# reading the reference from the FROM line below, so the pin lives in one
# place and Dependabot (the docker ecosystem in .github/dependabot.yml)
# can move it. A bump also updates the version in interop/README.md and
# the top-level README.
FROM quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165
# The image runs Keycloak as an unprivileged user; naming it here only
# keeps this never-built file from defaulting to root.
USER 1000
