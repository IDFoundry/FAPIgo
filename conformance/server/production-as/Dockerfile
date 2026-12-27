# Builds production-as for ../docker-compose.yml. The build context is the
# repo root: the module builds against this checkout of FAPIgo and
# sqlstore.
FROM golang:1.27.5@sha256:6db9523eb7ed8157357b9730693b4f860d7b087b22b3beda68c31f222a90f3c4 AS build
WORKDIR /src
COPY . .
RUN cd conformance/server/production-as && CGO_ENABLED=0 go build -o /out/production-as .

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/production-as /production-as
ENTRYPOINT ["/production-as"]
