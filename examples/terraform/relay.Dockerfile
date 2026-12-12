# syntax=docker/dockerfile:1
#
# Container image for github-app-webhook-relay. Build from the repository root:
#
#   docker build -f examples/terraform/relay.Dockerfile --build-arg VERSION=v0.0.1 \
#     --platform linux/arm64 -t github-app-webhook-relay:v0.0.1 .
#
# relay.Dockerfile.dockerignore keeps .envrc, keys and build output out of the
# build context.

FROM --platform=$BUILDPLATFORM golang:1.26 AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/version.Version=${VERSION}" \
      -o /out/github-app-webhook-relay ./cmd/github-app-webhook-relay

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/github-app-webhook-relay /github-app-webhook-relay
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/github-app-webhook-relay"]
