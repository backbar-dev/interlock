# syntax=docker/dockerfile:1@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e

# The build: standard, or demo for a demonstration gateway (-tags demo).
ARG GATEWAY_BUILD=standard

# --- build stage ---
FROM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
WORKDIR /src

# Cache modules first.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
# scripts/build-tags.sh refuses any other value, and the runtime stage's
# label names the same build.
ARG GATEWAY_BUILD=standard
# Pure-Go, statically linked, stripped.
RUN tags="$(sh scripts/build-tags.sh "$GATEWAY_BUILD")" && \
    CGO_ENABLED=0 go build -trimpath -tags "$tags" -ldflags="-s -w" -o /out/auth .

# deploy/data.json and the image's run.backbar.data label must say how this
# source stores its data (cmd/dataformat).
RUN CGO_ENABLED=0 go run -trimpath -tags "$(sh scripts/build-tags.sh "$GATEWAY_BUILD")" ./cmd/dataformat -check

# Pre-create the data dir owned by the nonroot uid. When an empty named volume
# is mounted here, Docker copies this ownership onto it, so the service can
# write its SQLite file without running as root. /guard is the same for the
# restore guard's volume (RESTORE_GUARD_DIR), which the backups leave out.
RUN mkdir -p /data /guard && chown 65532:65532 /data /guard

# --- runtime stage ---
# distroless/static: no shell, includes CA certs for SMTP/Resend TLS, runs as
# nonroot. The binary self-probes via `-healthcheck`, so no curl is needed.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS runtime
COPY --from=build /out/auth /app
COPY --from=build --chown=65532:65532 /data /data
COPY --from=build --chown=65532:65532 /guard /guard
USER nonroot:nonroot
# A soft memory ceiling below the compose file's 128 MiB mem_limit, so Go
# collects garbage harder before the container is killed. An operator's own
# GOMEMLIMIT (in .env or the environment) takes precedence over this one.
ENV GOMEMLIMIT=100MiB
EXPOSE 8080
ENTRYPOINT ["/app"]

# Each build's image names how it stores its data: the digest of
# deploy/data.json, or of deploy/data-demo.json. scripts/regen.sh writes the
# digest here, and the build stage fails if either is out of date.
FROM runtime AS runtime-standard
LABEL run.backbar.data=sha256:2406545bea6b5ac7355b0acffcf7a769fe913b9d59ffd34a640d5e0fe4165cf7

FROM runtime AS runtime-demo
LABEL run.backbar.data=sha256:c2ed5250b20e064d0e928e4946c3b268a9e37a58240f3477100b414066a81afe

FROM runtime-$GATEWAY_BUILD
ARG GATEWAY_BUILD=standard
LABEL org.backbar.gateway.build=$GATEWAY_BUILD
