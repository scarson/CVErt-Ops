# syntax=docker/dockerfile:1

# ─── Stage 1: Frontend ────────────────────────────────────────────────────────
# Builds the SPA that web/embed.go compiles into the binary.
FROM node:24-alpine AS frontend

WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci
COPY web/ ./
RUN npm run build-only


# ─── Stage 2: Build ───────────────────────────────────────────────────────────
FROM golang:1.27-alpine AS builder

# git is required by some go module tooling; ca-certificates for go get over TLS
RUN apk add --no-cache git ca-certificates

WORKDIR /build

# Download modules in a separate layer — cached unless go.mod/go.sum change.
# BuildKit cache mounts keep the module and build caches across image rebuilds.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    go mod download && go mod verify

# Copy source and build a fully-static binary (no CGO, no libc dependency).
# -trimpath: remove local file-system paths from the binary.
# -s -w: strip symbol table and DWARF, reducing binary size ~30%.
# -X main.version: the build version that GET /api/v1/whoami and
# /api/v1/admin/version report; pass it with --build-arg VERSION=<version>.
COPY . .
COPY --from=frontend /web/dist ./web/dist
ARG VERSION=dev
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 GOOS=linux go build \
        -trimpath \
        -ldflags="-s -w -X 'main.version=${VERSION}'" \
        -o /cvert-ops \
        ./cmd/cvert-ops

# The API client, a second static binary, run with
# docker run --entrypoint /cvert <image> whoami. -X main.version: the version
# cvert --version prints and its User-Agent carries, from the same VERSION.
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 GOOS=linux go build \
        -trimpath \
        -ldflags="-s -w -X 'main.version=${VERSION}'" \
        -o /cvert \
        ./cmd/cvert

RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 GOOS=linux go build \
        -trimpath \
        -ldflags="-s -w" \
        -o /healthcheck \
        ./cmd/healthcheck


# ─── Stage 3: Runtime ─────────────────────────────────────────────────────────
# distroless/static-debian12 includes CA certificates and timezone data
# while having no shell, no package manager, and minimal attack surface.
# Decision D1 in PLAN.md explains this choice over scratch.
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /cvert-ops /cvert-ops
COPY --from=builder /cvert /cvert
COPY --from=builder /healthcheck /healthcheck

HEALTHCHECK --interval=10s --timeout=3s --start-period=30s --retries=3 \
  CMD ["/healthcheck"]

EXPOSE 8080
EXPOSE 9090

# Run as the built-in nonroot user (uid 65532).
USER nonroot:nonroot

ENTRYPOINT ["/cvert-ops"]
# Default subcommand; override to "worker" or "migrate" in compose.
CMD ["serve"]
