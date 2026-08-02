# syntax=docker/dockerfile:1.7

FROM --platform=$BUILDPLATFORM node:20-alpine AS frontend-builder
WORKDIR /src/apps/web
COPY apps/web/package*.json ./
RUN --mount=type=cache,target=/root/.npm npm ci
COPY apps/web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS backend-builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG TARGETVARIANT
ARG VERSION=unknown
ARG BUILDTIME=unknown
ARG ENABLE_UPX=0

ENV GOTOOLCHAIN=auto
WORKDIR /src
RUN apk add --no-cache git

COPY go.work ./
COPY apps/vohive/go.mod apps/vohive/go.sum ./apps/vohive/
COPY packages/qqbot/go.mod packages/qqbot/go.sum ./packages/qqbot/
COPY packages/quectel-qmi-go/go.mod packages/quectel-qmi-go/go.sum ./packages/quectel-qmi-go/
COPY packages/vowifi-go/go.mod packages/vowifi-go/go.sum ./packages/vowifi-go/
RUN --mount=type=cache,target=/go/pkg/mod \
    cd apps/vohive && go mod download

COPY . .
COPY --from=frontend-builder /src/apps/web/dist ./apps/vohive/internal/web/dist/

RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    mkdir -p /out && \
    cd apps/vohive && \
    GOARM="${TARGETVARIANT#v}" CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
    go build -trimpath -buildvcs=false -tags "with_utls nomsgpack" \
      -ldflags "-s -w -X 'github.com/iniwex5/vohive/internal/global.Version=${VERSION}' -X 'github.com/iniwex5/vohive/internal/global.BuildTime=${BUILDTIME}'" \
      -o /out/vo-hive ./cmd/vohive && \
    if [ "${ENABLE_UPX}" = "1" ] || [ "${ENABLE_UPX}" = "true" ]; then \
      (apk add --no-cache upx || apk add --no-cache upx-ucl || true); \
      if command -v upx >/dev/null 2>&1; then upx --best --lzma /out/vo-hive; fi; \
    fi

FROM alpine:3.23
ARG REVISION=unknown
WORKDIR /app
LABEL org.opencontainers.image.revision=${REVISION}

RUN apk add --no-cache ca-certificates tzdata && mkdir -p config data logs
COPY --from=backend-builder /out/vo-hive ./vo-hive

EXPOSE 7575
ENV CONFIG_PATH=/app/config/config.yaml
ENTRYPOINT ["./vo-hive"]
CMD ["-c", "/app/config/config.yaml"]
