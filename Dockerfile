# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

ARG TARGETOS=linux
ARG TARGETARCH=amd64

RUN mkdir -p /data && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/ghheatmapd ./cmd/ghheatmapd

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /data

COPY --from=builder /out/ghheatmapd /usr/local/bin/ghheatmapd
COPY --from=builder --chown=65532:65532 /data /data

# Всё состояние — /data: .env (ENV_FILE) и база (DB_PATH); папку монтирует compose-файл.
ENV DB_PATH=/data/gh-heatmap.db \
    ENV_FILE=/data/.env
VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/ghheatmapd"]
