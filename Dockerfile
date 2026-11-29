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

ENV DB_PATH=/data/gh-heatmap.db
VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/ghheatmapd"]
