# syntax=docker/dockerfile:1.7

# Stage 1: Static hardened Go build
FROM golang:1.27.4-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

ARG TARGETARCH
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath \
    -ldflags="-s -w -buildid= -X main.version=1.0.0" \
    -o /out/veiltls-server ./cmd/veiltls-server

# Stage 2: Minimal runtime image with only iproute2 + nftables (for TUN & NAT setup before privdrop)
FROM alpine:3.21

RUN apk add --no-cache ca-certificates iproute2 nftables \
    && addgroup -g 65532 -S veil \
    && adduser -u 65532 -S -G veil -H -s /sbin/nologin veil \
    && mkdir -p /etc/veiltls/certs /var/www/decoy \
    && chown -R root:root /etc/veiltls \
    && chmod 0700 /etc/veiltls \
    && rm -rf /var/cache/apk/* /sbin/apk /etc/apk /lib/apk

COPY --from=builder /out/veiltls-server /usr/local/bin/veiltls-server
RUN chmod 0755 /usr/local/bin/veiltls-server

EXPOSE 443/tcp

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/veiltls-server", "healthcheck", "-addr", "127.0.0.1:443"]

ENTRYPOINT ["/usr/local/bin/veiltls-server"]
CMD ["serve", "-config", "/etc/veiltls/config.yaml"]
