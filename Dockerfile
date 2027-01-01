FROM --platform=${BUILDPLATFORM:-linux/amd64} golang:1.27-alpine AS builder
LABEL maintainer="SNIProxy-Gateway"

# 不要给 TARGETOS/TARGETARCH 写默认值，确保 BuildKit 按 --platform 自动注入目标架构
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=v0.1.0-beta.1
ARG COMMIT=unknown
# Go 1.27+ 已默认内置 goroutineleakprofile 与 jsonv2，勿设置 GOEXPERIMENT=goroutineleakprofile；
# 如需回退到 golang:1.26-alpine，可通过 --build-arg GOEXPERIMENT=goroutineleakprofile,jsonv2 开启。
ARG GOEXPERIMENT=""

RUN apk add --no-cache git ca-certificates tzdata
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

RUN mkdir -p /out/etc/sniproxy-gateway /out/var/log/sniproxy-gateway /out/tmp \
    && chmod 1777 /out/tmp

RUN CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-amd64}" GOEXPERIMENT=${GOEXPERIMENT} GOFLAGS=-buildvcs=false \
    go build -trimpath \
    -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
    -o /out/sniproxy ./cmd/sniproxy

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /out/etc/sniproxy-gateway /etc/sniproxy-gateway
COPY --from=builder /out/var/log/sniproxy-gateway /var/log/sniproxy-gateway
COPY --from=builder /out/tmp /tmp
COPY --from=builder /out/sniproxy /sniproxy

ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    NO_COLOR=true

EXPOSE 53/udp 53/tcp 80/tcp 443/tcp 8088/tcp

ENTRYPOINT ["/sniproxy"]
CMD ["--strict-gateway", "--gateway-config", "/etc/sniproxy-gateway/gateway.yaml"]
