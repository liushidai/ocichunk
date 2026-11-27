# 构建阶段：锁定 Go 版本。
FROM golang:1.27.4-alpine3.24@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build

WORKDIR /src

# 允许在受限网络中替换模块代理（默认官方代理）。
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY=${GOPROXY}

# 先复制依赖清单以复用构建缓存。
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .

# CGO 关闭以获得完全静态、可放入 scratch/distroless 的二进制。
ENV CGO_ENABLED=0 GOOS=linux
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -buildvcs=false \
    -ldflags='-s -w -X github.com/liushidai/ocichunk/internal/version.Version=1.0.0' \
    -o /out/ocichunk ./cmd/proxy

# 运行阶段：非 root、只读根文件系统、无 VOLUME 声明。
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

COPY --from=build /out/ocichunk /usr/local/bin/ocichunk

# 与规格 compose 保持一致：固定非 root UID/GID 10001。
# distroless 允许以任意数值 UID 运行（无需 passwd 条目）。
USER 10001:10001

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/ocichunk", "--config", "/etc/ocichunk/config.yaml", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/ocichunk"]
CMD ["--config", "/etc/ocichunk/config.yaml"]
