# 构建阶段：锁定 Go 版本；在构建平台原生交叉编译目标平台，无需 QEMU。
# 需要 BuildKit（docker/buildx）：--platform=$BUILDPLATFORM 依赖其平台变量。
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine3.24@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build

# 目标平台由 buildx 注入；默认值让单平台构建也能直接复用本文件。
ARG TARGETOS=linux
ARG TARGETARCH

# 版本信息由 CI 通过 build args 注入；手工构建保持默认值 1.0.0 / unknown。
ARG VERSION=1.0.0
ARG COMMIT=unknown

WORKDIR /src

# 允许在受限网络中替换模块代理（默认官方代理）。
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY=${GOPROXY}

# 禁止 go 自动下载/切换工具链，版本必须与镜像一致。
ENV GOTOOLCHAIN=local

# 先复制依赖清单与工具版本声明以复用构建缓存。
COPY go.mod go.sum mise.toml ./

# 只从 mise.toml 最上方的 [tools] 段提取 go 版本，与镜像内 Go 比对；缺失或不符立即失败。
RUN set -eu; \
    want="$(awk '/^\[/ { in_tools = ($0 == "[tools]"); next } \
        in_tools && /^go[ \t]*=/ { line = $0; \
            sub(/^go[ \t]*=[ \t]*"/, "", line); sub(/".*$/, "", line); print line; exit }' mise.toml)"; \
    have="$(go env GOVERSION)"; have="${have#go}"; \
    if [ -z "${want}" ]; then \
        echo "无法从 mise.toml 的 [tools] 段读取 go 版本" >&2; exit 1; \
    fi; \
    if [ "${want}" != "${have}" ]; then \
        echo "Go 版本不一致：mise.toml 要求 ${want}，镜像内为 ${have}；请同步 mise.toml 与基础镜像" >&2; exit 1; \
    fi; \
    echo "Go 版本校验通过：${have}"

RUN --mount=type=cache,id=gomod,target=/go/pkg/mod \
    go mod download

COPY . .

# CGO 关闭以获得完全静态、可放入 scratch/distroless 的二进制。
ENV CGO_ENABLED=0

# 模块缓存与平台无关；Go 构建缓存按内容键控（键中含 GOOS/GOARCH），
# 因此在多平台构建间共享同一个缓存挂载是安全的。
# ldflags 用单引号包裹取值，避免版本串中的空格被再次拆分。
RUN --mount=type=cache,id=gomod,target=/go/pkg/mod \
    --mount=type=cache,id=gobuild,target=/root/.cache/go-build \
    GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -buildvcs=false \
    -ldflags="-s -w -X 'github.com/liushidai/ocichunk/internal/version.Version=${VERSION}' -X 'github.com/liushidai/ocichunk/internal/version.Commit=${COMMIT}'" \
    -o /out/ocichunk ./cmd/proxy

# 运行阶段：非 root、只读根文件系统、无 VOLUME 声明。
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

# 运行阶段重新声明参数，用于写入 OCI 标注（与镜像内二进制版本一致）。
ARG VERSION=1.0.0
ARG COMMIT=unknown

# source 让 GHCR 将包关联到仓库；version/revision 与 --version 输出一致。
LABEL org.opencontainers.image.source="https://github.com/liushidai/ocichunk" \
    org.opencontainers.image.version="${VERSION}" \
    org.opencontainers.image.revision="${COMMIT}"

COPY --from=build /out/ocichunk /usr/local/bin/ocichunk

# 与规格 compose 保持一致：固定非 root UID/GID 10001。
# distroless 允许以任意数值 UID 运行（无需 passwd 条目）。
USER 10001:10001

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/ocichunk", "--config", "/etc/ocichunk/config.yaml", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/ocichunk"]
CMD ["--config", "/etc/ocichunk/config.yaml"]
