# OCIChunk

OCIChunk 是一个镜像上传代理，适用于这样的场景：推送镜像或构建缓存时，某个 Blob（例如镜像层）
的上传请求超过 Cloudflare 免费版的单请求上限（通常为 100 MB），而客户端无法将请求拆得足够小。

源码仓库：[github.com/liushidai/ocichunk](https://github.com/liushidai/ocichunk)

```text
Gitea Actions → Runner → BuildKit → OCIChunk → (HTTPS 分片) → Cloudflare → Zot
```

## 目录

- [用途与拓扑](#用途与拓扑)
- [快速开始](#快速开始)
- [容器部署](#容器部署)
- [构建缓存对接](#构建缓存对接)
- [配置与认证](#配置与认证)
- [安全边界](#安全边界)
- [运维排查](#运维排查)
- [开发验证](#开发验证)

## 用途与拓扑

让 BuildKit 等客户端先把上传请求发给 OCIChunk。代理在请求经过 Cloudflare 之前，
把大 Blob 拆成多个独立的 OCI `PATCH` 请求，按顺序发往上游 Registry。客户端无需自行分片；
整个 Blob 可以大于 Cloudflare 的限制，但每个上游请求都必须低于实际限额。

- 不是 HTTP `Transfer-Encoding: chunked`；不改变 Blob 内容、压缩格式、Digest 或 Manifest；
- 不导出完整 tar，不部署临时 Registry，不落盘；
- 下载同样经 Cloudflare；外部机器仍用原来的 `registry.example.com/...` 拉取，无需安装代理；
- 单个实例只对接配置文件中的一个 HTTPS 上游，请求参数、Host 与任意 Header 都无法改变目标。

**适用范围与状态**：只支持 Basic 认证（Bearer 明确失败），单 HTTPS origin，会话保存在内存中
（会过期、重启丢失），不支持外部对象存储的跨域 `Location`，不做跨域上传。
本地已用真实 Zot（TLS + Basic）和真实 BuildKit 验证推拉与 Registry 缓存导入导出；
真实 Cloudflare 链路与真实 Gitea Actions 尚未端到端验证，异常恢复路径主要在可注入故障的
模拟上游上验证，**不承诺生产就绪**。

默认参数为 `chunk_bytes = 16 MiB`、`max_request_bytes = 64 MiB`、`max_concurrent = 2`。
实际部署应按所用 CDN 的单请求限额下调（两者都必须低于该限额），不要直接照搬默认值。

## 快速开始

克隆仓库后，在仓库根目录编译并运行（已克隆可跳过前两行）：

```bash
git clone https://github.com/liushidai/ocichunk.git
cd ocichunk
mise install          # 安装锁定版本的 Go
mise run build        # 构建 bin/ocichunk
cp config/config.yaml config/oci-proxy.yaml   # 已被 .gitignore，不提交
"${EDITOR:-vi}" config/oci-proxy.yaml         # 先改 upstream.url；本机调试建议 listen: '127.0.0.1:8080'
./bin/ocichunk --config config/oci-proxy.yaml
```

另一个终端验证（只确认本机进程状态，不代表上游可达）：

```bash
curl -sS -i http://127.0.0.1:8080/healthz
curl -sS -i http://127.0.0.1:8080/readyz
./bin/ocichunk --config config/oci-proxy.yaml --healthcheck   # 与容器 HEALTHCHECK 等价
./bin/ocichunk --version
```

`--healthcheck` 只探测本机 `/readyz`，不发起上游认证请求，scheme 与监听协议一致：
明文用 HTTP；启用 `server.tls` 时用 HTTPS，并以配置的服务端证书为信任锚、按证书 SAN 校验，
不关闭证书校验。因此证书必须包含 SAN（DNS 或 IP），否则健康检查会明确失败。

代理没有 `OCICHUNK_*` 环境变量配置项。服务配置来自 `--config` 指定的 YAML；未知字段会被拒绝，
配置非法直接退出。

## 容器部署

[`compose.yaml`](compose.yaml) 是**合入已有 Runner/BuildKit 项目的部署片段**，不是在
本仓库根目录原样 `docker compose up` 的独立栈。片段中的路径都相对于**部署项目目录**：

- `build.context: ./ocichunk` → 代理源码需放在 `<部署项目>/ocichunk/`；
- 配置挂载 `./config/oci-proxy.yaml` → 需放在 `<部署项目>/config/oci-proxy.yaml`；
- 服务加入现有的 `builder` 网络，不声明 `ports`。

在部署项目根目录执行（若源码已在 `./ocichunk/`，跳过克隆）：

```bash
git clone https://github.com/liushidai/ocichunk.git ./ocichunk
mkdir -p config
cp -n ./ocichunk/config/config.yaml ./config/oci-proxy.yaml
"${EDITOR:-vi}" ./config/oci-proxy.yaml                # 至少修改 upstream.url
# 将 ./ocichunk/compose.yaml 中的 services.ocichunk 合并到部署项目的 Compose 文件

docker compose up -d --build ocichunk
docker compose logs --tail=100 ocichunk

# 容器内自检，与 compose healthcheck 等价（distroless 无 shell，直接执行二进制）
docker compose exec ocichunk /usr/local/bin/ocichunk \
  --config /etc/ocichunk/config.yaml --healthcheck
docker inspect --format '{{.State.Health.Status}}' "$(docker compose ps -q ocichunk)"
```

若部署项目已声明 `builder` 网络，只保留片段里的 service，删除片段末尾重复的 `networks:`
定义。也可以单独构建镜像：`docker build -t ocichunk:1.0.0 ./ocichunk`。

镜像基础层固定到 digest（见 [`Dockerfile`](Dockerfile)），运行阶段为 distroless `nonroot`，
固定 UID/GID `10001`，只读根文件系统。代理在 Compose 内网使用明文 HTTP，**仅限单主机受信
网络**；跨主机访问必须启用 `server.tls` 并让客户端信任该证书，同时把证书只读挂载进容器。

容器本身的安全约束（`read_only`、`cap_drop: [ALL]`、`no-new-privileges`、非 root、
不映射端口、不挂 Docker Socket、无数据卷）已写入 [`compose.yaml`](compose.yaml)。

## 构建缓存对接

代理使用独立内部地址作为 Registry authority，不修改 DNS/TLS，上游路径原样映射。在
BuildKit 配置中追加（保留原有 GC 与 worker 设置；服务名/端口按实际部署替换）：

```toml
[registry."ocichunk:8080"]
  http = true
```

`http = true` 只允许在单主机受信 Compose 网络内使用；代理到 Zot 仍是 HTTPS。跨主机部署应
为代理启用 `server.tls`，删除 `http = true`，使用客户端可访问的代理域名和端口，并在
BuildKit 侧信任签发代理证书的 CA；证书的 SAN 须匹配访问地址。
`buildctl` 仍通过原 Unix socket 连接。

凭证按**代理的 host:port**注册，而不是上游域名：

- 透传模式：账号就是 Zot 账号（Gitea Secrets 注入），代理把凭证转发给上游；
- 托管模式：账号是代理自己的本地账号，上游凭证由代理独立注入。

例如，在运行 `buildctl` 的环境中通过 CI Secrets 注入 `REGISTRY_USER` 和 `REGISTRY_PASSWORD`，
然后执行（Base64 不加密，不要打印或提交生成的配置）：

```bash
(
  set +x
  set -eu
  umask 077
  : "${REGISTRY_USER:?请先设置仓库账号}" "${REGISTRY_PASSWORD:?请先设置仓库密码}"
  cfgdir=$(mktemp -d)
  trap 'rm -f -- "$cfgdir/config.json"; rmdir -- "$cfgdir"' EXIT
  printf '{"auths":{"ocichunk:8080":{"auth":"%s"}}}\n' \
    "$(printf '%s:%s' "$REGISTRY_USER" "$REGISTRY_PASSWORD" | base64 | tr -d '\n')" > "$cfgdir/config.json"

  DOCKER_CONFIG="$cfgdir" buildctl --addr unix:///run/buildkit/buildkitd.sock build \
    --frontend dockerfile.v0 \
    --local context=. --local dockerfile=. \
    --output type=image,name=ocichunk:8080/backend:latest,push=true \
    --import-cache type=registry,ref=ocichunk:8080/cache/backend:main \
    --export-cache type=registry,ref=ocichunk:8080/cache/backend:main,mode=max,oci-mediatypes=true,image-manifest=true
)
```

`buildctl` 通过 `DOCKER_CONFIG` 环境变量定位凭证目录（默认 `~/.docker`）；CI 中从
secrets 注入账号密码到上述脚本，关闭 `set -x`、避免把 `config.json` 或 `auth` 输出到日志，
用完即删。不要将凭证文件提交到 Git。

多节点共享缓存时，不同并发写入者应使用独立 cache tag 或串行发布，避免互相覆盖。

## 配置与认证

完整字段、默认值与注释见 [`config/config.yaml`](config/config.yaml)，此处只列部署相关的行为。
所有字节数为整数，时间为 Go duration（如 `1s`、`30m`）。

**认证组合只有两种合法形式**，其余在启动时直接拒绝：

| `server.auth.mode` | `upstream.auth.mode` | 说明 |
|---|---|---|
| `none` | `passthrough` | 默认。客户端凭证原样透传给上游 |
| `basic` | `basic` | 代理本地认证 + 独立托管上游凭证 |

- 透传：Runner 的临时 `DOCKER_CONFIG` 按代理 host:port 配置 Zot 凭证；代理把请求中的
  `Authorization` 用于该请求派生的上游调用，不保存密码、不写日志。
- 托管：代理先验证本地凭证，移除客户端 `Authorization`，再注入独立的上游凭证。
- 本地 Basic + 上游透传会被拒绝（本地凭证不能发给上游）；`none` + 托管也会被拒绝
  （否则任何能访问代理的人都能使用托管凭证）。

托管模式下，在 `server.auth` 和 `upstream.auth` 中分别填写 `username_file` 和 `password_file`，
指向各自的容器内文件。凭证文件用只读 bind mount，建议权限 `0600`，并确保容器 UID `10001`
可读（见 Compose 片段里的挂载示例）。代理会拒绝组内或其他用户可访问的凭证文件。

**容量与内存**：

- `max_request_bytes` 同时约束分片和 Manifest 等普通转发请求体，超出返回 413；
  它必须 ≥ `chunk_bytes`，且两者都应低于 CDN 的单请求限额；
- 内存不只是 `max_concurrent × chunk_bytes`：还包括未知长度请求体的有界缓冲（最多约一份
  `max_request_bytes`），以及上游公布 `OCI-Chunk-Min-Length` 时每个会话最多
  `min-length − 1` 的暂存尾部。按上限估算并保留余量，不要当作精确测量值或绝对承诺；
- `request_timeout` 只约束单个上游请求（到收到响应头为止），不是整次上传总时长；
  Blob 下载的响应体流式转发不受它限制；
- 会话数受 `max_sessions` 限制，空闲会话按 `session_idle_timeout` 回收；会话只在内存中，
  重启即丢失。

## 安全边界

- 上游必须是 HTTPS origin（不能含用户信息、query、fragment 或路径），严格校验证书，
  **不提供跳过验证的开关**；
- 不自动跟随重定向；上游 `Location` 与 tags/list 分页 `Link` 只接受同一受信 origin，
  外域立即拒绝；可转发的同源地址改写为代理相对路径；
- 路径按 OCI 规范严格解析，拒绝路径穿越、大写仓库名与任意代理目标；未分类写请求默认拒绝；
- 会话绑定仓库与认证主体（透传模式用 `Authorization` 的 SHA256 作为主体），
  不允许跨用户接管；归属不符返回 404 且不影响原会话；
- 不在会话中保存明文凭证；不要在调试日志里输出凭证或带签名参数的上传 URL；
- 不映射公网端口、不挂载 Docker Socket、不使用特权容器、根文件系统只读；
- 遇到不支持的协议（如 Bearer challenge、外域 `Location`、超过代理上限的上游最小分片）
  时明确失败，绝不静默降级为未分片的大请求。

## 运维排查

`/healthz` 与 `/readyz` 以及 `--healthcheck` **只检查本机进程**，不验证上游认证、
也不代表 Zot 或 Cloudflare 可达；返回 200 只说明代理自身就绪。

- `GET /v2/` 匿名返回 `401` 并带 `WWW-Authenticate: Basic ...` 是受 Basic 保护上游的正常
  行为，不是代理故障；带上正确凭证再试。
- `413`：普通转发请求体超过代理上限，或 CDN／上游拒绝了请求。核对代理配置和实际单请求限额，
  不要用同样大小盲目重试。
- `401`：检查凭证是否缺失、错误或未按代理地址配置；`403`：检查仓库权限。
- `502` / `504`：上游不可达、TLS/证书问题、`request_timeout` 超时或上游返回外域
  `Location`。检查 `upstream.url`、网络出站、证书与超时配置。
- `503 TOO_BUSY`：本地上传会话名额已满，没有可淘汰的空闲会话。等待会话结束，或按内存预算调整 `max_sessions`。
- 重启后内存会话丢失，客户端需要重新上传；已完成的 Blob 可通过 `HEAD` 去重。
- 日志：`docker compose logs -f ocichunk`；compose 已配置 json-file 轮转（10m × 3）。

回滚：停止代理容器，恢复之前的 BuildKit 配置与工作流。旧链路仍受实际的 Cloudflare 上传限额约束；
回滚无需清理镜像或 Zot 数据。

## 开发验证

```bash
mise install
mise run build     # go build，输出 bin/ocichunk
mise run check     # 提交前检查：gofmt + go vet + go test ./...
mise run race      # go test -race ./...
mise run vet       # 仅静态检查
```

模糊测试必须进入单个包执行，不能写成 `go test ./... -fuzz=...`：

```bash
mise exec -- go test ./internal/digest -run '^$' -fuzz=FuzzParseDigest -fuzztime=10s
mise exec -- go test ./internal/proxy -run '^$' -fuzz=FuzzParseRoute -fuzztime=10s
```

测试分两层：`internal/*` 与 `cmd/proxy` 的单元测试覆盖解析、路由、认证、配置与两种部署的
健康检查；`tests/integration` 用可注入故障的模拟 Registry 覆盖分片上传、断连、416、
响应丢失、`Location` 外域与轮换、认证组合和资源上限。真实环境验证只在本地
Zot + BuildKit 上做过，未覆盖真实 Cloudflare 与 Gitea Actions 工作流（见“用途与拓扑”）。
