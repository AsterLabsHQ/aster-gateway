# Aster 应用网关

两个独立进程通过 HTTP 访问身份、项目、工作项、计划和洞察服务。上层 [Envoy Gateway 规划](../README.md)保留边缘 TLS、限流及未来内部令牌职责。当前只在入口检查凭据类型和隔离 Cookie。身份校验、租户、scope、撤销、业务授权及审计仍由后端执行。请保留客户端 Host，不要在边缘叠加内部令牌或绕过应用路由。

| 命令 | 监听环境变量 | 默认值 | 入口 |
|---|---|---|---|
| [business-gateway](cmd/business-gateway) | ONES_BUSINESS_GATEWAY_ADDR，回退到 ONES_HTTP_ADDR | 127.0.0.1:8080 | 429 项，含账号和成员会话 |
| [openapi-gateway](cmd/openapi-gateway) | ONES_OPENAPI_GATEWAY_ADDR | 127.0.0.1:8081 | 109 项，含 OAuth，清除 Cookie |

两侧共享 108 项，12 个 Agent 专用操作不可达。两个进程都接受空参数或 `serve`。业务端口的 `GET /healthz` 始终转发到身份服务，只有上游可用才会健康。

## 进程探针与排空

管理端由进程独立托管，先于配置加载、Wire 和 Kratos App 启动。每个 Pod 内默认监听 `ONES_ADMIN_ADDR=127.0.0.1:18080`，只接受回环 IP 和非零端口，例如 `[::1]:18080`。不为它发布 Service。同机运行两个网关时要分配不同的管理端口，探针和 preStop 沿用目标进程的管理环境变量。

遥测初始化和 Wire 构造共用 30 秒启动预算。超时或收到终止信号后，进程最多再等 1 秒让 Wire 构造或回滚结束，随后进入清理流程。启动超时以非零状态退出。

| 二进制参数 | 回环 HTTP 请求 | 成功条件 |
|---|---|---|
| `probe startup` | GET /healthz/startup | Kratos 已执行 AfterStart |
| `probe live` | GET /healthz/live | 管理端正在运行，初始化及排空期间保持成功 |
| `probe ready` | GET /healthz/ready | 已启动、未排空，且 k8s 模式下出站身份有效 |
| `drain` | POST /drain | 已撤就绪并等完摘流传播窗口 |

在 Kubernetes 中使用上述 exec 探针和 preStop 命令。命令仅访问回环管理端，无需业务配置，HTTP 200 退出 0，其他状态、请求失败或参数错误退出 1。未满足条件的探针返回 503。探针请求超时 3 秒，排空请求另加 `ONES_DRAIN_WAIT`。

`drain` 立即撤掉就绪，等待 `ONES_DRAIN_WAIT`（默认 10s，可设为 0s），期间继续处理请求。重复调用与 SIGTERM 共用同一个等待窗口。SIGTERM 即使没有 preStop 也会先摘流，再调用 App.Stop。App.Run 返回后依次关闭管理端、执行 Wire 清理、刷新遥测。业务排空超时会以失败退出，跳过可能影响在途请求的 Wire 清理。

按下式预留 Pod 的终止宽限并向上取整到秒。请求超时取最终的 `ONES_GATEWAY_TIMEOUT`，HTTP 停机使用 Kratos StopTimeout，无 20 秒上限。

```text
StopTimeout = max(15s, 请求超时 + 5s)
terminationGracePeriodSeconds >= 摘流等待 + StopTimeout + 管理端 3s + Wire 4s + 遥测 5s + 安全余量 3s
```

默认预算为 10 + 20 + 15 = 45 秒，常规部署建议留 60 秒。请求超时若设为 40 秒，默认摘流下至少留 70 秒。

## 本地构建

在本目录使用 Go 1.26.12 和 GNU Make。无需服务源码、数据库、私有 Go 模块或 go.work。

```sh
make wire check build
make race
bin/business-gateway
# 另一个终端
ONES_ADMIN_ADDR=127.0.0.1:18081 bin/openapi-gateway serve
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8081/healthz
```

默认 static 模式连接回环地址的 8101 至 8105 端口。按顺序使用 ONES_IDENTITY_URL、ONES_PROJECT_URL、ONES_WORKITEM_URL、ONES_PLANNING_URL 和 ONES_INSIGHTS_URL 覆盖。目标只允许 HTTP(S) 源站，禁止凭据、额外路径、查询和片段。跨机器传输时使用受保护的网络及 TLS。

动态模式设置 ONES_DISCOVERY_MODE=dynamic、ONES_DISCOVERY_ADDR（主机和端口）、ONES_DISCOVERY_NAMESPACE（非 public）、ONES_DISCOVERY_USERNAME 和 ONES_DISCOVERY_PASSWORD。通过运行环境注入机密。ONES_DISCOVERY_GROUP 默认 ASTER，ONES_DISCOVERY_CLUSTER 默认 DEFAULT。动态模式完全忽略静态 URL。仅 [infra/discovery](internal/infra/discovery) 访问 Nacos，网关只读 HTTP 订阅，不注册自身。四个资源域按需调用身份 mTLS RPC，网关无需身份 RPC 证书。

k8s 模式设置 `ONES_DISCOVERY_MODE=k8s`，并为五个后端逐一显式设置 `ONES_<角色>_URL`，指向固定的 HTTPS Service 地址，例如 `https://identity.aster.svc.cluster.local:8443`。缺少任一地址或协议非 https 时拒绝启动。部署配置负责指定集群内 Service DNS。ONES_PLAIN_HTTP 只放宽回环监听。网关不订阅 EndpointSlice，不需要相关 RBAC，后端实例的选择交给 Service。

- ONES_PRIMARY_DOMAIN 和 ONES_TENANT_ADDRESS_MODE 与后端一致。仅回环明文调试允许 ONES_PLAIN_HTTP=1。生产入口保留原始 Host，ONES_GATEWAY_TRUSTED_PROXY_CIDRS 仅包含确实会覆盖转发头的 TLS 终止节点。后端以 ONES_AUTH_TRUSTED_PROXY_CIDRS 信任实际网关地址。
- ONES_GATEWAY_TIMEOUT 默认是 ONES_HTTP_TIMEOUT（默认 10s）加 5s。发现为空或上游断连返回 502，超时返回 504。写入仅投递一次。原有 ONES_OTEL_* 配置仍生效。
- 在本目录执行下列命令构建镜像。通过独立环境文件提供监听地址、可达的上游及发现配置。仅发布业务监听端口。

```sh
docker build --build-arg ASTER_COMMAND=business-gateway -t aster-business:local .
docker build --build-arg ASTER_COMMAND=openapi-gateway -t aster-openapi:local .
```

## k8s 出站 mTLS

两个网关各自只读挂载独立的客户端证书与私钥。以下三项是 PEM 文件路径，k8s 缺任一项或首次加载失败即拒启。static、dynamic 忽略三项。

| 环境变量 | 文件要求 |
|---|---|
| `ONES_UPSTREAM_CA` | 信任根包，每张证书都必须是 CA |
| `ONES_UPSTREAM_CERT` | 叶证在前，随后为中间证书。叶证在有效期内，能通过该根包验链，显式包含 clientAuth，且只有一个 URI SAN，格式为 `spiffe://<trust-domain>/ns/<ns>/sa/<sa>` |
| `ONES_UPSTREAM_KEY` | 与叶证匹配的私钥 |

上游使用 TLS 1.3 或更高版本，按 Service URL 的主机名验服务端证书，保留原请求 Host，不启用会话缓存。读请求可用 HTTP/2。写请求只用 HTTP/1.1，ALPN 仅提供 `http/1.1`，每次新建连接，断连不重放。

每 30 秒按文件内容哈希检查变化。校验通过后一次切换所有后端的读写 Transport，并记录身份到期时间、URI SAN 和根指纹（证书 DER 的 SHA-256 小写十六进制）。每条已验证的证书链以链中最早的 `NotAfter` 为限，身份有效期取这些期限中最晚的一个。就绪检查、到期定时器、日志和余期指标使用同一期限。

重载失败时仅告警原因类别，继续使用仍有效的旧身份。身份失效且没有有效新证时，网关撤就绪、关连接，新请求返回 502 `upstream_unavailable`。若系统时钟回拨导致身份暂时失效，时钟恢复后即使文件内容未变，下一次轮询也会重新校验并启用有效身份。

每代 Transport 还会在约 20 分钟（±10% 抖动）后轮换。切换后新请求使用新连接池，旧池立即关闭空闲连接，等在途响应及流结束后回收，最多等请求超时加 5 秒。

`local_root` 和 `peer_root` 取有效期最长的已验证链的根；有效期相同时，取到期更晚的根。

换根时先下发双根、核对两侧指纹，再切换签发方并重签叶证。至少观察 22 分钟加排空宽限，检查两侧所有 `local_root` 或 `peer_root` 为旧根指纹的序列。确认 `ones.tls.connections.active` 归零、`ones.tls.handshakes` 不再增长，且回退不依赖旧根后，才能撤掉旧根。

| OTel 指标 | 含义与属性 |
|---|---|
| `ones.tls.certificate.expires_in` | 出站身份按已验证证书链计算的剩余秒数 |
| `ones.tls.roots.loaded` | 每个 `root_fingerprint` 的值为 1 |
| `ones.tls.reloads` | `outcome=ok/failed`，成功时 `reason` 为空，失败为 read、parse、mismatch、expired、usage、chain、san |
| `ones.tls.connections.active` | 活跃连接数，按 `direction=client`、`transport=https`、`local_root`、`peer_root` 统计 |
| `ones.tls.handshakes` | 成功握手累计次数，属性与活跃连接数相同，包含两次采集之间已关闭的短连接 |
| `ones.tls.transport.rotations` | 每次整体切换计一次，`reason=age/reload` |

## 执行链与更新

[实现](internal/server/gateway/gateway.go)使用 [go-kratos/gateway](https://github.com/go-kratos/gateway/tree/a553bef5c1a8cc03ae3d114e5e578c51b8ac06a0)，依赖 Kratos v2.9.1。服务端 v3 属于独立模块与进程。两个版本同时加载会重复注册错误描述符。

1. 每个 Wire 注入器选择自己的生成目录。NewHTTPServer 初始化 proxy.New，并通过 Update 安装精确方法、模板、策略和超时。外层路由限制原始路径、覆盖阴影规则，拦住隐式 OPTIONS、metrics 和调试入口。
2. gatewayHandler 交给 Proxy.ServeHTTP。官方 mux 再匹配，policyMiddleware 交叉核对端点并区分凭据。client.Factory 返回的 upstreamClient.RoundTrip 从静态目标或动态池选择一次。官方流式转发不缓冲整个请求，也不配置重试。响应复制结束后才释放实例。
3. [版本](contracts.version)与[摘要](contracts.sha256)固定公开授权投影和独立测试清单。每次启动使用二进制自带目录。更新时在本目录运行 `tools/sync.sh /path/to/reviewed-server <完整公开提交> <获批契约提交>`。本地临时导出该提交，核对服务权限和路由，再只写入公开路径、归属、凭据类别和测试清单。核对契约提交与服务版本绑定，逐项审查允许和拒绝范围，再提交差异。
4. 服务端消费经验证的公开提交归档，回滚时把服务端的版本和摘要一并还原。保持已引用的提交可从远端访问。不得上传私有源码、凭据或开发环境文件。
