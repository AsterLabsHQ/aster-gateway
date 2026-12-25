# Aster 应用网关

两个独立进程通过 HTTP 访问身份、项目、工作项、计划和洞察服务。上层 [Envoy Gateway 规划](../README.md)保留边缘 TLS、限流及未来内部令牌职责。当前只在入口检查凭据类型和隔离 Cookie。身份校验、租户、scope、撤销、业务授权及审计仍由后端执行。请保留客户端 Host，不要在边缘叠加内部令牌或绕过应用路由。

| 命令 | 监听环境变量 | 默认值 | 入口 |
|---|---|---|---|
| [business-gateway](cmd/business-gateway) | ONES_BUSINESS_GATEWAY_ADDR，回退到 ONES_HTTP_ADDR | 127.0.0.1:8080 | 489 项，含账号和成员会话 |
| [openapi-gateway](cmd/openapi-gateway) | ONES_OPENAPI_GATEWAY_ADDR | 127.0.0.1:8081 | 109 项，含 OAuth，清除 Cookie |

两侧共享 108 项，12 个 Agent 专用操作不可达。两个进程可分别运行，接受空参数或 serve。GET /healthz 转发到身份服务，只有上游可用才会健康。两个监听不要向同一主机的同一端口绑定。

## 本地构建

在本目录使用 Go 1.26.12 和 GNU Make。无需服务源码、数据库、私有 Go 模块或 go.work。

```sh
make wire check build
make race
bin/business-gateway
# 另一个终端
bin/openapi-gateway serve
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8081/healthz
```

默认 static 模式连接回环地址的 8101 至 8105 端口。按顺序使用 ONES_IDENTITY_URL、ONES_PROJECT_URL、ONES_WORKITEM_URL、ONES_PLANNING_URL 和 ONES_INSIGHTS_URL 覆盖。目标只允许 HTTP(S) 源站，禁止凭据、额外路径、查询和片段。跨机器传输时使用受保护的网络及 TLS。

动态模式设置 ONES_DISCOVERY_MODE=dynamic、ONES_DISCOVERY_ADDR（主机和端口）、ONES_DISCOVERY_NAMESPACE（非 public）、ONES_DISCOVERY_USERNAME 和 ONES_DISCOVERY_PASSWORD。通过运行环境注入机密。ONES_DISCOVERY_GROUP 默认 ASTER，ONES_DISCOVERY_CLUSTER 默认 DEFAULT。动态模式完全忽略静态 URL。仅 [infra/discovery](internal/infra/discovery) 访问 Nacos，网关只读 HTTP 订阅，不注册自身。四个资源域按需调用身份 mTLS RPC，网关无需身份 RPC 证书。

k8s 模式设置 ONES_DISCOVERY_MODE=k8s，并为五个后端逐一显式设置 ONES_<角色>_URL，指向固定的 HTTPS Service 地址，例如 https://identity.aster.svc.cluster.local:8443。缺少任一地址或不是 https 时拒绝启动，不回落到回环地址。网关只校验格式和协议，地址指向集群内 Service DNS 由部署配置保证。ONES_PLAIN_HTTP 只放宽回环监听，不影响上游必须使用 https。网关不订阅 EndpointSlice，不需要相关 RBAC，后端实例的选择交给 Service。出站 mTLS 和私有信任根在 B3-3b 交付，在此之前 k8s 模式仅用于验证发现和配置。

- ONES_PRIMARY_DOMAIN 和 ONES_TENANT_ADDRESS_MODE 与后端一致。仅回环明文调试允许 ONES_PLAIN_HTTP=1。生产入口保留原始 Host，ONES_GATEWAY_TRUSTED_PROXY_CIDRS 仅包含确实会覆盖转发头的 TLS 终止节点。后端以 ONES_AUTH_TRUSTED_PROXY_CIDRS 信任实际网关地址。
- ONES_GATEWAY_TIMEOUT 默认是 ONES_HTTP_TIMEOUT（默认 10s）加 5s。发现为空或上游断连返回 502，超时返回 504。写入仅投递一次。原有 ONES_OTEL_* 配置仍生效。
- 在本目录执行下列命令构建镜像。通过独立环境文件提供监听地址、可达的上游及发现配置。显式发布需要的监听端口，探针使用同端口的 /healthz。

```sh
docker build --build-arg ASTER_COMMAND=business-gateway -t aster-business:local .
docker build --build-arg ASTER_COMMAND=openapi-gateway -t aster-openapi:local .
```

## 执行链与更新

[实现](internal/server/gateway/gateway.go)使用 [go-kratos/gateway](https://github.com/go-kratos/gateway/tree/a553bef5c1a8cc03ae3d114e5e578c51b8ac06a0)，依赖 Kratos v2.9.1。服务端 v3 属于独立模块与进程。两个版本同时加载会重复注册错误描述符。

1. 每个 Wire 注入器选择自己的生成目录。NewHTTPServer 初始化 proxy.New，并通过 Update 安装精确方法、模板、策略和超时。外层路由限制原始路径、覆盖阴影规则，拦住隐式 OPTIONS、metrics 和调试入口。
2. gatewayHandler 交给 Proxy.ServeHTTP。官方 mux 再匹配，policyMiddleware 交叉核对端点并区分凭据。client.Factory 返回的 upstreamClient.RoundTrip 从静态目标或动态池选择一次。官方流式转发不缓冲整个请求，也不配置重试。响应复制结束后才释放实例。
3. [版本](contracts.version)与[摘要](contracts.sha256)固定公开授权投影和独立测试清单。每次启动使用二进制自带目录。更新时在本目录运行 `tools/sync.sh /path/to/reviewed-server <完整公开提交> <获批契约提交>`。本地临时导出该提交，核对服务权限和路由，再只写入公开路径、归属、凭据类别和测试清单。核对契约提交与服务版本绑定，逐项审查允许和拒绝范围，再提交差异。
4. 服务端消费经验证的公开提交归档，回滚时把服务端的版本和摘要一并还原。保持已引用的提交可从远端访问。不得上传私有源码、凭据或开发环境文件。
