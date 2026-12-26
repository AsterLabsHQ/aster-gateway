# aster-gateway 开发指引

当前入口是 `kratos/` 下独立运行的 `business-gateway` 和 `openapi-gateway`。保留 [Envoy Gateway 边缘层规划](README.md#scope)。应用网关检查凭据类型，身份、租户、scope 和资源授权由后端校验。

[文件名](README.md#file-naming)尽量短，每份源码的全部测试只放在同目录的一个同名 `_test.go` 文件里，已有就追加，不另加场景名或编号。

## 按任务查阅和验证

动手前打开对应章节，涉及多项就逐项核对。表中列出局部检查，`make` 命令在 `kratos/` 执行。

| 任务 | 动手前读什么 | 如何验证 |
| --- | --- | --- |
| 补测试 | 按上面的命名规则查找已有测试。 | 在被测包目录运行 `go test -mod=readonly .`。 |
| 只改文档 | 读所改小节，区分边缘层规划和[现有入口](kratos/README.md#aster-应用网关)。 | 核对链接、标题锚点和命令，运行 `git diff --check`。 |
| 改入口、依赖或 Wire | 查[本地构建](kratos/README.md#本地构建)和[依赖检查](kratos/tools/archguard/packages_test.go)。两侧各用自己的 Wire 注入器和路由表。[Kratos v2](kratos/go.mod) 与服务端 v3 隔离，不引入服务端或数据库依赖。 | 注入变更运行 `make wire` 并提交生成文件。用 `make check build` 验证两个入口。 |
| 改转发或凭据策略 | 读[执行链第 1、2 步](kratos/README.md#执行链与更新)。保留原始 Host，隔离两侧凭据，开放入口剥离 Cookie，两侧均禁止 Agent 控制操作。写请求不重试。 | 运行 `make test`，核对[隔离测试](kratos/internal/server/gateway_test.go)的允许和拒绝路径。 |
| 改配置或服务发现 | 读[本地构建中的静态与动态配置](kratos/README.md#本地构建)。仅 `internal/infra/discovery` 访问 Nacos。动态模式只订阅 HTTP 实例，不注册自身，不回退到静态地址。 | 运行 `make check`，涉及连接并发时加跑 `make race`。 |
| 改端口、探针、证书、超时或 Helm Chart | 读[部署说明](deploy/helm/README.md)和[进程探针与排空](kratos/README.md#进程探针与排空)。服务账号名固定，后端按它识别调用方。 | 在仓库根目录运行 `bash deploy/helm/check.sh`。 |
| 更新授权投影 | 读[更新步骤 3、4](kratos/README.md#执行链与更新)。仅此任务用[同步脚本](kratos/tools/sync.sh)导入已审查的公开版本，禁止手写路由。 | 复核路由、测试清单、`contracts.version` 和 `contracts.sha256`，确认脚本末尾的 `make check` 通过。 |
