# 用 Helm 部署两个网关

[aster-gateway Chart](aster-gateway) 部署 `business-gateway` 和 `openapi-gateway`，以 [`k8s` 模式和出站 mTLS](../../kratos/README.md#k8s-出站-mtls) 连接后端。Envoy 边缘层不在其中。清单已离线校验，尚未在真实集群安装。

## 前提

- 先在同一命名空间装好 aster-server 的 Chart。后端只认本命名空间内的这两个服务账号，所以名称固定，一个命名空间只装一份。
- `primaryDomain`、`tenantAddressMode`、`tls.issuerRef`、`tls.trustDomain` 和 `tls.caBundle` 与后端一致。
- [CI](../../.github/workflows/ci.yml) 在 `master` 和版本标签通过检查后发布 `aster-business` 和 `aster-openapi` 两个镜像。用 `image.tag` 固定版本，例如 `sha-<7 位提交号>`，私有仓库另设 `image.pullSecrets`。

## 安装

```yaml
# values.yaml
primaryDomain: aster.example.com
trustedProxyCidrs: [10.42.0.0/16] # 终止 TLS 的代理所在网段
tls:
  issuerRef: {name: aster-internal}
```

```bash
helm upgrade --install aster-gateway deploy/helm/aster-gateway --namespace aster -f values.yaml
```

- **入口**：每个网关有一个 80 端口的 HTTP Service。前面须有终止 TLS 的代理，它要保留原始 Host 并覆盖转发头。单租户模式下两个网关用同一个域名，只能按地址或端口区分，所以 Chart 不带 Ingress。
- **代理网段**：`trustedProxyCidrs` 只填确实会覆盖转发头的代理。后端 Chart 里的同名设置则填网关所在网段。
- **超时**：`timeoutSeconds` 比后端的 `httpTimeoutSeconds` 多 5 秒。终止宽限按[排空公式](../../kratos/README.md#进程探针与排空)算出，不要用 `env` 另设 `ONES_GATEWAY_TIMEOUT` 或 `ONES_DRAIN_WAIT`。
- **换根**：先把新旧两个根都放进 `tls.caBundle.configMap`，步骤见 [k8s 出站 mTLS](../../kratos/README.md#k8s-出站-mtls)。

## 检查

安装 Helm 3、yq 4 和 jq 后执行 `bash deploy/helm/check.sh`。它离线渲染两套[示例配置](aster-gateway/ci)，核对端口、上游地址、证书身份、终止宽限和安全设置。
