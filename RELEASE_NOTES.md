# AI Gateway v1.8.3

发布日期：2026-12-31

这是 AI Gateway v1.8.3 的首个公开纯净源码版本。后端按照 v1.8.3 的路由、数据库结构、协议行为和管理端契约完整重建，并保留应用原有的编译前端。

## 亮点

- 完整控制面：用户、用户组、Token Plan、API Key、Access Token、上游账号、Key、模型、模型组、智能路由、内容合规、内容脱敏、调用日志、用量统计、任务和系统设置。
- 真实数据面：OpenAI Chat、Responses、Anthropic Messages、Gemini、Embeddings、Rerank、Images、Speech、Transcriptions、Realtime、SSE 与协议转换。
- 企业能力：LDAP、OIDC PKCE、CAS、钉钉、飞书、企业微信、MFA/TOTP、Elasticsearch 主体审计。
- 智能路由：真实 Embedding 向量任务与 Cosine 分类、Top-K 决策因子、模型组选择、决策日志和统计。
- 内容治理：关键词与语义合规、模型审核、内置和自定义脱敏规则、流式/非流式回复还原。
- 双数据库：SQLite 开箱即用，PostgreSQL 使用同一套表结构与迁移。
- 全新品牌资源、重新设计的 README，以及由本地演示环境生成的四张界面截图。

## 下载

| 产物 | 平台 |
|---|---|
| `ai-gateway-linux-amd64` | Linux x86-64，CGO/glibc |
| `ai-gateway-linux-amd64.sha256` | amd64 二进制校验值 |

GitHub 同时提供 `v1.8.3` 标签对应的自动源码压缩包。

## 启动

```yaml
server:
  listen_address: "0.0.0.0"
  http_port: 8081
database:
  driver: sqlite
  sqlite_path: "/opt/ai-gateway/data/db/ai-gateway.db"
security:
  credential_key_path: "/opt/ai-gateway/data/security/credential.key"
```

```bash
AI_GATEWAY_INITIAL_ADMIN_USERNAME=admin \
AI_GATEWAY_INITIAL_ADMIN_PASSWORD='change-me-now' \
  ./ai-gateway-linux-amd64 -config ./config.yaml
```

## 验证

- `go test ./...`
- `go test -race ./...`
- `go vet ./...`
- SQLite 与 PostgreSQL 17 空库迁移和实际网关转发
- OIDC PKCE/JWKS 与 LDAP 真实登录
- Elasticsearch 请求/响应主体审计
- Linux amd64 产物的版本、根页面、静态资源和健康检查

## 兼容性说明

本版本是行为级重建，不保证与原始实现的所有未公开边界逐字节一致。前端使用 v1.8.3 应用自带的编译产物；许可证采用本工程支持的 Ed25519 信任根。
