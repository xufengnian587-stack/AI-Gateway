<p align="center">
  <img src="internal/webui/dist/assets/ai-gateway-logo.svg" width="360" alt="AI Gateway">
</p>

<p align="center">
  <strong>面向生产环境的 AI API 网关：统一上游、认证、路由、合规、脱敏与可观测性。</strong>
</p>

<p align="center">
  <a href="https://github.com/xufengnian587-stack/AI-Gateway/releases/tag/v1.8.3">
    <img src="https://img.shields.io/badge/version-v1.8.3-2563eb" alt="Version">
  </a>
  <a href="go.mod">
    <img src="https://img.shields.io/badge/Go-1.26-00add8?logo=go&logoColor=white" alt="Go">
  </a>
  <img src="https://img.shields.io/badge/database-SQLite%20%7C%20PostgreSQL-0f766e" alt="SQLite and PostgreSQL">
  <img src="https://img.shields.io/badge/platform-Linux%20amd64-111827" alt="Linux amd64">
</p>

AI Gateway 是一个可自托管的 AI 模型网关。它把不同供应商的协议、凭据、模型路由和健康状态统一到一个控制面中，并为客户端提供 OpenAI、Anthropic、Gemini、Embedding、Rerank、图像、语音及 Realtime 等兼容入口。

本仓库是 v1.8.3 的完整行为级重建源码：使用 Go 重新实现后端，直接内嵌应用自带的编译前端与 OpenAPI 文档，可从干净环境完成构建、数据库迁移、启动、管理配置和真实数据面转发。

## 界面预览

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dashboard.png" width="100%" alt="运行概览">
      <br><sub><b>运行概览</b>：请求量、Token、活跃用户、成功率与趋势</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/upstream-accounts.png" width="100%" alt="上游账号池">
      <br><sub><b>上游账号池</b>：多供应商、Key/模型健康、优先级与冷却状态</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/usage-statistics.png" width="100%" alt="用量统计">
      <br><sub><b>用量统计</b>：按用户、供应商、模型组和请求模型多维聚合</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/smart-routing.png" width="100%" alt="智能路由">
      <br><sub><b>智能路由</b>：Embedding 分类、模型组选择、置信度与决策分布</sub>
    </td>
  </tr>
</table>

## 核心能力

- **多上游与模型池**：供应商、协议、账号、Key、模型和模型组完整管理，支持优先级、并发上限、冷却、健康探测与自动候选重试。
- **统一数据面**：Chat Completions、Responses、Anthropic Messages、Gemini、Embeddings、Rerank、Images、Speech、Transcriptions 和 Realtime WebSocket。
- **协议转换与流式转发**：JSON 与 SSE、流式 usage 提取、流空闲超时、非流式/流式回复处理。
- **智能路由**：样本管理、真实 Embedding 向量分类、Top-K 决策因子、模型组选择、置信度门槛和回退策略。
- **内容合规**：关键词、语义样本、模型审核、策略组、输入阻断和合规审计。
- **内容脱敏**：内置与自定义规则，请求脱敏，以及非流式/流式回复占位符还原。
- **身份与权限**：本地登录、Session、CSRF、MFA/TOTP、用户组、Token Plan、API Key、Access Token 和管理 API 审计。
- **企业登录**：LDAP、OIDC、CAS、钉钉、飞书和企业微信，支持自动创建用户、绑定与解绑。
- **可观测性**：调用日志、Attempts、用量统计、多维聚合、CSV/JSON 导出、健康事件和后台留存清理。
- **主体审计**：请求/响应截断、SHA-256、Elasticsearch 存储、读取、导出和访问事件。
- **存储**：SQLite 默认开箱即用，同时支持 PostgreSQL；首次启动自动执行完整迁移。

## 快速开始

### 下载发布二进制

```bash
curl -LO "https://github.com/xufengnian587-stack/AI-Gateway/releases/download/v1.8.3/ai-gateway-linux-amd64"
chmod +x ai-gateway-linux-amd64
```

创建最小配置：

```yaml
server:
  listen_address: "0.0.0.0"
  http_port: 8081
database:
  driver: sqlite
  sqlite_path: "/opt/ai-gateway/data/db/ai-gateway.db"
security:
  credential_key_path: "/opt/ai-gateway/data/security/credential.key"
  secure_cookies: false
```

启动：

```bash
sudo mkdir -p /opt/ai-gateway/data/{db,security}
export AI_GATEWAY_INITIAL_ADMIN_USERNAME=admin
export AI_GATEWAY_INITIAL_ADMIN_PASSWORD='change-me-now'
sudo -E ./ai-gateway-linux-amd64 -config ./config.yaml
```

访问 `http://localhost:8081`，使用配置的管理员账号登录。所有上游密钥和管理员密码均可通过环境变量或管理界面设置。

### 从源码运行

需要 Go `1.26.x`、CGO 和 C 编译器。

```bash
go mod download
go test ./...
CGO_ENABLED=1 go build -trimpath -o ai-gateway ./cmd/ai-gateway
```

### Docker

```bash
docker build -t ai-gateway:v1.8.3 .
docker run --rm -p 8081:8081 \
  -v "$PWD/data:/opt/ai-gateway/data" \
  -e AI_GATEWAY_INITIAL_ADMIN_USERNAME=admin \
  -e AI_GATEWAY_INITIAL_ADMIN_PASSWORD='change-me-now' \
  ai-gateway:v1.8.3
```

## 数据面示例

在管理台创建上游、模型和 API Key 后：

```bash
curl http://127.0.0.1:8081/v1/models \
  -H "Authorization: Bearer sk-..."

curl http://127.0.0.1:8081/v1/chat/completions \
  -H "Authorization: Bearer sk-..." \
  -H "Content-Type: application/json" \
  -d '{
    "model": "gpt-4o-mini",
    "stream": false,
    "messages": [{"role": "user", "content": "Hello"}]
  }'
```

启用智能路由后，可将 `model` 设为策略中的 `autoModelName`。网关会根据 Embedding 或本地特征相似度选择简单/复杂模型组，并记录决策来源、候选模型和 Top-K 因子。

## 配置

完整 YAML 示例见 [`config.example.yaml`](config.example.yaml)。常用环境变量：

| 环境变量 | 说明 |
|---|---|
| `AI_GATEWAY_SERVER_LISTEN_ADDRESS` | 监听地址 |
| `AI_GATEWAY_SERVER_HTTP_PORT` | HTTP 端口 |
| `AI_GATEWAY_DATABASE_DRIVER` | `sqlite` 或 `postgres` |
| `AI_GATEWAY_DATABASE_SQLITE_PATH` | SQLite 文件路径 |
| `AI_GATEWAY_DATABASE_POSTGRES_DSN` | PostgreSQL DSN |
| `AI_GATEWAY_SECURITY_CREDENTIAL_KEY_PATH` | AES-GCM 凭据密钥文件 |
| `AI_GATEWAY_INITIAL_ADMIN_USERNAME` | 初始化管理员用户名 |
| `AI_GATEWAY_INITIAL_ADMIN_PASSWORD` | 初始化管理员密码 |
| `AI_GATEWAY_SECURITY_SECURE_COOKIES` | HTTPS 环境设为 `true` |

管理员恢复命令：

```bash
ai-gateway reset-admin-mfa -config config.yaml
ai-gateway reset-admin-password -config config.yaml
```

## 项目结构

```text
cmd/ai-gateway/           CLI 与服务启动
internal/auth/            密码、Session、TOTP、AES-GCM
internal/config/          YAML 与环境变量
internal/gateway/         数据面、协议转换、路由、重试、合规、脱敏、额度
internal/httpserver/      268 条路由、管理端和控制台 API
internal/persistence/     SQLite / PostgreSQL
internal/webui/           内嵌静态前端
internal/openapidoc/      OpenAPI 文档
migrations/               数据库基线与迁移
docs/screenshots/         README 演示截图
```

## 验证

当前源码已执行并通过：

```bash
go test ./...
go test -race ./...
go vet ./...
```

并使用真实 HTTP 链路联调了 SQLite、PostgreSQL 17、非流式/SSE Chat、Embedding、智能路由、脱敏还原、模型审核、Elasticsearch 主体审计、OIDC PKCE 和 LDAP 登录。

## 发布

- 版本标签：[`v1.8.3`](https://github.com/xufengnian587-stack/AI-Gateway/releases/tag/v1.8.3)
- 发布说明：[`RELEASE_NOTES.md`](RELEASE_NOTES.md)
- 校验文件：随 Release 提供的 SHA-256 清单

## 兼容性说明

- 前端使用 v1.8.3 应用内嵌的编译产物，未包含原作者 TypeScript/TSX 工程；项目本身包含完整可构建的 Go 后端。
- 本工程是行为级重建，不承诺与原始实现逐字节或所有罕见边界完全一致。
- OIDC、LDAP 和 Elasticsearch 已通过真实协议联调；钉钉、飞书、企业微信与 CAS 按公开协议实现，建议接入自己的企业租户后做最终验证。
- 许可证使用本工程支持的 Ed25519 信任根，不能直接验证其他发行方私有密钥签发的许可证。
