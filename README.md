# GinkgoID Demo OIDC RP

这是一个独立运行的 Go 接入站。它通过 GinkgoID 登录，在自己的 SQLite 库中关联用户并建立本站会话。你可以用它验证 OP 的授权流程，也可以沿着回调处理代码了解如何为自己的服务接入 OIDC。

**v0.1.3-rc.1 候选版** · [分层实现、升级核对与依赖评估](docs/工程设计.md) · [版本变更](docs/CHANGELOG.md)

[登记接入](#1-登记接入应用) · [填写配置](#2-填写项目配置) · [启动与验证](#3-启动并验证) · [登录时序](#4-登录时序) · [协议细节](#5-接入协议细节) · [开发与测试](#开发与测试)

## 1. 登记接入应用

准备一个已启用 HTTPS 的 GinkgoID OP。用已验证邮箱的账户登录，完成开发者认证，为 Demo 登记应用并领取一次性展示的 Client ID 和 Client Secret。

| 运行方式 | 登记的回调地址 | 用户访问入口 |
| --- | --- | --- |
| 本机 HTTPS | `https://rp.localhost:8443/callback` | `https://rp.localhost:8443` |
| Docker + HTTPS 反代 | `https://demo.example.org/callback` | `https://demo.example.org` |

- **回调必须精确一致。** 协议、主机、端口、路径和尾斜杠都参与匹配。改变本机端口或公网主机时，先更新 OP 登记。
- **按实际域名核验。** 自助接入的公网域名须完成 DNS TXT 核验。本机 `rp.localhost` 可由管理员在测试环境登记。OP 如启用了回调主机清单，需包含实际回调主机。
- **授权范围使用 `openid profile`。** 自助应用审批时须允许这两项。Demo 使用用户名和稳定的账号标识展示接入结果。

## 2. 填写项目配置

在 Demo 仓库根目录执行。若已有 `.env`，直接编辑现有文件。

```sh
test -e .env || install -m 0600 .env.example .env
```

| 配置项 | 填写方式 |
| --- | --- |
| `OIDC_DEMO_ISSUER` | OP 的 HTTPS issuer，例如 `https://id.example.org`。与 Discovery 返回值一致，末尾无斜杠。 |
| `OIDC_DEMO_CLIENT_ID` | OP 为本应用签发的 Client ID。 |
| `OIDC_DEMO_CLIENT_SECRET_B64` | Client Secret 的标准 Base64 编码，保存在私有 `.env`。 |
| `OIDC_DEMO_PUBLIC_URL` | 公网部署时填写 Demo 自己的 HTTPS 源，末尾无斜杠。本机 HTTPS 留空。 |
| `OIDC_DEMO_LISTEN_ADDR` | Compose 使用 `:8080` 并由 HTTPS 反代转发。本机直接提供 HTTPS 时留空。 |
| `OIDC_DEMO_DB_PATH` | Compose 使用 `/data/demo.db`，本机可设为 `data/demo.db`。 |
| `OIDC_DEMO_TLS_PORT` | 本机 HTTPS 端口，默认 `8443`。 |
| `OIDC_DEMO_TLS_CERT_B64` 和 `OIDC_DEMO_TLS_KEY_B64` | 本机模式使用浏览器信任的 PEM 证书和配套私钥，分别以标准 Base64 编码。HTTPS 反代模式留空。 |

`.env` 集中保存部署参数和认证材料。Base64 字段按原凭据保管，提交时只使用 [`.env.example`](.env.example) 里的占位值。在 Compose 中，应用通过只读挂载读取配置文件。直接运行时默认读取当前目录的 `.env`，也可通过 `OIDC_DEMO_CONFIG_FILE` 指定配置文件。

## 3. 启动并验证

### 本机 HTTPS

安装 Go 1.26，并让浏览器信任 `rp.localhost` 对应的证书，例如用 mkcert 签发。按上表填写证书和私钥，清空反代相关字段：

```sh
go run ./src
```

打开 [本机 Demo](https://rp.localhost:8443)。若浏览器无法解析 `rp.localhost`，把它映射到 `127.0.0.1`。Demo 仅监听本机回环地址，并通过 HTTPS 访问配置的 OP。

### Docker + HTTPS 反代

使用公网回调地址登记应用。配置 Demo 的公网 URL 和容器监听地址，确保运行用户 UID 10001 可读 `.env`，例如将权限设为 `0640` 并授权其运行组只读。

```sh
docker compose config --quiet
docker compose up -d --build
```

将 Demo HTTPS 入口反代至默认的 `127.0.0.1:8081`，并传递原始 `Host`。反代访问日志记录路径和状态即可，避免保存回调查询串。默认数据卷为 `oidc-rp_demo-data`。升级时先用 `docker compose ls` 核对原项目名，沿用原来的 `-p` 参数和数据卷，避免读到空库。更新 `.env` 后，使用 `docker compose up -d --force-recreate` 重新加载。

### 首次验证

1. 从 Demo 首页点击「通过 GinkgoID 登录」，在 OP 完成登录和授权。回到 Demo 后应看到用户名、`iss`、`sub` 与认证时间。
2. 点击「退出 Demo」后重新登录。只要 OP 会话仍有效，即可体验复用登录状态。
3. 在 GinkgoID 撤回 Demo 的授权，再访问 Demo 或等待页面复核。Demo 应结束本站会话并回到登录入口。
4. 验证拒绝授权或回调不匹配时页面展示错误，并可重新发起登录。

## 4. 登录时序

浏览器负责在 RP 和 OP 间导航。换码、验签和账号查询由 Demo 后端完成。

```mermaid
sequenceDiagram
    autonumber
    actor U as 用户
    participant B as 浏览器
    participant R as Demo RP
    participant O as GinkgoID OP

    U->>B: 点击「通过 GinkgoID 登录」
    B->>R: 同源 POST /login
    R->>R: 创建绑定浏览器的一次性流程
    R-->>B: 303 到授权端点，携带 S256 challenge、state、nonce
    B->>O: GET /authorize
    O-->>B: 完成认证与授权后跳转回调
    B->>R: GET /callback，携带 code、state、iss
    R->>R: 核对 iss、state 和流程 Cookie，原子消费流程
    R->>O: POST /token，Basic 认证与 PKCE verifier
    O-->>R: ID Token 与 Access Token
    R->>O: 获取或复用 JWKS
    R->>R: 验证 RS256 签名、iss、aud、exp、iat 和 nonce
    R->>O: GET /userinfo，携带 Bearer Access Token
    O-->>R: 返回 sub 和用户名
    R->>R: 比对两个 sub，以 iss + sub 关联账号并建立本站会话
    R-->>B: 设置安全会话 Cookie，303 到首页
```

Demo 的 **Access Token** 用于复核本站会话和读取 UserInfo，加密保存于本站 SQLite。令牌到期时用 `prompt=none` 尝试静默续期；需要用户交互、OP 会话结束或授权撤回时，用户从首页重新登录。Demo 的退出入口结束本站会话，GinkgoID 的登录状态由 OP 管理。

## 5. 接入协议细节

### 服务发现

用配置中的 HTTPS issuer 请求 `/.well-known/openid-configuration`。文档中的端点地址由实际 Discovery 响应确定，以下路径用于说明各阶段的职责。Demo 要求 issuer 完全匹配，并要求授权、令牌、UserInfo 和 JWKS 端点与 issuer 同源。

| Discovery 字段 | 示例路径 | 调用方与用途 |
| --- | --- | --- |
| `authorization_endpoint` | `/authorize` | 浏览器导航，完成 OP 登录及用户授权。 |
| `token_endpoint` | `/token` | RP 后端凭授权码和 PKCE verifier 换取令牌。 |
| `jwks_uri` | `/jwks.json` | RP 后端获取公开验签密钥，按 `kid` 处理轮换。 |
| `userinfo_endpoint` | `/userinfo` | RP 后端携带 Access Token 查询主体和用户名。 |

### 授权与回调

1. 每次登录生成独立的 `state`、`nonce` 和 `code_verifier`，与流程 Cookie 关联。授权请求携带 `response_type=code`、`client_id`、精确登记的 `redirect_uri`、`scope=openid profile`、`state`、`nonce`、`code_challenge` 及 `code_challenge_method=S256`。`code_challenge` 是 verifier 的 SHA-256 摘要经 Base64URL 编码且去掉填充后的结果。
2. 成功回调携带 `code`、`state`、`iss`。授权失败可以携带 `error`、`state`、`iss`。先验证流程 Cookie、`state` 和 issuer，再原子消费待办。错误、过期或重复回调应回到站内入口重新发起登录。
3. 授权成功后由后端立即兑换一次性授权码。完成后，浏览器重定向到无授权参数的首页。生产反向代理的日志同样只记路径和状态。

### 换码、身份校验与会话

`POST /token` 使用 `application/x-www-form-urlencoded`，认证采用 `client_secret_basic`。由 OAuth 客户端库对 Client ID 和 Client Secret 完成表单编码及 HTTP Basic 拼装。请求体包含 `grant_type=authorization_code`、`code`、原 `redirect_uri` 和 `code_verifier`，Client Secret 只通过认证请求头发送。

| 校验 | Demo 的处理 |
| --- | --- |
| ID Token | 用 JWKS 验证 RS256 签名，核对 `iss`、`aud`、`exp`、`iat` 和原始 `nonce`。如带 `at_hash`，同时核验它与 Access Token 的对应关系。 |
| UserInfo | 以 `Authorization: Bearer <access_token>` 调用，`sub` 必须与已验证的 ID Token 中的 `sub` 一致。 |
| 账号关联 | 以 `iss + sub` 为唯一身份键，`sub` 按字符串保存，保留前导零。`preferred_username` 用于展示，可随用户改名而变化。 |
| 本地会话 | 浏览器持有 `Secure`、`HttpOnly`、`SameSite=Lax` 的会话 Cookie，服务端保存摘要。授权码和 ID Token 在校验完成后丢弃。 |
| 到期与撤回 | Demo 使用 `openid profile`，静默续期再次走授权码流程。UserInfo 返回授权失效时结束本站会话。 |

### 接入排查

| 遇到的问题 | 优先核对 |
| --- | --- |
| 启动时无法读取 Discovery | 核对 issuer、DNS 和 TLS 证书链。 |
| OP 拒绝回调 | 将 OP 登记值与 Demo 实际的 HTTPS 回调逐字符比较，包括端口。 |
| 换码或身份校验失败 | 核对应用状态和 Client Secret，关闭旧流程并从首页重新登录。 |
| 容器无法读取配置 | 核对 `.env` 的只读挂载及运行 UID/GID 的读权限。 |
| 退出后再次登录时仍然识别用户 | 这是 OP 会话复用。可在 GinkgoID 本站退出以验证重新认证。 |

## 开发与测试

| 跟踪一次登录 | 代码入口 |
| --- | --- |
| 读取私有配置、装配数据库和 HTTPS | [main](src/main.go) 与 [config](src/config.go) |
| 解析 Cookie、表单、回调和页面响应 | [controller](src/internal/controller/http.go) |
| 发起授权、消费流程和建立会话 | [service/flow](src/internal/service/flow.go) |
| 发现远端、验签、核对用户和撤销状态 | [service/identity](src/internal/service/identity.go)、[service/session](src/internal/service/session.go) 与 [api/oidc](src/api/oidc/response.go) |
| 关联身份、持久化流程和密文 | [model](src/internal/model/identity.go) 与 [dao](src/internal/dao/database.go) |

```sh
gofmt -l src docs test
go mod tidy -diff
go run ./test -race -count=1
go vet ./...
CGO_ENABLED=0 go build -trimpath -o ginkgoid-rp ./src
```

测试入口使用 Go overlay 将测试映射到对应源码包。HTTPS 集成测试会临时监听本机回环端口。Demo 的 `/terms` 使用本仓库的[服务协议](docs/RP-Demo-服务协议.md)。公开演示账号如需启用，只在私有 `.env` 填用于演示的 `OIDC_DEMO_PUBLIC_USERNAME` 和 `OIDC_DEMO_PUBLIC_PASSWORD`。

修改服务协议后执行 `go generate ./docs`，将 Markdown 和生成的 `docs/terms.html` 一起纳入版本管理。常规构建无需生成步骤。请使用上面的测试入口，单独执行 `go test ./...` 会跳过放在 testdata 下的集成测试。

发布前按[候选版本验收清单](docs/发布验收.md)核对构建、升级和真实登录。

### 服务协议版本

`OIDC_DEMO_TERMS_VERSION=auto` 按 [TermsRevision](docs/article.go) 记录的正文修订日期生成版本号。例如 `2026-12-13` 对应 `v20261213`。修订协议时同步更新日期并运行 `go generate ./docs`。部署或重启不改变协议版本，应用版本仍独立维护。

自行维护协议的站点可以填写 `YYYY-MM-DD` 格式的日期。旧配置中的 `local-draft` 仍显示草稿提示，切换到自动版本时请显式改为 `auto`。对外开放前，请核对运营者、联系邮箱与数据处理地域及访问分发说明，确保与实际服务一致。
