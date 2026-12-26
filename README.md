# KumaFS

基于 **Go + 内嵌按需引入的 Rclone 驱动 + MUI Material 3 Expressive 控制台** 打造的统一多协议存储网关（零 CGO 单静态二进制）。

把 **Local / S3 兼容 / Google Drive / Google Cloud Storage (GCS) / OneDrive / Azure Blob Storage (ABS) / WebDAV / SFTP (SSH) / FTP / SMB / HTTP / Union / Crypt / Alias** 统一纳管到虚拟 Bucket 命名空间，并对外暴露：

- **S3 兼容网关（`:9000`）**：**原生同时支持 Virtual-Hosted Style (`<bucket>.s3.domain.com`) 与 Path-Style (`s3.domain.com/<bucket>`)**；完整支持 AWS SigV4 Header + Presigned URL、`aws-chunked`、`PutBucketCors` + `OPTIONS`、`Range` 206、`If-Match` / `If-None-Match`（304/412）、`encoding-type=url`、`CopyObject`、`DeleteObjects`，以及有界本地临时盘滑动窗口分片上传。
- **WebDAV 服务（`:9001`）**：共享虚拟 Bucket 与 RBAC 权限，支持流式 Range 读取与临时盘限额缓冲写入。
- **SFTP / SSH 服务（`:2022`）**：内置 Ed25519 Host Key，支持密码与 OpenSSH 公钥无密登录。
- **WebAdmin 控制台（`:6767`）**：采用 **Material 3 Expressive** 设计语言（浅色/深色模式、弹性卡片悬停微交互与骨架屏），`go:embed` 进单二进制，并拆分为双面板：
  - **用户面板**：总览监控（协议状态、DB / 分片元数据引擎、流量、缓冲池水位、在途传输）、存储通道（按 `provider` 自动筛选去重核心参数、连通性测试、OAuth2 向导、导入 `rclone.conf`）、虚拟挂载（Bucket ↔ Channel + SubPath、只读开关、Cloudreve CORS 一键模板）、访问凭证 & RBAC（跨协议密钥、Bucket 下拉选择、SSH 公钥、一键接入配置抽屉）、文件浏览（Explorer，服务端分页、目录内搜索与短 TTL 缓存）、账号与审计（个人资料/密码修改、Passport 绑定与个人审计日志）。
  - **管理后台**（仅管理员可见）：全局概览、账号管理（搜索、角色管理、启停并同步吊销协议权限、级联删除）、全站资源治理（按账号筛选，不回显密钥明文）、系统设置（S3 虚拟域名热配置、自助注册开关、MIAOMC Passport 热配置）与全站分页审计日志。

---

## 多账号隔离与首个账号初始化

- **首个注册账号自动成为管理员**：空库首次启动时不再内置默认 `admin / kumafs123` 账号，登录页会自动开放注册并提示初始化管理员（同时认领启动时预置的默认本地通道 / 挂载 / 凭证）。
- **自助注册开关**：系统中已有 ≥ 1 个账号后，注册入口受管理后台「开放新用户自助注册」开关控制（**默认关闭**）；开启后新注册账号默认为普通用户（`user`），拥有严格隔离的通道、挂载、凭证与审计视图。
- **数据面租户隔离**：普通用户的访问凭证即使配置 `bucket: "*"`，在 S3 / WebDAV / SFTP 上也仅能访问自身名下的 Bucket；在管理后台禁用账号会同步吊销其 WebAdmin 会话与所有协议凭证。

---

## MIAOMC Passport 单点登录（SSO）

已原生对接 **MIAOMC Passport Server v1.1.0+（`/api/v1/oauth/*` Ticket + Introspect HMAC-SHA256 协议）**：

- 支持在 **管理后台 → 系统设置与审计 → MIAOMC Passport 单点登录 (SSO)** 热配置（`App Secret` 仅写入不回显），也可通过 `config.toml` 的 `[passport]` 段或环境变量 `PASSPORT_ENABLED`、`PASSPORT_BASE_URL`、`PASSPORT_APP_ID`、`PASSPORT_APP_SECRET`、`PASSPORT_CALLBACK_URL` 配置。
- 服务端将 `introspect_token` 仅保存于 `passport_sessions` 表（绝不下发前端），以 `subject_id` 作为唯一绑定主键，内置短缓存、Fail-Closed 吊销检测与 `need_rotate` 并发加锁静默轮换。
- 支持使用 Passport 完成**首个管理员初始化**、日常登录以及现有账号的绑定 / 解绑。

---

## 数据库、Redis 与审计日志

- **默认**：零依赖内嵌 **SQLite**（WAL 模式），存储账号、配置、AK/SK、挂载路由、Passport 会话、审计日志与分片元数据。
- **MySQL（可选）**：在 `config.toml` 中设置 `[database] driver = "mysql"` 与 `dsn`（或环境变量 `DB_DRIVER` / `DB_DSN`），启动时自动建表与平滑增量迁移。
- **Redis 分片元数据（可选）**：设置 `[redis] enabled = true` 与 `addr`（或 `REDIS_ENABLED=true` / `REDIS_ADDR`）。**Redis 仅存放分片上传元数据（`uploadId`、各分片校验状态与 TTL 自动过期）；大文件分片流式暂存于本地临时目录，上传完成后自动回收空间**，后台 GC 也会自动清理过期会话残留的临时分片目录。
- **分页审计日志**：覆盖数据面（S3 / WebDAV / SFTP）与控制面（登录、账号、通道、挂载、凭证、设置等），支持服务端分页、协议过滤与按操作者 / AK 检索，并在可信代理后记录真实客户端 IP。

---

## 安全加固

- **数据库密钥静态加密（可选）**：配置 `[security] master_key` 或环境变量 `KUMAFS_MASTER_KEY`（支持 64 位 hex、`base64:<32 字节>` 或任意口令，经 PBKDF2-SHA256 200,000 次迭代派生密钥），启用 AES-256-GCM 加密落盘 `credentials.secret_key`、`channels.config_json`、`passport_sessions.introspect_token`、`settings.jwt_secret` 与 `settings.passport_app_secret`。启动时自动以两阶段事务校验并加密存量明文；密钥缺失或错误时直接拒绝启动（Fail-Closed）。注意 `<data_dir>/rclone.conf` 仍采用 rclone 混淆格式存储（权限 `0600`），请妥善保护 `data/` 目录权限。
- **可信代理真实 IP**：`[security] trusted_proxies` / `TRUSTED_PROXIES` 默认仅信任回环地址（`["127.0.0.1/8", "::1/128"]`）。若部署在非回环反代（如 Docker 桥接网络 Nginx / Caddy / Traefik）后，请显式追加反代网段，并确保反代覆写或剥离客户端伪造的 `CF-Connecting-IP`、`X-Forwarded-For` 与 `X-Forwarded-Proto`。
- **全协议限流与防爆破**：WebAdmin 认证、改密/资料更新与 Passport 端点按 IP 令牌桶限流（10 次/分，突发 15，超限返回 `429` + `Retry-After`）；S3 / WebDAV / SFTP 认证失败 30 次/分自动封禁并停止写入审计日志（IPv6 按 `/64` 聚合，SFTP 附带 15s 握手超时与并发上限）。
- **RBAC 严格前缀边界 & 消除空 Owner 后门**：前缀规则按 `/` 边界校验（`pixiv` 不可访问 `pixiv-evil/...`），并在 `ListObjectsV2` / `List` / `ListMultipartUploads` 中严格过滤越权兄弟条目；空 `owner_id` 凭证不再默认拥有管理员权限。
- **SigV4 载荷完整性校验 & 会话安全**：非分块请求在声明 `X-Amz-Content-Sha256` 摘要（含 XML 接口与预签名 URL）时流式校验 SHA-256，篡改返回 `400 XAmzContentSHA256Mismatch`；CORS 未配置全局白名单时不再反射任意 `Origin`；HTTPS 下自动为会话 Cookie 设置 `Secure`；`token_version` 在改密、改名、角色变更或禁用时立即吊销旧会话，Passport 回调强制校验签名 intent Cookie 与 ticket 绑定以防御 Login CSRF。

---

## 快速启动

### Docker Compose
```bash
docker compose up -d --build
```
访问：
- **WebAdmin**：`http://<server>:6767`（首次访问直接注册首个管理员账号）
- **S3 网关**：`http://<server>:9000`
- **WebDAV**：`http://<server>:9001`
- **SFTP**：`sftp -P 2022 <AccessKey>@<server>`

### 本地源码编译
```bash
# 1. 构建 MUI Material 3 Expressive 前端（产物输出至 internal/adminapi/ui）
cd web && npm install && npm run build && cd ..

# 2. 编译零 CGO 单静态二进制
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=v0.1.1-beta" -o kumafs ./cmd/kumafs

# 3. 启动
./kumafs -c config.toml serve
```

---

## 配置 S3 虚拟主机风格（Virtual-Hosted Style，无需强制 Path-Style）

1. **DNS**：添加 `A` 记录 `s3.example.com` 和泛解析 `*.s3.example.com` 指向服务器 IP。
2. **KumaFS 设置**：在管理后台「系统设置与审计」中添加基础域名 `s3.example.com` 并点击「保存并热生效」。
3. **Nginx 反向代理（务必透传 `$http_host` 并配置泛域名证书）**：
```nginx
server {
    listen 443 ssl http2;
    server_name s3.example.com *.s3.example.com;

    ssl_certificate     /path/to/fullchain.pem;
    ssl_certificate_key /path/to/privkey.pem;

    client_max_body_size 100m;
    proxy_request_buffering off;
    proxy_buffering off;

    location / {
        proxy_pass http://127.0.0.1:9000;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_http_version 1.1;
        proxy_read_timeout 600s;
        proxy_send_timeout 600s;
    }
}
```
4. **Cloudreve v4**：Endpoint 填 `https://s3.example.com`，**无需开启 Force Path Style**。

---

## 常用 CLI 命令

```bash
kumafs [-c config.toml] serve        # 启动全部网关服务（默认）
kumafs [-c config.toml] reset-admin  # 将管理员密码重置为 config.toml / ADMIN_PASSWORD
kumafs version                       # 查看版本
```
