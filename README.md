# KumaFS

基于 **Go + 内嵌按需引入的 Rclone 驱动 + MUI Material Design 3 控制台** 打造的统一多协议存储网关（零 CGO 单静态二进制）。

把 **Local / S3 兼容 / Google Drive / Google Cloud Storage (GCS) / OneDrive / Azure Blob Storage (ABS) / WebDAV / SFTP (SSH) / FTP / SMB / HTTP / Union / Crypt / Alias** 统一纳管到虚拟 Bucket 命名空间，并对外暴露：

- **S3 兼容网关（`:9000`）**：**原生同时支持 Virtual-Hosted Style (`<bucket>.s3.domain.com`) 与 Path-Style (`s3.domain.com/<bucket>`)**；完整支持 AWS SigV4 Header + Presigned URL、`aws-chunked`、`PutBucketCors` + `OPTIONS`、`Range` 206、`If-Match` / `If-None-Match`（304/412）、`encoding-type=url`、`CopyObject`、`DeleteObjects`，以及有界临时盘滑动窗口分片上传。
- **WebDAV 服务（`:9001`）**：共享虚拟 Bucket 与 RBAC 权限，支持流式 Range 读取与临时盘限额缓冲写入。
- **SFTP / SSH 服务（`:2022`）**：内置 Ed25519 Host Key，支持密码与 OpenSSH 公钥无密登录。
- **WebAdmin 控制台（`:9090`）**：采用 **Google Material Design 3 (Material You)** 设计语言（4 套动态主题色 + 浅色/深色切换 + 平滑页面过渡与 Skeleton 骨架屏），`go:embed` 进单二进制：
  - 总览监控（协议状态、DB / 分片元数据引擎状态、吞吐、临时盘水位、在途传输）
  - 存储通道（按 rclone `provider` 自动筛选去重核心参数、可搜索折叠高级参数、连通性测试、OAuth2 向导、导入 `rclone.conf`）
  - 虚拟挂载（Bucket ↔ Channel + SubPath、只读开关、Cloudreve CORS 一键模板）
  - 访问凭证 & RBAC（S3/WebDAV/SFTP 跨协议密钥、Bucket 下拉选择器、SSH 公钥、一键接入配置抽屉）
  - 文件浏览（Explorer）
  - 设置与审计（S3 虚拟域名热配置、管理员用户名/密码修改、主题色切换、**完整数据面 + 控制面审计日志**）

---

## 数据库与 Redis（可选扩展）

- **默认**：零依赖内嵌 **SQLite**（WAL 模式），同时存配置、AK/SK、挂载路由、审计日志与分片元数据。
- **MySQL（可选）**：在 `config.toml` 中设置 `[database] driver = "mysql"` 与 `dsn`（或环境变量 `DB_DRIVER` / `DB_DSN`），启动时自动建表迁移。
- **Redis 分片元数据（可选）**：设置 `[redis] enabled = true` 与 `addr`（或 `REDIS_ENABLED=true` / `REDIS_ADDR`）。**Redis 仅存储 Multipart Upload 元数据（`uploadId`、各分片校验状态与 TTL 自动过期），分片文件本体始终落本地临时盘或流式转发**，绝不会把大文件塞爆 Redis 内存；后台 GC 也会自动回收 TTL 过期后的孤儿临时分片目录。

---

## 快速启动

### Docker Compose
```bash
docker compose up -d --build
```
访问：
- **WebAdmin**：`http://<server>:9090`（默认初始账密 `admin / kumafs123`）
- **S3 网关**：`http://<server>:9000`
- **WebDAV**：`http://<server>:9001`
- **SFTP**：`sftp -P 2022 <AccessKey>@<server>`

### 本地源码编译
```bash
# 1. 构建 MUI MD3 前端（产物输出至 internal/adminapi/ui）
cd web && npm install && npm run build && cd ..

# 2. 编译零 CGO 单静态二进制
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kumafs ./cmd/kumafs

# 3. 启动
./kumafs -c config.toml serve
```

---

## 配置 S3 虚拟主机风格（Virtual-Hosted Style，无需强制 Path-Style）

1. **DNS**：添加 `A` 记录 `s3.example.com` 和泛解析 `*.s3.example.com` 指向服务器 IP。
2. **KumaFS 设置**：在 WebAdmin「设置与审计」中添加基础域名 `s3.example.com` 并点击「保存并热生效」。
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
