<p align="center">
  <img src="client/build/appicon.png" width="112" alt="PHP-Go Relay Studio Logo" />
</p>

<h1 align="center">PHP-Go Relay Studio</h1>

<p align="center">
  <strong>单文件 PHP 鉴权转发服务端 + 零依赖 Go 核心网关 / CLI + Wails v2 无边框液态玻璃桌面端</strong>
</p>

<p align="center">
  <img alt="PHP 7.4–8.4" src="https://img.shields.io/badge/PHP-7.4%E2%80%938.4-777BB4?style=flat-square&logo=php&logoColor=white" />
  <img alt="Go 1.22+" src="https://img.shields.io/badge/Go-1.22%2B-00ADD8?style=flat-square&logo=go&logoColor=white" />
  <img alt="Wails v2" src="https://img.shields.io/badge/Wails-v2.9.2-DF0000?style=flat-square" />
  <img alt="AES-256-GCM" src="https://img.shields.io/badge/Crypto-AES--256--GCM%20%2B%20HMAC--SHA256-10b981?style=flat-square" />
  <img alt="Zero CDN" src="https://img.shields.io/badge/Frontend-Offline%20Zero--CDN-38bdf8?style=flat-square" />
</p>

---

## 项目简介

**PHP-Go Relay Studio** 是一套轻量级、自建可控的 **HTTP/HTTPS 应用层鉴权转发网关方案**：

- **服务端（[`server/relay.php`](server/relay.php)）**：仅 **1 个 PHP 文件**，零 Composer 依赖，兼容 **PHP 7.4 – 8.4**（需要 `curl` 与 `openssl` 扩展），上传即可使用，已在 PHP 8.4.29 环境完成真实端到端联调。
- **核心与命令行（[`core/`](core/)）**：纯 Go 标准库实现（**零第三方依赖**），包含双向 HMAC-SHA256 签名、AES-256-GCM 加解密、多节点轮询/故障切换池、域名分流规则引擎、本地根 CA 签发缓存、实时速率采样器以及独立 CLI 工具 `relay-cli`。
- **桌面端（[`client/`](client/)）**：基于 **Go + Wails v2** 的单文件 Windows GUI 程序（无控制台黑框、无边框自定义标题栏、定制玻璃棱镜多尺寸图标），前端资源**纯离线内嵌**，无需 `npm` / Vite 构建。

> **合规与使用边界说明**
> - 本项目定位为**自建授权的应用层 HTTP/HTTPS 请求转发与接口调试工具**，**不是**操作系统级 TUN/VPN 虚拟网卡。
> - 请仅部署在你拥有或明确获授权的服务器上，并严格遵守主机商的服务条款（AUP/ToS），例如部分共享主机明确禁止托管代理脚本。
> - 受限于无状态短生命周期 PHP（PHP-FPM / CGI），WebSocket、HTTP/3 (QUIC/UDP)、大体积长流媒体及证书固定（Certificate Pinning）应用不受支持。

---

## 核心特性

### 1. 安全通信与防护（`server/relay.php` ↔ `core/relay`）
- **双向 HMAC-SHA256 鉴权**：每次请求与响应均携带 `X-Relay-Ts`、`X-Relay-Nonce`、`X-Relay-Enc`、`X-Relay-Sig`，默认 ±300 秒防重放时间窗，恒定时间比对（`hash_equals` / `hmac.Equal`）。
- **拒绝默认密钥**：服务端检测到未修改 `RELAY_SECRET` 占位符时直接拒绝服务，绝不退化为开放匿名代理。
- **可选 AES-256-GCM 载荷封装**：端到端加密信封 `base64(12B IV || 16B Tag || ciphertext)`，Go 与 PHP 字节级互通。
- **SSRF 与 DNS 重绑定防护**：默认拦截私网、回环、链路本地（如 `169.254.169.254`）与保留 IP，并通过 `CURLOPT_RESOLVE` 固定解析 IP，每一次 3xx 重定向跳转前重新执行校验。
- **可选安全策略**：支持 `ALLOWED_HOSTS` 上游域名白名单（精确与 `*.example.com` 通配）、`REQUIRE_HTTPS`、`REQUIRE_ENCRYPTION`、请求/响应体积与超时上限。

### 2. 多种转发模式
- **Query 网关模式（推荐，无需证书）**：`ANY /__relay/proxy?url=https://example.com/path`
- **路径前缀模式**：`ANY /__relay/r/https/example.com/path`
- **请求头模式**：`ANY /` 携带 `X-Target-URL: https://example.com/path`
- **明文 HTTP 正向代理**：支持直接配置 HTTP 代理访问 `http://` 目标
- **实验性本地 HTTPS `CONNECT` 终止代理（可选开关）**：
  - 按需在 `%APPDATA%\php-relay\ca\` 生成本地 ECDSA P-256 根 CA（`ca.crt` + `ca.key`，私钥权限 `0600`），**绝不自动修改系统证书库**。
  - 按目标域名/IP 动态签发 30 天叶子证书并带内存缓存（上限 512 条）。
  - 自动剥离 `Alt-Svc` 响应头，避免 Chrome/Edge 尝试升级 HTTP/3 (QUIC/UDP) 绕过 HTTP/1.1 隧道。
  - 隧道内遇到 `Upgrade: websocket` 时立即返回 `501` 避免连接挂起。
  - 支持开关与重新生成 CA **即时热生效**，无需重启网关。

### 3. 实时流量监控
- 内置 1 秒滚动采样器（保留最近 30 秒历史点），精准统计加密信封的真实**上行 / 下行字节数与速率**（`up_speed_bps`、`down_speed_bps`、`req_per_sec`）及**故障切换次数**。
- 通过 Wails 事件 `relay:stats` 每秒实时推送至桌面端，同时暴露于 `GET /__relay/health`。
- 主遥测卡片支持在 **「实时速率（青色下行 ↓ 面积曲线 + 紫色虚线上行 ↑ 曲线）」** 与 **「节点延迟」** 之间滑动切换。

### 4. 多节点调度池与自动故障转移
- 支持配置多个 `relay.php` 节点，每个节点独立开关 **「启用 / 停用」**，实时显示健康圆点（绿/黄/红/灰）、请求数、失败数、`↑↓` 流量与最近延迟。
- 三种调度模式（**即时热更新，无需重启**）：
  - **单节点固定（`single`）**：仅使用当前主节点。
  - **多节点轮询（`round_robin`）**：按顺序轮转已启用节点；单节点连接失败会自动尝试下一节点。
  - **故障自动切换（`failover`）**：优先主节点，遇连接失败/超时/节点错误/5xx 异常自动无缝切换至下一可用节点，并在日志中标注 **`切换`** 标签。

### 5. 网站分流规则（指定节点 / 直连 / 拦截）
- 按优先级**从上到下**匹配第一条已启用规则，支持热更新、上移/下移调序与在线 **「测试命中」**：
  - **精确域名**：`api.github.com`
  - **通配子域**：`*.baidu.com`（同时匹配 `baidu.com` 主域与子域）
  - **后缀 / 通配符**：`.example.com`、`*google*`、`192.168.*`
  - **IPv4 CIDR 网段**：`192.168.0.0/16`、`10.0.0.0/8`、`172.16.0.0/12`
- 三种动作：
  - **`direct`（直连）**：HTTPS 下直接建立**纯 TCP 透传隧道**（不走本地 TLS 终止，也不经过 PHP），保持原生 TLS / HTTP/2 / WebSocket 速度与体验，同时照常计入实时速率统计。
  - **`node`（指定节点）**：强制走指定节点 ID，日志标注 `节点名 [规则]`。
  - **`block`（拦截）**：返回 `403 Forbidden`。
- 内置 **「+ 内网直连预设」** 一键添加 `localhost` / `127.0.0.1` / RFC1918 网段。

### 6. 全局代理隧道（Global Tunnel）与 4 层防环保护
针对无状态单文件 PHP（不支持 UDP:53 DNS / ICMP / 非 HTTP 裸端口），本方案采用**免驱动、免管理员权限的 Windows 系统全局 HTTP/HTTPS 代理接管**（而非需要 `wintun.dll` 驱动和 VPS 协议栈的 L3 虚拟网卡），并内置 **4 层防自循环保护**彻底杜绝死锁：
1. **传输层强制直连**：`relay.Client` 与本地直连 `directHTTP` 的 `http.Transport` 显式设置 `Proxy: nil`，绝不读取系统代理或环境变量。
2. **系统级 Bypass 自动排除**：开启全局代理时自动将 `localhost`、`127.*`、私网段、**全部已配置 `relay.php` 节点域名**及兼容的 `direct` 分流规则写入 Windows `ProxyOverride`。
3. **网关层自循环拦截**：请求指向本地监听端口时直接返回 `508 Loop Detected`；若请求仍误入代理并命中任意 `relay.php` 节点（`host:port` 精确匹配），自动绕过转发直接直连。
4. **先启后切 + 退出自动恢复**：点击开启时会先确保本地网关已运行；关闭开关、停止网关或退出程序（`OnShutdown`）时自动恢复原始 Windows `ProxyEnable` / `ProxyServer` / `ProxyOverride` 注册表值。

### 7. 桌面端视觉与交互设计
- **无边框沉浸窗口** + 自定义磨砂顶栏（拖拽、双击最大化、最小化/最大化/关闭按钮）。
- **定制玻璃棱镜图标**：多尺寸 ICO（`256 / 128 / 64 / 48 / 32 / 24 / 16`）写入 Windows 资源 ID `#3`（匹配 Wails `winc.AppIconID`），附带 `PerMonitorV2` 高 DPI 清单。
- **全套液态玻璃与空间动效**（零外部依赖）：
  - 左侧菜单**液态玻璃胶囊**（SVG `#liquid-goo` 水滴拉伸滑动过渡）
  - 卡片**鼠标聚光 + 局部边框提亮 + 轻微 3D 倾斜**（严格限制 `±4°` 内）
  - 主遥测卡与节点编辑卡 **Border Beam 边缘流光**
  - **底部浮动玻璃停靠栏（Dock）**：纯图标、高斯距离放大波浪联动
  - **数据唤醒（Data Awakening）**：KPI `easeOutExpo` 递增、SVG 趋势线左至右绘制
  - **模块自由拖拽**：Bento 网格按住拖动，其他跨行跨列模块 FLIP 平滑让位，顺序持久化到 `localStorage`
  - **KPI 卡片 3D 翻转**：点击沿 Y 轴翻转 `180°` 查看背面状态分布图与传输明细
  - **卡片空间展开 / 原位放大**：点击「今日任务面板」展开为 4 列折行面板；点击「协议详情」「边界与合规」原位放大，关闭沿原路径收回
  - **一键聚合**：全部 Dashboard 模块通过 FLIP + 3D 变换收拢为扇形堆叠，再次点击弹性散开

---

## 架构概览

```mermaid
flowchart LR
    A["浏览器 / curl / 本地应用"] --> B["Go 本地网关 (127.0.0.1:18080)<br/>规则引擎 + 实时流量采样"]
    B -->|"命中 direct"| D1["目标网站（直连 / 纯 TCP 透传）"]
    B -->|"命中 block"| E["403 Forbidden"]
    B -->|"命中 node / 默认调度池<br/>POST + HMAC-SHA256 + AES-256-GCM"| C1["节点 A: relay.php"]
    B -.->|"轮询 / 故障自动切换"| C2["节点 B: relay.php"]
    C1 -->|"DNS 固定 + SSRF 拦截"| D2["目标 HTTP / HTTPS 上游"]
    C2 -->|"DNS 固定 + SSRF 拦截"| D2
```

---

## 目录结构

```text
php-go-relay/
├── server/
│   └── relay.php                    # 单文件 PHP 转发服务端（零依赖，PHP 7.4–8.4）
├── core/
│   ├── go.mod                       # 纯 Go 标准库模块（phprelay/core）
│   ├── relay/
│   │   ├── protocol.go              # HMAC-SHA256 签名 + AES-256-GCM 信封编解码
│   │   ├── config.go                # 多节点配置、路由模式与规则持久化
│   │   ├── client.go                # 远端 Ping / Forward 客户端
│   │   ├── ca.go                    # 本地 ECDSA P-256 CA 与动态叶子证书缓存
│   │   ├── pool.go                  # 单节点 / 轮询 / 故障转移 / 指定节点调度池
│   │   ├── rules.go                 # 域名 / 通配符 / CIDR 分流规则引擎
│   │   ├── sysproxy_windows.go      # Windows 全局代理接管 + 原始配置快照恢复 + 防环 Bypass
│   │   ├── sysproxy_other.go        # 非 Windows 平台占位实现
│   │   ├── server.go                # 本地网关、CONNECT 终止、直连透传与 1s 流量采样
│   │   └── relay_test.go            # 单元与端到端集成测试（7/7）
│   └── cmd/relay-cli/main.go        # 命令行工具入口
├── client/
│   ├── go.mod                       # Wails v2 模块（replace ../core）
│   ├── wails.json                   # Wails v2 配置
│   ├── main.go                      # 无边框窗口与 Windows 主题入口
│   ├── app.go                       # Wails Go <-> JS 绑定与实时事件推送
│   ├── rsrc_windows_amd64.syso      # 嵌入自定义图标 (#3)、版本信息与高 DPI 清单
│   ├── build/                       # 应用图标母版（appicon.png / icon.ico / manifest）
│   ├── winres/                      # go-winres 配置与多尺寸 PNG 图标源
│   └── frontend/dist/               # 离线内嵌前端（index.html / styles.css / app.js）
└── .gitignore
```

---

## 通信协议规范

所有客户端与 `server/relay.php` 之间的请求均为 `HTTP POST`，并携带以下 4 个鉴权请求头（响应同样回带以实现双向验签）：

| Header | 说明 |
| :--- | :--- |
| `X-Relay-Ts` | Unix 秒级时间戳（允许 ±300 秒时钟偏差） |
| `X-Relay-Nonce` | 16–128 位随机字符串（客户端默认生成 32 位 hex） |
| `X-Relay-Enc` | `0`（明文 JSON）或 `1`（AES-256-GCM Base64 密文） |
| `X-Relay-Sig` | `hex(HMAC-SHA256(RELAY_SECRET, ts + "\n" + nonce + "\n" + enc + "\n" + rawBody))` |

### 载荷加密格式（`X-Relay-Enc: 1`）
- **密钥派生**：`key = SHA-256(RELAY_SECRET)`（32 字节原始输出）
- **信封格式**：`base64(12 字节随机 IV || 16 字节 GCM Tag || ciphertext)`

### JSON 信封字段
- `mode`: `"ping"`（返回 PHP 版本、扩展状态、超时/内存上限）或 `"forward"`（转发 HTTP/HTTPS 请求）
- `method` / `url` / `headers` / `body`（Base64）/ `timeout` / `follow_redirects` / `max_redirects`

---

## 快速开始

### 第一步：部署 `server/relay.php`

1. 编辑 [`server/relay.php`](server/relay.php) 顶部配置：
   ```php
   const RELAY_SECRET = '替换为至少32位强随机密钥';
   const REQUIRE_HTTPS = true;          // 生产环境强烈建议开启
   const REQUIRE_ENCRYPTION = true;     // 如需强制 AES-256-GCM 可开启
   const ALLOWED_HOSTS = [];            // 可选：限制允许转发的上游域名
   const ALLOW_PRIVATE_TARGETS = false; // 默认拦截私网/保留 IP（SSRF 防护）
   ```
2. 上传到支持 PHP 7.4–8.4（开启 `curl` 与 `openssl` 扩展）的服务器。
3. 在服务器命令行自检（可选）：
   ```bash
   php relay.php
   ```
   浏览器访问 `https://your-domain.com/relay.php` 显示 `php-relay online` 即表示已就绪。

### 第二步：使用桌面端或 CLI

#### 方式 A：桌面端（Wails v2）
1. 启动编译好的 `php-relay-desktop.exe`（默认配置文件位于 `%APPDATA%\php-relay\config.json`）。
2. 在 **「节点配置」** 中填写 `relay.php` 地址与相同 `RELAY_SECRET`，点击 **「测试连通性」** 验证。
3. 如有多台服务器，可添加多个节点并在顶部切换 **「单节点 / 轮询 / 故障切换」**。
4. 在 **「分流规则」** 中按需配置直连（不走节点）、指定节点或拦截规则。
5. 点击 **「启动本地网关」**（默认监听 `127.0.0.1:18080`）。

#### 方式 B：命令行 CLI（`relay-cli`）
```powershell
# 1. 探测节点
.\relay-cli.exe -endpoint "https://your-domain.com/relay.php" -secret "<SECRET>" -ping

# 2. 单次转发测试
.\relay-cli.exe -endpoint "https://your-domain.com/relay.php" -secret "<SECRET>" -forward "https://httpbin.org/get"

# 3. 启动本地网关（不开启 HTTPS CONNECT 终止）
.\relay-cli.exe -endpoint "https://your-domain.com/relay.php" -secret "<SECRET>" -listen "127.0.0.1:18080"

# 4. 启动本地网关并开启实验性 HTTPS CONNECT 终止
.\relay-cli.exe -endpoint "https://your-domain.com/relay.php" -secret "<SECRET>" -listen "127.0.0.1:18080" -connect-mitm
```

### 第三步：调用方式

#### 1. 网关模式（推荐，无需信任任何证书）
```bash
# Query 模式
curl "http://127.0.0.1:18080/__relay/proxy?url=https://httpbin.org/get"

# 路径前缀模式
curl "http://127.0.0.1:18080/__relay/r/https/httpbin.org/get"

# 请求头模式
curl -H "X-Target-URL: https://httpbin.org/get" "http://127.0.0.1:18080/"

# 查看实时状态、速率与各节点统计 JSON
curl "http://127.0.0.1:18080/__relay/health"
```

#### 2. 系统 / 浏览器 HTTPS 代理模式（可选实验性）
1. 在桌面端 **「节点配置 → HTTPS CONNECT 终止代理（本地 CA）」** 中打开开关（会自动在 `%APPDATA%\php-relay\ca\` 生成 `ca.crt` 与 `ca.key`）。
2. 点击 **「复制信任命令」**，在终端**手动确认执行**：
   ```powershell
   certutil -user -addstore Root "$env:APPDATA\php-relay\ca\ca.crt"
   ```
   *(若仅做 `curl` 命令行测试，可不导入系统，直接使用 `curl --cacert` 或 `--ssl-no-revoke`。)*
3. 将浏览器或系统代理设置为 `127.0.0.1:18080`。
4. **不用时请记得关闭系统代理**。

---

## 从源码编译

### 运行核心测试与编译 CLI
```powershell
cd core
go vet ./...
go test -v ./...
go build -o ..\bin\relay-cli.exe .\cmd\relay-cli
```

### 编译 Windows 单文件桌面端 EXE
已包含 `client/rsrc_windows_amd64.syso`（自定义图标 + 高 DPI 清单），且前端无需 `npm install`：
```powershell
cd client
go mod tidy
go vet -tags "desktop,production" ./...
go build -tags "desktop,production" -trimpath -ldflags "-w -s -H windowsgui" -o ..\bin\php-relay-desktop.exe .
```

如需重新生成 Windows 图标资源 `.syso`：
```powershell
cd client
go run github.com/tc-hib/go-winres@v0.3.3 make --arch amd64 --out rsrc
```

---

## 常见问题（FAQ）

<details>
<summary><strong>1. 浏览器访问 HTTPS 报 <code>ERR_TUNNEL_CONNECTION_FAILED</code>？</strong></summary>

请检查：
1. 是否已开启 **「HTTPS CONNECT 终止代理（本地 CA）」** 开关；关闭时网关对 `CONNECT` 默认返回 `501 Not Implemented`。
2. 浏览器 / 系统代理端口是否与软件左下角监听地址一致（默认 `127.0.0.1:18080`）。
3. 是否已手动将 `%APPDATA%\php-relay\ca\ca.crt` 导入当前用户的「受信任的根证书颁发机构」。
</details>

<details>
<summary><strong>2. 为什么 Windows 自带 <code>curl.exe</code> 报 <code>CRYPT_E_NO_REVOCATION_CHECK</code>？</strong></summary>

Windows Schannel 版 `curl` 默认检查 CRL 吊销列表，而本地自签根 CA 没有公网 CRL URL。添加 `--ssl-no-revoke` 即可正常通过；Chrome、Edge 和 PowerShell `Invoke-WebRequest` 在信任 `ca.crt` 后均可直接访问。
</details>

<details>
<summary><strong>3. 命中「直连」规则的 HTTPS 网站还会经过本地 CA 解密吗？</strong></summary>

不会。在 `CONNECT` 阶段匹配到 `direct` 规则后，本地网关直接发起纯 TCP 双向透传，不进行 TLS 终止，也不经过任何 PHP 节点，完整保留原生 TLS / HTTP/2 / WebSocket 兼容性。
</details>

<details>
<summary><strong>4. 单文件 PHP 适合哪些场景？</strong></summary>

适合轻量级 HTTP/HTTPS API 中转、接口调试、Webhook 转发和低并发网页请求。如需高并发通用网络隧道、UDP/QUIC 或 WebSocket 长连接，建议在拥有 root 权限的 VPS 上直接部署标准方案（如 WireGuard / Outline / Go 代理服务端）。
</details>

---

## 安全性说明

- 配置文件与本地 CA 私钥存放在操作系统用户配置目录（Windows：`%APPDATA%\php-relay\`），**不包含在代码仓库中**。
- 如果将 `ca.crt` 导入了系统受信任根证书，请妥善保管同目录的 `ca.key`，切勿分享或上传。不再使用时可在 `certmgr.msc` 的「受信任的根证书颁发机构 → 证书」中删除 `PHP-Go Relay Local CA`。
