# GPT BindFlow · 全链路一体化账号换绑与运营工作台

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-WAL%20Mode-003B57?logo=sqlite&logoColor=white)
![Protocol](https://img.shields.io/badge/Mode-Pure%20Protocol-8B5CF6)

**GPT BindFlow** 是一套面向 ChatGPT / Codex 账号资产的**全链路纯协议自动化工作台**。项目已内置完整的协议登录、换绑、Session 刷新、代理链与充值客户端模块（`src/`），开箱即用，无需额外拉取第三方仓库。

核心能力涵盖：**协议换绑邮箱、换绑 2FA 并踢出旧设备、Web Session 获取与秒级刷新、全套餐优惠计划探查、半价 Plus CDK 充值（OpenAPI v1 / PH5）、接码机联动与 Codex OAuth 凭证同步、以及六段式防重出货管理**。

---

## 核心流水线架构

工作台采用严格互斥的 **3 阶段漏斗工作流**，每个账号所处阶段与下一步操作一目了然：

```text
导入源账号 (原邮箱----密码----原2FA)
        │
        ▼
┌────────────────────────────┐
│  ① 待加工                   │  协议登录（自动绕开原邮箱 OTP，走密码+2FA）
│  换绑邮箱 → 换 2FA → 拿 Session │  → 冲突自动换邮自愈 → 清对话 + 全登出踢原号商
└─────────────┬──────────────┘
              │  自动探查全套餐优惠计划 (Plus / Go / Pro / Team)
              ▼
┌────────────────────────────┐
│  ② 可充半价库               │  内置 CDK 卡密库（弹窗管理 / 批量测活 / 限额开通）
│  半价开 Plus (OpenAPI/PH5)  │  → 原子锁卡 → 失效自动跳过 → 充完自动同步到期日
└─────────────┬──────────────┘
              │  可选：充完 Plus 自动推送接码机队列
              ▼
┌────────────────────────────┐
│  ③ Plus 成品库              │  子状态筛选：已接码未导 / 待接码 / 未导出 / 已导出
│  接码联动 → 同步 Codex → 出货 │  → 自动拉回接码成本 & Codex JSON → 六段式一键出库
└────────────────────────────┘
```

---

## 核心功能一览

### 1. 严格顺序换绑流水线（先换邮箱 → 再换 2FA → 拿最新 Session）
- **纯协议登录与自愈**：自动识别密码 + TOTP 通道，绕开旧邮箱二次验证；遇到 `email_already_linked` 冲突时自动标记并从选定邮箱池切换下一条可用新邮箱重试。
- **硬拦截防误触**：后端强制校验必须先完成换绑邮箱（`email_rebound=1`），才允许执行换 2FA，杜绝顺序错乱。
- **彻底隔离原号商**：换绑全新 2FA TOTP 密钥的同时，支持自动清空历史对话并全设备登出（Logout All）。
- **1 秒刷新 Session**：支持通过 Cookie 秒级刷新最新 `accessToken` 与套餐状态，无需重新走完整登录流程。

### 2. 微软 Outlook / iCloud 双新邮箱库存池
- **独立双池管理**：将 **微软 Outlook（四段式 OAuth2）** 与 **iCloud（HME 分享链接）** 分池独立管理，换绑时可指定单池或自动混用。
- **Outlook 原生取码**：支持 `邮箱----密码----client_id----refresh_token` 四段式卡密，内置 `IMAP XOAUTH2`（主）+ `Graph API`（备）双通道自动收 6 位验证码。
- **iCloud 智能适配**：自动识别 `icloud.mida.vip/messages/...` 等分享链接并转换为 JSON 取码接口，自动解析有效期。
- **站内收件箱与维护**：支持站内一键查看邮件并高亮验证码、批量并发测活、单条复制原卡密、恢复可用、清理已用/失效/冲突。

### 3. 全套餐优惠计划探查（不限于半价）
- 直连 `/backend-api/accounts/check/v4-2023-04-27` 自动解析 `eligible_promo_campaigns` 下的全部活动，覆盖 **Plus / Go / Pro / Pro Lite / Team / Business** 的折扣比例、持续月数、免费试用天数、立减金额与 `campaign_id`。
- 获取 Session 后自动触发探查，也支持单号或批量手动重探（遇 401 自动尝试 1s 刷 Cookie 后重试）。

### 4. 半价开 Plus 与内置 CDK 卡密库
- **弹窗式 CDK 卡密库**：主工作台工具栏一键弹出管理，支持批量去重导入、批量测活、按状态筛选（可用 / 使用中 / 已使用 / 已失效）、单条复制与清理。
- **并发充值与限额控制**：支持自定义本次开通数量或全开；原子锁定 CDK，遇已用/无效卡密自动切换下一张（最多重试 3 次），开通成功后自动刷新 **Plus 到期日期**。
- **自定义充值接口**：支持 OpenAPI v1（`/api/redeem/check`、`/api/redeem`、`/api/redeem/tasks/{id}`）及兼容 PH5 接口，通过 `.env` 的 `PH5_API_BASE` 或 WebUI「系统配置」自行填写接口地址。

### 5. 接码机联动（5015）与 Codex 凭证同步
- 配套接码机项目：**[codex-auto-sms-receiver](https://github.com/maile456/codex-auto-sms-receiver)**（默认端口 `5015`）。
- **一键推送并自动入队**：支持单号/批量推送至接码机并自动提交接码队列，支持开启「充完 Plus 自动送接码」。
- **实时进度与成本统计**：前端每 5 秒静默轮询接码状态，实时更新每号阶段、报错、接码费用（`$USD / ¥CNY`）与顶部均摊成本，并自动写入账号日志。
- **Codex OAuth 凭证回传**：自动同步接码机生成的 `codex-<email>-plus.json` 凭证，支持列表一键复制、单号下载 `.json` 或批量导出。

### 6. Plus 成品库出货台与防重导出
- **精准出货保护**：支持「仅导已接码」保护开关，确保只有满足 **已换邮箱 + 已换 2FA + 已开 Plus + 已接码 + 未导出** 的账号才会一键出库。
- **按需提取与出货备注**：支持按 `1 / 3 / 5 / 10 / 全部` 或自定义数量提取，自动写入出货备注并标记「已导 ×N」（支持一键切换已导出/未导出）。
- **多格式导出与对账单**：
  - 默认六段式发货：`新邮箱----密码----新2FA----邮箱密码----client_id----refresh_token`
  - 精简三段式：`新邮箱----密码----新2FA`
  - Web Session JSON / Codex OAuth 凭证 JSON / `sessionToken` / `accessToken`
  - 一键导出 **对账单 CSV**（UTF-8 BOM，含新旧邮箱、套餐、Plus 到期日、CDK、接码状态、接码成本、导出次数、备注）
- **HTTP 环境全兼容复制**：所有复制按钮内置 `navigator.clipboard` + `execCommand('copy')` 双重兜底，非 HTTPS 内网/IP 访问同样稳定。

### 7. 代理池、内置二跳链式代理与运维安全
- **内置单进程二跳链式代理**：支持本地 Clash/Mihomo 第一跳中转多条海外住宅代理，带 60s 坏节点自动冷却，一键启动并写入代理池，服务重启后自动拉起。
- **系统配置与测活**：支持模拟地区、并发数、重试次数、超时、自定义 UA、Sentinel SDK 版本与 PoW 尝试次数、代理池并发测活。
- **管理员鉴权与热备份**：`auth_server.py` 提供基于 Cookie HMAC 的管理员密码保护；支持 SQLite 在线 `.backup()` 热备份一键下载 `.db` 快照。

---

## 快速开始

### 环境要求
- **Python 3.10+**（推荐 3.11 / 3.12 / 3.13）
- **Node.js 18+**（用于协议登录的 Sentinel 运行时）
- 支持 **Windows** 与 **Linux / macOS**

### 1. 克隆仓库并安装依赖

#### Linux / macOS
```bash
git clone https://github.com/maile456/gpt-bindflow.git
cd gpt-bindflow
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

#### Windows (PowerShell)
```powershell
git clone https://github.com/maile456/gpt-bindflow.git
cd gpt-bindflow
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. 配置环境变量（`.env`）

复制模板文件为 `.env`（`.env` 已被 `.gitignore` 忽略，请勿提交到仓库）：

```bash
cp .env.example .env
```

按需编辑 `.env`：

```env
# 服务监听地址与端口（推荐 5065，避免 Chrome/Edge 拦截 5060 非安全端口）
HOST=0.0.0.0
PORT=5065

# WebUI 管理员密码（留空则不启用登录校验）
WEBUI_PASSWORD=your_strong_admin_password

# 可选：自定义 Cookie 签名密钥（留空则每次重启自动随机生成）
WEBUI_SECRET_KEY=replace_with_random_hex_string

# 可选：半价开 Plus 充值接口地址（也可在 WebUI 系统配置中填写）
PH5_API_BASE=https://your-recharge-api.example.com

# 可选：外部配套 src 模块根目录（项目已内置 ./src，通常留空即可）
BINDFLOW_FETCHER_ROOT=

# 可选：联动 5015 接码机目录（用于自动读取其 .env 密码）
BINDFLOW_SMS_RECEIVER_ROOT=
```

#### 环境变量说明

| 变量名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `HOST` | `0.0.0.0` | WebUI 监听地址 |
| `PORT` | `5060` | WebUI 监听端口（**强烈建议改为 `5065`**，避免浏览器 `ERR_UNSAFE_PORT`） |
| `WEBUI_PASSWORD` | 空（不鉴权） | 管理员控制台登录密码 |
| `WEBUI_SECRET_KEY` | 随机生成 | 管理员登录 Cookie 的 HMAC 签名密钥 |
| `PH5_API_BASE` | 空 | 半价开 Plus 充值接口地址（不填时可在 WebUI 设置页动态保存） |
| `BINDFLOW_FETCHER_ROOT` | 自动探测 `./src` | 外部配套 `src/` 根目录；仓库已内置 `./src`，一般无需配置 |
| `BINDFLOW_SMS_RECEIVER_ROOT` | 空 | 外部 5015 接码机（[codex-auto-sms-receiver](https://github.com/maile456/codex-auto-sms-receiver)）目录，用于联动时自动读取其 `.env` 密码 |

### 3. 启动 WebUI 工作台

```bash
# Linux / macOS
.venv/bin/python auth_server.py

# Windows
.\.venv\Scripts\python.exe auth_server.py
```

启动后访问：`http://127.0.0.1:5065`（按你设置的 `PORT` 访问）。

#### 可选：独立命令行批量换绑模式（Windows PowerShell）

如果只需要纯命令行执行独立邮箱换绑，也可以直接使用 `run.ps1`：

```powershell
.\run.ps1 -SourceFile .\login.txt -TargetFile .\change.txt -Concurrency 3
```

### 4. Linux systemd 后台常驻示例

```ini
[Unit]
Description=GPT BindFlow Workbench
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/gpt-bindflow
ExecStart=/opt/gpt-bindflow/.venv/bin/python /opt/gpt-bindflow/auth_server.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

---

## 输入与导出格式参考

| 用途 | 格式 |
| :--- | :--- |
| 导入源账号 | `原邮箱----密码----BASE32_2FA密钥` |
| 导入 Outlook 邮箱池 | `新邮箱----邮箱密码----client_id----refresh_token` |
| 导入 iCloud 邮箱池 | `新邮箱----https://icloud.mida.vip/messages/...` |
| 默认六段式发货导出 | `新邮箱----密码----新2FA----邮箱密码----client_id----refresh_token` |
| 精简三段式导出 | `新邮箱----密码----新2FA` |

---

## 项目目录结构

```text
gpt-bindflow/
├── auth_server.py          # 主入口：管理员登录鉴权、路由挂载与链式代理自启
├── server.py               # 独立换绑底层 FastAPI 服务
├── workbench_db.py         # SQLite WAL 持久化（账号 / 双邮箱池 / CDK 池 / 配置）
├── workbench_engine.py     # 全链路引擎（换绑流水线、优惠探查、半价开 Plus、5015 联动）
├── workbench_api.py        # /api/wb/* REST API、收件箱、热备份、CSV 对账单
├── runtime_paths.py        # 跨平台路径解析器（自动解析 ./src 与外部配套服务）
├── change_email_cli.py     # 独立命令行换绑客户端
├── run.ps1                 # Windows PowerShell 一键命令行启动脚本
├── static/
│   └── index.html          # 暗色玻璃风一体化前端工作台
├── src/                    # 内置核心协议引擎（登录 / Sentinel / TOTP / 换绑 / 代理链 / PH5 客户端）
│   ├── protocol_login.py   # ChatGPT 协议登录与 Session 获取
│   ├── rebind.py           # 换绑 2FA、清对话、全设备登出编排
│   ├── chatgpt_ops.py      # ChatGPT 账号接口操作封装
│   ├── sentinel.py         # Sentinel PoW 与风控头生成
│   ├── fingerprint.py      # 浏览器 TLS / 请求指纹配置
│   ├── ph5_client.py       # OpenAPI v1 / PH5 半价 Plus 充值与优惠资格检查客户端
│   ├── proxy_chain.py      # 内置单进程二跳链式代理管理器
│   ├── proxy_router.py     # 代理池轮询与冷却路由
│   ├── codex_linker.py     # 5015 接码机联动客户端
│   ├── totp.py             # TOTP 验证码与密钥解析
│   └── config.py           # 线程安全配置加载器
├── backend_runtime/        # 独立换绑协议运行时与邮箱取码提供器
├── tools/                  # 协议登录、邮箱取码与换绑脚本工具
├── tests/                  # 单元测试（pytest）
├── .env.example            # 环境变量配置模板
└── requirements.txt        # Python 依赖清单
```

---

## 常见问题

1. **浏览器打开提示 `ERR_UNSAFE_PORT`？**
   Chrome / Edge 默认阻止访问 `5060`（SIP 端口）。请在 `.env` 中设置 `PORT=5065` 后重启服务。
2. **半价开 Plus 提示未配置充值接口？**
   仓库已移除默认充值地址，请在 `.env` 中配置 `PH5_API_BASE`，或在 WebUI「系统配置 → 原生半价开 Plus 充值接口」中填写你的接口地址并保存。
3. **运行测试**
   ```bash
   pytest tests/
   ```

---

## 安全与免责声明

- `.env`、`data/`、`*.db*`、`*.log`、`login.txt`、`change.txt` 均已加入 `.gitignore`，请勿将包含真实账号凭证、卡密或数据库的文件提交至公开仓库。
- 本项目仅供个人合法账号管理与自动化研究使用，请遵守相关平台服务条款。
