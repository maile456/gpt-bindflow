# GPT BindFlow · 全链路一体化账号换绑与运营工作台

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-WAL%20Mode-003B57?logo=sqlite&logoColor=white)
![Protocol](https://img.shields.io/badge/Mode-Pure%20Protocol-8B5CF6)

**GPT BindFlow** 是一套面向 ChatGPT / Codex 账号资产的**全链路纯协议自动化工作台**，集成了**协议换绑邮箱、换绑 2FA 并踢出旧设备、Web Session 获取与秒级刷新、全套餐优惠计划探查、原生半价 Plus CDK 充值、接码机联动与 Codex OAuth 凭证同步、以及六段式防重出货管理**。

---

## 核心流水线架构

采用严格互斥的 **3 阶段漏斗工作流**，每个账号所处阶段一目了然：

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
│  原生半价开 Plus (PH5)      │  → 原子锁卡 → 失效自动跳过 → 充完自动同步到期日
└─────────────┬──────────────┘
              │  可选充完自动送接码机队列
              ▼
┌────────────────────────────┐
│  ③ Plus 成品库              │  子状态筛选：已接码未导 / 待接码 / 未导出 / 已导出
│  接码联动 → 同步 Codex → 出货 │  → 自动拉回接码成本 & Codex JSON → 六段式一键出库
└────────────────────────────┘
```

---

## 核心功能一览

### 1. 严格顺序换绑流水线（先换邮箱 → 再换 2FA → 拿最新 Session）
- **纯协议登录与自愈**：登录自动识别密码 + TOTP 通道，绕开旧邮箱二次验证；遇到 `email_already_linked` 冲突时自动标记并从选定池切换下一条可用新邮箱重试。
- **硬拦截防误触**：后端强制校验必须先完成换绑邮箱（`email_rebound=1`），才允许执行换 2FA，杜绝顺序错乱。
- **彻底隔离原号商**：换绑全新 2FA TOTP 密钥的同时，支持自动清空历史对话并全设备登出（Logout All）。
- **1 秒刷新 Session**：支持用 Cookie 秒级刷新最新 `accessToken` 与套餐状态，无需重新走完整登录。

### 2. 微软 Outlook / iCloud 双新邮箱库存池
- **独立双池管理**：折叠式导入面板，将 **微软 Outlook（四段式 OAuth2）** 与 **iCloud（HME 分享链接）** 分池独立管理，换绑时自由指定使用哪个池或自动混用。
- **Outlook 原生取码**：支持 `邮箱----密码----client_id----refresh_token` 四段式卡密，内置 `IMAP XOAUTH2`（主）+ `Graph API`（备）双通道自动收 6 位验证码。
- **iCloud 智能适配**：自动识别 `icloud.mida.vip/messages/...` 等 SPA 分享链接并转换为 JSON 取码接口，同时自动解析有效期。
- **完整邮箱管理**：支持站内一键打开收件箱看邮件与高亮验证码、批量并发测活、单条复制原卡密、恢复可用、清理已用/失效/冲突。

### 3. 全套餐优惠计划探查（不限于半价）
- 基于 `/backend-api/accounts/check/v4-2023-04-27` 自动解析 `eligible_promo_campaigns` 下的**全部活动**，覆盖 **Plus / Go / Pro / Pro Lite / Team / Business** 的折扣比例、持续月数、免费试用天数、立减金额与 `campaign_id`。
- 拿完 Session 自动触发探测，也支持单号/批量手动重探（遇 401 自动尝试 1s 刷 Cookie 后重试）。

### 4. 原生半价开 Plus 与内置 CDK 卡密库
- **弹窗式 CDK 卡密库**：主工作台工具栏一键弹出管理（无需切页），支持批量去重导入、批量测活、按状态筛选（可用 / 使用中 / 已使用 / 已失效）、单条复制与清理。
- **并发充值与限额控制**：支持自定义本次开通数量（如仅开前 N 个）或全开；原子锁定 CDK，遇到已用/无效卡密自动切换下一张（最多重试 3 次），开通成功后自动刷新 **Plus 到期日期**。

### 5. 接码机联动（Codex Auto SMS Receiver）与 Codex 凭证同步
- **一键推送并自动入队**：支持批量/单号推送至接码机并自动提交接码队列，支持「充完 Plus 自动送接码」开关。
- **实时进度与日志同步**：前端后台每 5 秒自动静默轮询接码状态，实时更新每号接码阶段、报错原因、接码费用（`$USD / ¥CNY`）与顶部均摊成本，并自动追加进账号运行日志。
- **Codex OAuth 凭证回传**：自动同步接码机生成的 `codex-<email>-plus.json` 凭证，支持列表胶囊一键复制、单号下载 `.json`、批量导出。

### 6. Plus 成品库出货台与防重导出
- **精准出货保护**：支持「仅导已接码」保护开关，确保只有满足 **已换邮箱 + 已换 2FA + 已开 Plus + 已接码 + 未导出** 的账号才会一键出库。
- **按需提取与出货备注**：支持按 `1 / 3 / 5 / 10 / 全部` 或自定义数量提取，自动写入出货备注并标记「已导 ×N」（支持点击标签或菜单一键切换已导出/未导出）。
- **多格式导出与对账单**：
  - 默认六段式发货：`新邮箱----密码----2FA----邮箱密码----client_id----refresh_token`
  - 精简三段式：`新邮箱----密码----2FA`
  - Web Session JSON / Codex OAuth 凭证 JSON / `sessionToken` / `accessToken`
  - 一键导出 **对账单 CSV**（UTF-8 BOM，含新旧邮箱、套餐、Plus 到期日、CDK、接码状态、接码成本、导出次数、备注）
- **HTTP 环境全兼容复制**：所有复制按钮内置 `navigator.clipboard` + `execCommand('copy')` 双重兜底，非 HTTPS 环境下同样稳定复制。

### 7. 代理池、内置二跳链式代理与运维安全
- **内置单进程二跳链式代理**：支持本地 Clash/Mihomo 第一跳中转多条海外住宅代理，带 60s 坏节点自动冷却，一键启动并写入代理池，服务重启后自动拉起。
- **完整系统配置**：支持协议模拟地区、并发数、重试次数、超时、自定义 UA、Sentinel SDK 版本与 PoW 尝试次数、代理池并发测活。
- **管理员鉴权与热备份**：`auth_server.py` 提供基于 Cookie HMAC 的管理员密码登录保护；支持 SQLite 在线 `.backup()` 热备份一键下载 `.db` 快照。

---

## 快速部署

### 环境要求
- Python 3.10+（推荐 3.11）
- Node.js（用于 Sentinel 运行时）
- Linux / Windows 均可运行

### 1. 安装依赖

```bash
git clone https://github.com/maile456/gpt-bindflow.git
cd gpt-bindflow
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install pyotp curl_cffi
```

### 2. 配置环境变量（`.env`）

在项目根目录创建 `.env`（已被 `.gitignore` 忽略，切勿提交到仓库）：

```env
WEBUI_PASSWORD=your_strong_admin_password
WEBUI_SECRET_KEY=replace_with_random_hex_string
BINDFLOW_HOST=0.0.0.0
BINDFLOW_PORT=5065
```

> **提示**：请避免使用 `5060` 端口（Chrome/Edge 将 `5060` 视为 SIP 非安全端口并拦截 `ERR_UNSAFE_PORT`），推荐使用 `5065`。

### 3. 启动服务

```bash
# 直接启动（带管理员密码保护 + 全链路工作台）
.venv/bin/python auth_server.py
```

#### systemd 后台常驻示例（Linux）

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

---

## 项目核心文件结构

```text
gpt-bindflow/
├── auth_server.py         # 管理员登录鉴权入口、中间件与链式代理自启
├── workbench_db.py        # SQLite WAL 持久化（账号 / 双邮箱池 / CDK 池 / 配置）
├── workbench_engine.py    # 换绑流水线、优惠探查、原生半价开 Plus、5015 联动引擎
├── workbench_api.py       # /api/wb/* REST API、收件箱、热备份、CSV 对账单
├── static/index.html      # 暗色玻璃风一体化前端工作台
├── backend_runtime/       # 底层换绑协议运行时
├── tools/                 # 协议登录、邮箱取码与换绑核心工具
└── requirements.txt       # Python 依赖清单
```

---

## 安全与免责声明

- `.env`、`data/`、`*.db*`、`*.log` 均已加入 `.gitignore`，请勿将包含账号凭证或数据库的文件提交至公开仓库。
- 本项目仅供个人合法账号管理与自动化研究使用，请遵守相关服务条款。
