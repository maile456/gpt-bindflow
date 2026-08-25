# 独立邮箱换绑

此目录现在包含登录、自动读取邮箱验证码、换绑邮箱、轮询、结果展示和批量导出的完整运行链路。界面与协议流水线合并在同一个本机服务 `9876` 中，不再调用上级目录的 `python-register`、工作区根目录的 `tools`，也不再需要单独启动 `8765` 后端。

普通结果导出只包含脱敏的登录/换绑状态；可选的“完整凭证导出”只在任务提交时明确打开后生成，内容包含换绑成功账号的 `access_token`。密码、TOTP、验证码和邮箱取码地址不会进入状态快照或普通日志。

## 输入

登录文件每行：

```text
邮箱----密码----BASE32_TOTP_SECRET
```

换绑文件每行：

```text
邮箱----HTTP(S)取码地址
```

两份文件按行配对。源邮箱登录验证码由后端按本机邮箱服务读取；换绑文件中的地址用于读取目标邮箱验证码。

若登录流程额外要求源邮箱验证码，默认读取：

```text
http://127.0.0.1:3211/api/mail/latest?email={email}
```

可以用环境变量 `ACCOUNT_PIPELINE_SOURCE_OTP_URL_TEMPLATE` 覆盖该模板；模板中保留 `{email}` 占位符即可。

## 运行环境

- Python 3.10 或更高版本
- Node.js（用于随目录迁入的 Sentinel QuickJS 运行时）
- `requirements.txt` 中的 Python 包

`run.ps1` 会优先使用本目录 `.venv`，否则使用系统 `python`；缺少 Python 包时会按 `requirements.txt` 自动安装。离线环境可先准备 `.venv`，再加 `-SkipDependencyInstall` 启动。

## 启动界面

在项目根目录运行：

```powershell
cd .\standalone-email-change
.\run.ps1
```

启动后打开 `http://127.0.0.1:9876/`。脚本只启动本目录的单一服务，所有运行时代码、静态资源和依赖清单都位于当前目录内。

## 命令行执行

把两个文件放在本目录后运行：

```powershell
cd .\standalone-email-change
.\run.ps1 -SourceFile .\login.txt -TargetFile .\change.txt
```

通过启动脚本也可以直接保存完整导出：

```powershell
.\run.ps1 -SourceFile .\login.txt -TargetFile .\change.txt -CredentialExportFormat csv
```

也可以直接运行：

```powershell
python .\change_email_cli.py --source-file .\login.txt --target-file .\change.txt
```

参数只保留登录/取码/换绑/轮询所需的并发、OTP 等待时间、轮询间隔和请求超时。`--json` 输出最终脱敏结果；默认结果写入 `logs/`。不带 `SourceFile` 和 `TargetFile` 调用 `run.ps1` 时只启动界面。

任务出现结果后，点击“导出 CSV”或“导出 JSON”即可批量下载当前任务的全部结果。导出接口为：

```text
GET /api/account-pipeline/runs/{run_id}/export?format=csv
GET /api/account-pipeline/runs/{run_id}/export?format=json
```

## 换绑后的 access_token

任务在换绑验证返回 `changed` 后，会用本次登录创建的会话重新读取 `/api/auth/session`。若服务端返回新值，状态中的 `credential_refresh_status` 为 `refreshed`；若刷新端点暂时没有新值但登录 token 仍可用，则标记为 `login_token`。原始 token 和用于重建新账号凭证的密码/TOTP 只保存在该任务的内存白名单中，直到任务被清理。

网页会自动提交 `access_token_export: true`。任务完成并且至少有一条 token 时，结果区会启用：

```text
完整 CSV（含 access_token）
完整 JSON（含 access_token）
```

对应接口为：

```text
GET /api/account-pipeline/runs/{run_id}/access-token-export?format=csv
GET /api/account-pipeline/runs/{run_id}/access-token-export?format=json
```

需要 TXT 或只导出一种内容时，在同一路由增加参数：

```text
GET /api/account-pipeline/runs/{run_id}/access-token-export?format=txt&mode=access_token
GET /api/account-pipeline/runs/{run_id}/access-token-export?format=txt&mode=new_account_credentials
```

`mode=access_token` 返回每行一个 token；`mode=new_account_credentials` 返回每行
`新邮箱----密码----TOTP`。`format=json/csv` 在显式 mode 下也只包含所选字段；不传
`mode` 保留旧版四列 JSON/CSV 兼容格式。`/credential-export` 是相同参数的短别名。

命令行使用 `--credential-export-format`：

```powershell
python .\change_email_cli.py --source-file .\login.txt --target-file .\change.txt --credential-export-format csv
python .\change_email_cli.py --source-file .\login.txt --target-file .\change.txt --credential-export-format json
python .\change_email_cli.py --source-file .\login.txt --target-file .\change.txt --credential-export-mode access_token --credential-export-format txt
python .\change_email_cli.py --source-file .\login.txt --target-file .\change.txt --credential-export-mode new_account_credentials --credential-export-format txt
```

`--access-token-export` 是 access_token/JSON 格式的快捷开关。`--credential-export-format`
支持 `none/json/csv/txt`，`--credential-export-mode` 支持 `access_token` 和
`new_account_credentials`。文件写入 `logs/`（或 `--result-dir` 指定的目录）；显式 mode
的 TXT 是一行一条，方便批量导入。该文件等同于登录凭证，应只在本机保存并在使用后按本机凭据管理规则处理。

### 网页 TXT 输出

任务完成后，结果区的“导出内容”下拉框提供两种文本内容：

```text
只要 access_token    每行一个换绑后 access_token
只要新账号凭证       每行：新邮箱----密码----TOTP
```

选择内容后可以直接点击“直接复制”，或点击“下载 TXT”保存批量文本。新账号凭证中的密码和 TOTP 按登录输入中对应源账号的值沿用；如果上游导出接口提供了新凭证字段，则优先采用接口返回值。TXT 文件使用 UTF-8 编码并按任务 ID 命名。原有的脱敏 CSV/JSON 和完整 CSV/JSON 按钮仍可用于需要结构化文件的场景。

## 成功判据

只有以下条件同时满足才返回退出码 `0`：任务终态完成、失败数为零、换绑阶段为 `ok`、结果为 `changed`、服务端验证字段为 `success=true`。邮箱占用、登录错误、验证码超时和验证错误会返回非零结果并保留阶段状态。

修改 `change_email_cli.py`、`server.py` 或 `static/index.html` 后，停止旧进程并重新运行入口即可生效。

## 已迁移的运行组件

- `backend_runtime/`：协议登录、指纹、HTTP 会话、Sentinel、TOTP 校验和内存流水线。
- `tools/`：邮箱验证码轮询及邮箱换绑请求实现的本地副本。
- `server.py`：直接调用内嵌流水线，不经过第二个 HTTP 后端。
- `requirements.txt` 与 `run.ps1`：独立依赖清单和单服务启动入口。

运行产生的状态仅保存在当前进程内存中；脱敏运行记录位于本目录 `data/account_pipeline/web_runs/`，用户主动导出的结果位于 `logs/`。停止服务后可重新启动，但未完成的内存任务不会跨进程恢复。
