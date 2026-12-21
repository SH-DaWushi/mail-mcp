# mail-mcp · 只读邮箱 MCP 服务

在 Windows 上，让支持 **MCP stdio** 的客户端按需检索邮件、整理联系人时间线或汇总某段时间的往来。使用 EWS 还可以查日历。账号和密码由你在本机浏览器里输入，不需要交给模型。

**不发信，不删除、不移动邮件，不主动标记已读。** SMTP 只验证登录，单独配置 SMTP 无法收信。只读限制的是邮箱操作，不代表邮件内容不会进入模型。接入前请确认客户端和模型获准处理这些邮件，见[安全说明](SECURITY.md)。

## 选哪种协议？

| 协议 | 可以查询 | 服务器设置示例（请换成服务商给出的实际值） |
| --- | --- | --- |
| EWS | Exchange 邮件、文件夹、日历、联系人相关邮件与日程 | HTTPS 自动发现，或 `https://mail.example.com/EWS/Exchange.asmx` |
| IMAP | 收件箱、已发送、其他文件夹、未读邮件、搜索和时间线 | `imap.example.com`，SSL/TLS 993 或 STARTTLS 143 |
| POP3 | 服务器仍保留的收件箱邮件、搜索和时间线；不提供未读状态、已发送或日历 | `pop.example.com`，SSL/TLS 995 或 STARTTLS 110 |
| SMTP | 仅验证登录；可独立使用，也可随收件协议验证同一账号 | `smtp.example.com`，SSL/TLS 465 或 STARTTLS 587 |

优先选择能满足需求的收件协议，不需要验证 SMTP 就不用勾选。每个数据目录只保存**一个账户**，不支持同时聚合多个邮箱。服务商必须允许所选协议及密码或应用专用密码（授权码）登录。仅支持 OAuth 2.0 或要求交互式多因素认证的环境不能直接使用；不要为此关闭多因素认证。

## Windows x64 发行版（推荐）

从 [Releases](https://github.com/SH-DaWushi/mail-mcp/releases/latest) 下载名称以 `-windows-x64.zip` 结尾的发行包，不要下载下方的 Source code。核对发布页 SHA-256 后解压。**无需安装 Python**，不要只复制 EXE。用户配置与日志在用户目录，程序目录不需要用户写权限。

| 文件 | 用途 |
| --- | --- |
| `mail-mcp.exe` | 直接作为 MCP stdio 命令；已内置协议代码、认证页面及只读规则。 |
| `_internal/` | 随附运行库，必须保留并与 EXE 一同保护，启动时无需临时解包。 |
| `mail-mcp.json` | 必需，与 EXE 同目录。默认 `interactive` 允许用户选协议；企业部署改用 `managed` 锁定连接，见[部署指南](docs/deployment.md)。不填账号密码。 |
| `logo.svg` | 替换为企业标志，也可在同一目录放置优先显示的 `logo.png`。 |

在解压后的程序目录打开 PowerShell：

```powershell
Get-FileHash .\mail-mcp.exe -Algorithm SHA256
.\mail-mcp.exe --check-config
.\mail-mcp.exe --selftest
.\mail-mcp.exe --setup
```

`--check-config` 检查部署配置，`--selftest` 做离线自检，均不会连接邮箱。`--setup` 在本机浏览器打开一次性认证页。企业上线前，由管理员保护程序、配置和宿主 MCP 启动项，普通用户仅可读取、执行。编译不能防止有写权限的进程替换程序，也不能隔离同一 Windows 用户下的其他软件。

1. 在自动打开的本机页面选择协议，输入完整邮箱地址、登录账号和密码或应用密码。例如邮箱可填 `name@example.com`，登录账号以服务商要求为准。不要把密码粘贴到对话、命令行或 MCP 配置。
2. 核对主机名、端口和加密方式。交互模式下可展开**服务器设置**；受管模式下由管理员指定目标。EWS 支持 NTLM、Basic 和 Digest，自动发现仅限交互模式。IMAP 如无法识别已发送文件夹，可指定实际名称，例如 `Sent`。
3. 选择**验证并保存**。如同时勾选 SMTP，两个服务都必须验证通过。成功后才用 Windows DPAPI 加密保存凭据。失败可在原页修正；页面超时或刷新后请重新发起。看到成功提示后关闭页面即可。

![本机邮箱登录页：选择协议、输入账号并核对服务器设置](docs/login.png)

[管理员锁定的登录页](docs/managed.png) · [IMAP + SMTP 配置示例](docs/imap.png) · [窄屏布局](docs/mobile.png)

## 接入 MCP 客户端

在安装目录运行下面的命令，得到可执行程序的绝对路径：

```powershell
(Resolve-Path .\mail-mcp.exe).Path
```

把示例 `command` 换成上面输出的路径，JSON 内的反斜杠要写成 `\\`。合并到客户端已有的 `mcpServers` 中，保存后重启该连接。若客户端使用表单，传输方式选 **stdio**，命令填实际路径，参数留空。不需要另开终端运行服务器，也不要把 `--setup` 作为常驻启动参数。

```json
{
  "mcpServers": {
    "mail-mcp": {
      "command": "C:\\Program Files\\mail-mcp\\mail-mcp.exe",
      "args": []
    }
  }
}
```

使用完成登录时的同一 Windows 用户和数据目录。先调用 `credential_status` 查看本机状态，再调用 `verify_connection` 验证连通性；两者都不会自动打开浏览器。若尚未登录，可显式调用 `setup_credential`。交互式登录可能超过客户端等待时间，遇到超时请改用终端的 `--setup`。

### 可以这样问

| 需求 | 客户端调用的工具 |
| --- | --- |
| “列出最近 5 封收件箱邮件，先只展示主题。” | `list_inbox(limit=5)` |
| “查找主题和内容与项目周报相关的邮件。” | `search_mail`，再按需用 `get_message` 读取单封 |
| “整理这周与某位联系人有关的往来，注明信息缺口。” | `person_timeline` |
| “按天汇总最近的邮件和可用日程。” | `timespan_digest`，日历仅 EWS 支持 |

其他工具包括 `list_sent`、`list_folders`、`list_folder`、`list_calendar`。用 `readonly_policy` 和 `security_policy` 查看策略，用 `selftest_readonly` 做离线检查。发行版 `configure` 只能查看脱敏配置，不能写入部署地址。向模型要求“只展示主题”仅限制展示方式，不保证工具只返回主题。

**结果可能不完整。** 若响应标记 `truncated`，不要把未命中当作邮件不存在。请缩小查询范围，并在需要完整记录时回到邮箱核对。

- EWS 的日历查询、人员时间线和时段汇总最多扫描前 500 条日历事件。若 `calendar_truncated` 为真，请缩小时间窗口；`list_calendar` 不接受 `offset >= 500`。按人或时间段聚合时，`mail_limit` 是收件箱和已发送邮件合计上限，`mail_truncated` 表示邮件部分被截断。
- IMAP 每个文件夹最多扫描 1,000 封候选邮件；POP3 最多扫描 200 封，依赖服务器支持 UIDL、LIST 和 TOP，日期来自邮件头。两者单封原始邮件读取上限为 2 MiB，单次查询有 16 MiB 的读取预算。
- 大邮箱的无筛选列表超过扫描预算时，按 IMAP UID 或 POP3 序号倒序分页，见 `order_by` 与 `warnings`。搜索和汇总仍按日期排序，超限会标记 `truncated`。
- 各协议均不向模型提供附件文件内容。

## 配置、换号与排错

默认数据目录为 `%APPDATA%\mail-mcp`，不会自动查找或迁移其他项目的配置。修改环境变量后请重启 MCP 进程。若用终端登录并用客户端查询，确保两边使用相同的 `MAIL_MCP_HOME`；建议使用仅当前用户可访问的绝对路径，放在源码和同步目录之外。

| 环境变量 | 行为 |
| --- | --- |
| `MAIL_MCP_HOME` | 指定独立数据目录。换目录后需重新登录。 |
| `MAIL_MCP_AUTO_SETUP=0` | 只关闭查询时的自动弹窗，仍可显式执行 `--setup` 或调用 `setup_credential`。默认在读取时遇到缺少凭据或认证失效会自动发起一次登录。 |
| `MAIL_MCP_NO_BROWSER=1` | 禁止所有弹窗，包括显式登录。适合已完成配置的无人值守客户端。需重新登录时，在允许浏览器的交互式会话操作。 |
| `MAIL_MCP_PRIVATE_SUBJECTS` | JSON 字符串数组，按不区分大小写的字面子串额外匹配密件主题。不能关闭内置的 `[密]`、`【密】` 规则。 |

例如，在上面 `mail-mcp` 对象中加入以下 `env` 字段（与 `args` 之间加逗号），禁止自动弹窗并增加两条密件标记：

```json
{
  "env": {
    "MAIL_MCP_AUTO_SETUP": "0",
    "MAIL_MCP_PRIVATE_SUBJECTS": "[\"内部限定\",\"Project X\"]"
  }
}
```

额外规则不设置或设为 `[]` 表示只用内置规则。空字符串、空白项、非字符串项和无效 JSON 会导致密件判断报错，不返回正文。匹配的邮件或日程会保留标题及部分元数据；标题本身仍可能泄密。

- **换号或更新密码**：重新运行 `--setup`。要删除已保存的凭据，调用 `clear_credential`，并用 `credential_status` 复核。清除本机记录不会撤销服务商处的应用密码，也不会删除客户端历史。
- **无法连接**：先向管理员核对协议、服务器地址、证书和网络。EWS 自动发现失败时可填写经管理员确认的 HTTPS 服务地址。不要通过关闭证书验证来排错。
- **已验证 SMTP 却读不到邮件**：SMTP 登录成功不代表有读取能力。重新配置 EWS、IMAP 或 POP3。
- **更换登录页标志**：替换程序旁的 `logo.svg`，或放入优先显示的 `logo.png`（不超过 1 MiB），重新打开登录页。图片按固有尺寸等比缩放，桌面最大 240 × 86 像素，窄屏最大 150 × 48 像素。网页及脚本内置，不接受外置 HTML 或 JavaScript。

## 开发与分发

源码环境用于开发和复验，不作为企业部署入口。使用 Windows、Python 3.12、FastMCP 3.4.13、exchangelib 5.6.0。直接依赖见 [requirements.txt](requirements.txt)。以下命令运行离线测试并构建 Python wheel（不是企业发行包）：

```powershell
git clone https://github.com/SH-DaWushi/mail-mcp.git
cd mail-mcp
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m pip wheel --no-deps . -w dist
Get-ChildItem .\dist\mail_mcp-*.whl | ForEach-Object { .\.venv\Scripts\python.exe -m zipfile -l $_.FullName }
```

### 生成 Windows 发行包

另建只含构建依赖和运行依赖的 Python 3.12 x64 虚拟环境，不要在其中安装 `mail-mcp` 自身。构建产物位于仓库外的 `../mail-build`。在源码目录运行：

```powershell
py -3.12 -m venv .venv-build
$py = '.\.venv-build\Scripts\python.exe'
& $py -m pip install -r requirements.txt -r packaging/requirements-build.txt
& $py -I build_windows.py
& $py -I package_release.py
& $py tests/smoke_exe.py (Resolve-Path ..\mail-build\dist\mail-mcp\mail-mcp.exe).Path
```

运行验收使用临时副本，不要用企业正式配置或真实邮箱做自动测试。程序使用 PyInstaller 目录模式的控制台入口，保留 MCP 的标准输入输出；不会为解包而启动额外的工作进程。只发布经过验证的 ZIP 与校验值，不发布构建缓存或开发环境。

本项目在已有邮件连接器基础上修改为独立的多协议 MCP 服务，按 [Apache License 2.0](LICENSE) 分发；原组件许可声明保留在 [NOTICE](NOTICE)。

独立版本的新增和修改部分署名 `SH-DaWushi`（2026）。认证页使用相同署名；如需替换品牌图片，可使用已获授权的 SVG 或 PNG。
