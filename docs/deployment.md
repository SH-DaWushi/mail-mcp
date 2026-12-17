# Windows x64 部署指南：mail-mcp

**个人试用**：从 [GitHub Releases](https://github.com/SH-DaWushi/mail-mcp/releases) 下载 Windows x64 ZIP，核验来源后完整解压，保留默认互动配置，按第 3、4 节检查并登录。用户机器不需要安装 Python。**企业部署**：由管理员完成第 1、2 节，固定邮件服务器并管控 MCP 宿主；日常登录和查询均以普通用户运行。只把 EXE 发给用户、让用户自己维护目录，不具备强制执行企业策略的条件。

本程序是 PyInstaller **onedir 目录版控制台应用**，通过 stdio 提供 **17 个 MCP 工具**，不是常驻 Windows 服务。`mail-mcp.exe` 直接使用同目录的 `_internal` 运行库，不在每次启动时向临时目录解包。每条独立 stdio 连接启动一个主进程，无需另启工作进程。**不能只复制 EXE，也不要移动、改名或混用其他版本的 `_internal`。**

## 1. 管理员安装和验收权限

1. 从可信发布渠道核验版本和散列。可用 `Get-FileHash -Algorithm SHA256 -LiteralPath '.\mail-mcp\mail-mcp.exe'` 与可信清单比对。与程序放在同一可写位置的散列只能帮助检查一致性，不能独立证明来源。若组织要求签名，先按组织流程验证发布者和签名，不要假定发行包已经签名。
2. 用提升权限的部署工具在 `C:\Program Files` 下**新建** `mail-mcp`，检查目录所有者、继承规则和有效权限，再将已核验的文件**复制**进去，使用目标目录权限，不保留下载目录的宽松 ACL。不要直接移动整个用户目录或沿用来源不明的旧目录。保留许可、安全和部署说明。运行文件布局如下：

   ```text
   C:\Program Files\mail-mcp\
     mail-mcp.exe
     _internal\       （完整运行库，保留全部子目录）
     mail-mcp.json
     logo.svg
   ```

3. 用管理员权限维护策略和品牌图。编译版只从实际 EXE 同目录读取固定名称 `mail-mcp.json`，不从工作目录、用户数据目录或 `_internal` 寻找替代文件。登录页优先用同目录 `logo.png`，其次 `logo.svg`，再用内置图；每张外置图不超过 1 MiB。换图不需要重编译，换回 SVG 时注意移除旧 PNG。只使用组织审核过的图片，不要把图标视为身份凭证。
4. 通过资源管理器“属性 → 安全 → 高级 → 有效访问”分别检查安装目录和子项。管理员和 SYSTEM 可维护；普通用户及其所属组仅可读取、列目录和执行，**不能创建、修改、删除、重命名、替换文件或更改权限**。同时检查上级目录不能被这些用户用于替换整个安装目录。可用以下只读命令辅助核查；不能仅看 EXE 的“只读”属性：

   ```powershell
   icacls 'C:\Program Files\mail-mcp' /T
   ```

5. 把最终策略、版本、散列、ACL 和宿主启动配置纳入变更记录。升级时先停止宿主连接，备份已批准的整套文件，核对新版本的配置兼容性，**不要用发行包默认互动配置覆盖受管策略**。重新检查权限并执行第 3 节；失败时保持连接停用，回退到经批准的完整版本和策略。

## 2. 选择一份策略

以下各段是独立的完整 JSON 样例，选择其一保存为 `mail-mcp.json`。示例域名只作说明，部署前请替换为经管理员核准的值。文件为 UTF-8（允许 BOM），上限 64 KiB；不要加注释、重复字段、未知字段、账号、密码、令牌或私钥。端口用整数，开关用布尔值。

### 互动：用户选择协议和服务器

```json
{
  "mode": "interactive",
  "connection": {},
  "email_domains": [],
  "private_subjects": []
}
```

`connection` 为空时没有管理员预填。也可填入下方样例的连接对象作为首次设置提示，**提示不锁定端点**。互动模式可由用户选择其他服务器，不能用于强制要求仅向企业端点登录的环境。

### 受管 IMAP：只读收件，默认不验证 SMTP

```json
{
  "mode": "managed",
  "email_domains": ["example.org"],
  "connection": {
    "protocol": "imap",
    "host": "imap.example.org",
    "port": 993,
    "security": "ssl"
  },
  "private_subjects": ["内部限定"]
}
```

受管 IMAP、POP3 或独立 SMTP 必须明确提供 `host`（不含协议和端口）、`port`、`security`。`ssl` 表示连接即使用 TLS；若服务端要求 STARTTLS，需同时改为 `starttls` 和对应端口，例如 IMAP 143。必要时可用 `imap_sent` 指定 IMAP 已发送文件夹名称。

### 受管 EWS：固定 HTTPS 地址，可查日历

```json
{
  "mode": "managed",
  "email_domains": ["example.org", "branch.example.org"],
  "connection": {
    "protocol": "ews",
    "service_endpoint": "https://mail.example.org/EWS/Exchange.asmx",
    "auth_type": "NTLM"
  }
}
```

受管 EWS 不自动发现，必须指定 HTTPS 服务地址，不能在 URL 中嵌入凭据、查询参数或片段。认证方式按服务端要求选择 `NTLM`、`basic` 或 `digest`。若组织仅允许 OAuth 或交互式多因素认证，不要为了兼容而关闭安全要求。

### 受管范围与例外

- `managed` 必须有至少一个允许的邮箱域和完整连接配置。服务器等连接字段由管理员固定，用户在本机页面录入邮箱、登录名和密码。既有保存配置与新策略冲突时需重新设置，不要把旧凭据自动转用到新地址。编译版的 MCP `configure` 不能修改部署策略。
- `email_domains` 只对填写的**邮箱地址**做完整域名的大小写不敏感匹配。写 `example.org`，不加 `@`、通配符、端口或 IP；子域要单列。它既不检查登录名（可与邮箱不同），也不能证明邮箱归属或授权委托关系。服务器必须独立校验身份和目标邮箱访问权限。
- 除非确有验证需求，不启用配套 SMTP。受管收件协议若要启用，在 `connection` 内同时添加 `"smtp_enabled": true`、`"smtp_host": "smtp.example.org"`、`"smtp_port": 587`、`"smtp_security": "starttls"`。**相同凭据也会用于该 SMTP 端点**，两个端点都要经过批准。独立 `smtp` 只验证登录，不能收信或发信，不使用配套字段。
- `private_subjects` 是追加的主题字面子串规则，不替换内置的 `[密]`、`【密】`。命中时限制正文返回，标题等元数据仍可能敏感；漏标邮件可能返回正文。不能用它替代邮箱权限或组织的数据防泄漏措施。

## 3. 先离线检查，再由实际用户登录

以将要运行宿主的**普通 Windows 用户**打开 PowerShell。个人解压试用时将下面的路径换成实际解压路径，宿主中的命令路径也要一起改。默认用户数据目录为 `%APPDATA%\mail-mcp`，与安装目录分离，每个数据目录保存一个账户。

```powershell
$exe = 'C:\Program Files\mail-mcp\mail-mcp.exe'
& $exe --check-config
if ($LASTEXITCODE -ne 0) { throw '部署策略检查失败，停止接入' }
& $exe --selftest
if ($LASTEXITCODE -ne 0) { throw '程序自检失败，停止接入' }
```

核对 `--check-config` 返回的 `ok`、`mode`、`protocol`、`email_domain_count` 和 `private_subject_count`。无协议预填时 `protocol` 可为 `null`；计数不含内置或环境追加规则。缺失或无效的部署配置应拒绝启动（退出码 2），不要改用未受管的副本。`--selftest` 应返回 `all_passed`、`guard_active`、`ui_ready` 和 `dpapi_ready` 均为 `true`。这两项均不能证明真实邮箱连通、服务器归属、授权范围或宿主可信。

在获准的交互式会话中执行 `& $exe --setup`。仅在自己发起的本机浏览器页面核对全部目标服务器并登录；不要在对话、环境变量、命令行或宿主配置中填写密码。登录会实际联系邮件服务器，成功验证后才保存。若宿主禁止弹窗，需在允许浏览器的独立会话中以**相同 Windows 身份和数据目录**完成设置。

## 4. 固定 MCP 宿主并验收

传输选 **stdio**，命令用经批准的 EXE 绝对路径，参数留空，不经过 shell，不依赖 PATH，不传 `--setup`。示例适用于使用 `mcpServers` 的客户端，其他宿主按其配置格式填写相同字段：

```json
{
  "mcpServers": {
    "mail-mcp": {
      "command": "C:\\Program Files\\mail-mcp\\mail-mcp.exe",
      "args": [],
      "env": {
        "MAIL_MCP_AUTO_SETUP": "0",
        "MAIL_MCP_NO_BROWSER": "1"
      }
    }
  }
}
```

重启连接后应看到 **17 个工具**。先调用 `credential_status`（本机检查），再按授权调用 `verify_connection`（实际验证已保存的连接）。未登录时应提示需要凭据；已登录时核对 `connected` 和 `protocol`。不必读取真实邮件来检查工具发现。更新密码或切换账户时重新执行 `--setup`。离职或撤权时在服务端撤销权限，并清除本机凭据和依规处置客户端副本；`clear_credential` 不能撤销服务端授权。

| 控制项 | 实施与边界 |
| --- | --- |
| 启动链 | 由管理员保护宿主的命令、参数、环境、工作目录、插件和连接登记。检查用户级覆盖配置和另行添加服务器的权限。如果用户能把命令指向可写副本，安装目录的 ACL 只能保护原件，无法强制其使用原件。 |
| 环境变量 | `MAIL_MCP_HOME` 仅指定用户数据目录，不切换策略。若覆盖，指定独立、仅该身份可写的本地绝对路径，避免共享或同步目录。`MAIL_MCP_AUTO_SETUP=0` 只关自动弹窗；`MAIL_MCP_NO_BROWSER=1` 连显式设置也禁止。`MAIL_MCP_PRIVATE_SUBJECTS` 只能追加规则；必须执行的规则应写入受保护的策略文件。 |
| 端点与网络 | 编译版忽略 `BROWSER`、`SSL_CERT_FILE`、`REQUESTS_CA_BUNDLE` 等覆盖项，保留代理路由变量，并不隔离全部继承环境。通过受管宿主限定继承环境，核验 DNS、代理、证书信任链和出站访问策略。只允许获批服务和端口，不能仅凭域名字段认定实际网络路径安全。 |
| 数据与身份 | Windows DPAPI 保护落盘凭据，**不隔离同一用户运行的其他进程**。能够调用查询工具的客户端仍有机会读取邮件，模型、日志和缓存可能保留副本。只读工具也不会收窄账户本来的服务端权限。 |

**编译不等于防篡改。** 如需限制运行未经批准的副本，建议结合代码签名、WDAC（应用程序控制）和集中配置审计，先验证 `_internal` 中所有依赖的加载和完整性。仅签名 EXE 不覆盖运行库、旁置 JSON、图片或宿主启动设置。若威胁模型包含同一 Windows 用户下的不可信程序，单靠目录权限、编译和 DPAPI 不够：应另行设计隔离服务身份、最小邮箱权限和有鉴权、审计的调用边界。此发行版不提供这样的服务网关，不应直接将本地 stdio 转发到网络。

## 附：维护者离线回归

仅在可信构建上运行。从可写的源码仓库根目录（不在发行目录内）用 Windows Python 3.12+ 执行，不需要安装 MCP SDK。请预留一份完整运行库的复制空间：

```powershell
py -3.12 .\tests\smoke_exe.py 'C:\Program Files\mail-mcp\mail-mcp.exe'
```

脚本把指定 EXE 和同级 `_internal` 复制到当前工作区下含中文和空格的临时测试目录，自行生成合成策略和独立数据目录，禁止浏览器，结束后清理副本。它检查架构、缺失和错误策略、配置摘要、离线自检，并用两轮、每轮两个并发 stdio 会话检查握手、工具集合、无凭据响应、配置写入拒绝及 EOF 退出。每次启动限时 90 秒，并用 Windows Job 限制和核对每次启动只有一个进程。成功退出码为 0；失败时只报告阶段和错误类别。它不检查原安装目录的真实策略、ACL、邮件内容或网络连通性。
