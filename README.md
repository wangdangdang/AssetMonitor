# asset_monitor · 互联网资产测绘与暴露面监测平台

一个基于 Python 标准库的轻量 Web 平台，用于资产测绘、存活监测、子域名收集、ICP 备案查询与差异化推送。核心服务**零第三方依赖**，只有一个 SQLite 数据库文件，开箱即用。

> 本项目为安全测试/内部资产梳理用途。请仅在**你拥有授权的目标**上使用，并遵守相关法律法规。

---

## 功能

- **多项目管理**：一个公司/目标一个项目，项目按用户隔离（普通用户只看自己的项目）。
- **资产测绘**：集成 FOFA / Shodan 等数据源，按域名 / ICP / 证书 / 公司名采集资产。
- **资产台账**：累计视图，每轮扫描 upsert，消失资产自动标记 offline；支持存活复检（TCP/域名 DNS）。
- **子域名收集**：三档字典（fast 约 60 / standard 约 150 / deep 约 245 前缀 + 二级组合），含 test/dev/uat 等环境词。
- **变更检测**：每轮扫描与上一轮快照对比，报告新增 / 减少 / 变更。
- **域名解析记录**：每轮采集 A / AAAA / CNAME / MX / NS / TXT（主域查全套，子域只查 A/AAAA/CNAME），并与上一轮快照比对，标出新增 / 值变化 / 已消失。
- **IP 与域名分开探测**：基础资产是域名 → 查子域名 + 用域名本身连端口；是 IP → 直接探端口。不拿域名解析出的 IP 去扫（多半是 CDN / 负载均衡，扫了不准）；两者共用同一套端口配置。
- **假资产过滤**：单目标开放端口 ≥ 30 个且占探测端口九成以上，判为防火墙 / CDN 全端口回包设备，整台剔除，避免几千条假资产淹没真结果。
- **ICP 备案查询**（工信部官方库，无需登录）：
  - 自动过滑块验证码（纯像素算法，无需 Docker / 大模型）
  - 按公司名 / 域名 / 备案号查网站 / APP / 小程序 / 快应用
  - 查询结果不去重——接口返回多少条就显示多少条
  - 定时任务：多公司名 × 多类型，每组之间可设查询间隔（防官方限流）
  - Webhook 推送：钉钉 / 企业微信，支持「只推差异」或「每次全量」两种模式
- **Webhook 通知**：钉钉、企业微信机器人推送。
- **安全入口**：宝塔式隐藏入口路径 + 登录鉴权 + 失败锁定；密码 PBKDF2 加盐存储。

---

## 使用流程

数据流只有三步，界面上也是按这个顺序摆的：

1. **加目标（基础资产 / 种子池）**：域名、IP、C 段、公司名，来自 ICP 备案、FOFA 或手工粘贴。它只是「要查的清单」，本身不算资产。
2. **开始收集**：点「开始收集」会先弹**收集预检**——这一轮扫哪些目标、跑哪些阶段、多少端口、预计耗时，确认后才真正跑；端口可以在预检里临时改（只对本轮生效）。
3. **看结果**：本地探测确认的资产进「资产台账」，DNS 记录进「解析记录」，每轮执行的记录进「收集任务」，并自动与上一轮比增减。

四个概念别混：

| 名称 | 是什么 | 从哪来 |
|---|---|---|
| 基础资产（种子池） | 要查的**清单**，不是资产 | ICP 备案 / FOFA / 手工导入 |
| 收集任务 | 每点一次「开始收集」= 一条记录 | 扫描时生成，用于跨轮对比 |
| 资产台账 | **探测结果**，跨轮累计 | 端口 / Web 探测确认后入库 |
| 解析记录 | 域名的 DNS 记录（A / CNAME / MX…） | 每轮「解析记录」阶段采集 |

状态口径：本地探测确认过 = **存活**；只有第三方数据（FOFA / 备案）未探活 = **待验证**；曾经存活、最近一轮没再出现 = **下线**。

---

## 快速开始

### 1. 环境要求

- Python 3.8+（核心平台纯标准库）
- 仅 ICP 备案查询需要第三方包：

```bash
pip install -r requirements.txt
```

### 2. 启动

```bash
python app.py            # 默认 8765 端口
python app.py 9000      # 指定端口
```

首次启动会自动完成：
- 创建 `assets.db`（空库、建表）
- 创建管理员账号（默认 `admin`）
- **生成随机初始密码并在终端打印一次**（登录后请尽快修改）
- 生成随机安全入口路径并在终端打印

浏览器打开终端提示的入口地址（形如 `http://127.0.0.1:8765/<随机入口>`）即可。其他路径一律返回 404。

可用环境变量：
- `ADMIN_USER`：管理员账号，默认 `admin`
- `FOFA_INTERVAL`：FOFA API 调用最小间隔秒数，默认 1.5（防限流封 IP）

### 3. 命令行工具

```bash
python cli.py list                  # 列出项目
python cli.py scan 1                # 对项目 1 跑一轮扫描
python cli.py users                 # 列出用户
python cli.py resetpwd admin 新密码  # 重置密码
python cli.py entry                 # 查看安全入口路径
python cli.py entry reset           # 重置入口路径(旧的立即失效)
```

### 4.  systemd 部署示例（可选）

```ini
[Unit]
Description=Asset Monitor
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/asset_monitor
ExecStart=/usr/bin/python3 /opt/asset_monitor/app.py 8765
Restart=always
MemoryHigh=480M
MemoryMax=560M

[Install]
WantedBy=multi-user.target
```

---

## 配置说明

- **FOFA / Shodan Key、Webhook 地址、扫描参数**等都在 Web 页面的「设置」里填写，存本地 `assets.db`。
- 数据库文件含明文 Key 与配置，请**不要**提交到版本库，并注意文件权限。

---

## 项目结构

```
.
├── app.py              # Web 服务入口(前端 HTML/CSS/JS 内嵌于此)
├── cli.py              # 命令行入口(cron/计划任务用)
├── icp_client.py       # ICP 查询的早期独立客户端(历史保留, 平台实际用 core/icp_query.py)
├── core/
│   ├── store.py        # SQLite 存储层
│   ├── auth.py         # 认证/授权/安全入口
│   ├── pipeline.py     # 扫描主流程编排
│   ├── portscan.py     # 端口扫描 + 服务识别
│   ├── webprobe.py     # Web 探测
│   ├── subdomain.py    # 子域名收集
│   ├── fofa.py         # FOFA API 封装(带限速)
│   ├── shodan_api.py   # Shodan API
│   ├── cdn.py          # CDN 识别
│   ├── osfprint.py     # 操作系统/指纹识别
│   ├── servicecat.py   # 服务分类
│   ├── dnsrec.py       # 域名解析记录采集(A/AAAA/CNAME/MX/NS/TXT)
│   ├── differ.py       # 变更对比
│   ├── recheck.py      # 存活复检
│   ├── resources.py    # 资源/并发限额(按内存)
│   ├── preflight.py    # 启动预检
│   ├── control.py      # 任务控制(启停/并发信号量)
│   ├── notify.py       # Webhook 推送(钉钉/企微 markdown)
│   ├── icp_query.py    # 工信部备案查询 + 滑块识别
│   ├── icp_task.py     # ICP 异步任务编排 + 差异化推送
│   ├── beian.py / beian_import.py   # 备案数据处理/导入
│   ├── targets.py      # 目标解析(IP/域名/C段/公司名 + 阶段开关)
│   ├── webclient.py    # HTTP 客户端封装
│   └── asyncutil.py    # 异步工具
└── requirements.txt    # 仅 ICP 模块所需依赖
```

---

## 数据与安全

- 本仓库**不含**任何真实数据库、账号、资产数据或截图，均为 `.gitignore` 排除。
- 首次运行生成的 `assets.db` 请勿提交、请勿公开。
- 平台默认监听 `0.0.0.0`，**不建议直接暴露公网**；如需公网访问，请置于反向代理 + HTTPS + 访问控制之后。
