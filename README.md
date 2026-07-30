# SentinelScan - Web Vulnerability Scanner

轻量级 Web 漏洞自动化检测平台，支持 SQL 注入、XSS、目录扫描、端口探测，一键生成可视化安全报告。

![screenshot](docs/screenshot.png)

## 功能特性

- **端口扫描** — 1-1024 默认端口范围，多线程并发，自动识别常见服务（HTTP、SSH、MySQL、Redis 等）
- **目录枚举** — 内置 60+ 常用目录字典，多线程并发请求，按 HTTP 状态码返回结果
- **SQL 注入检测** — 覆盖错误回显、永真/永假条件、UNION SELECT、时间盲注四种检测方式
- **XSS 检测** — 8 种反射型 XSS 载荷，包含标准 script、事件触发、属性闭合等向量
- **可视化报告** — 深色主题 HTML 报告，Chart.js 饼图展示漏洞分布，按严重程度排序
- **Web 管理界面** — Flask 后端 + 现代 Web UI，实时进度轮询
- **Docker 一键部署** — 提供 Dockerfile 和 docker-compose.yml

## 技术栈

| 层级 | 技术 |
|------|------|
| 后端 | Python 3.11+ / Flask |
| 前端 | HTML5 / CSS3 / JavaScript (Vanilla) |
| 报告 | Jinja2 模板 + Chart.js CDN |
| 扫描 | Socket 端口探测 / HTTP 请求注入 |
| 部署 | Docker / Docker Compose |

## 快速开始

### 本地运行

```bash
# 1. 克隆项目
git clone https://github.com/yourname/SentinelScan.git
cd SentinelScan

# 2. 创建虚拟环境（推荐）
python -m venv venv
venv\Scripts\activate       # Windows
# source venv/bin/activate  # Linux/macOS

# 3. 安装依赖
pip install -r requirements.txt

# 4. 启动服务
python app.py
```

打开浏览器访问 **http://127.0.0.1:5000**，输入目标 URL，选择扫描模块，点击"开始扫描"。

扫描完成后自动跳转到可视化安全报告页面。

### Docker 部署

```bash
# 构建并启动
docker-compose up -d

# 查看日志
docker-compose logs -f

# 停止
docker-compose down
```

访问 **http://localhost:5000** 使用 Web 界面。

## 项目结构

```
SentinelScan/
├── app.py                  # Flask 主程序
├── config.yaml             # 扫描配置（线程、超时、User-Agent）
├── requirements.txt        # Python 依赖
├── Dockerfile              # Docker 镜像
├── docker-compose.yml      # Docker Compose 编排
├── .gitignore
├── scanner/
│   ├── __init__.py
│   ├── port_scanner.py     # TCP 端口扫描
│   ├── sql_injection.py    # SQL 注入检测
│   ├── xss_detector.py     # XSS 反射型检测
│   ├── dir_bruteforce.py   # 目录枚举
│   └── reporter.py         # HTML 报告生成
├── wordlists/
│   └── common_dirs.txt     # 目录字典（60+ 条）
├── templates/
│   ├── index.html          # Web 管理界面
│   └── report_template.html # 报告 Jinja2 模板
├── static/
│   └── style.css           # 样式
└── reports/                # 扫描报告输出目录
```

## 扫描模块说明

### 端口扫描 (`port`)
TCP Connect 方式探测目标主机的开放端口，自动识别 20+ 常见服务。可在 `config.yaml` 中调整线程数和端口范围。

### 目录枚举 (`dir`)
基于内置字典对目标 URL 拼接常见路径，检测 HTTP 状态码（200/301/302/403/401）。支持自定义字典路径。

### SQL 注入检测 (`sqli`)
对 URL 的 GET 参数逐一注入 13 种测试载荷：
- 单/双引号闭合 + 错误关键字回显
- `' OR '1'='1` 万能密码
- `UNION SELECT` 列数探测
- `SLEEP(5)` / `WAITFOR DELAY` 时间盲注

### XSS 检测 (`xss`)
对 GET 参数注入 8 种 XSS 载荷，检测响应中是否原样回显：
- `<script>alert('XSS')</script>`
- `<img src=x onerror=alert(1)>`
- `<svg/onload=alert(1)>`
- HTML 属性闭合注入
- JavaScript 上下文注入

## 配置说明

编辑 `config.yaml` 调整扫描参数：

```yaml
scan:
  threads: 10        # 并发线程数
  timeout: 5         # 请求超时（秒）
  max_ports: 1024    # 端口扫描范围上限
  delay: 0.1         # 请求间隔（秒）

http:
  user_agent: "SentinelScan/1.0 (Security Assessment Tool)"
  follow_redirects: true
  verify_ssl: false
```

## 免责声明

**本工具仅供授权的安全测试和教育用途使用。**

- 未经目标系统所有者明确书面授权，禁止对任何系统进行扫描
- 使用者需自行承担因滥用本工具而产生的一切法律后果
- 作者不对任何非法使用本工具的行为负责

请遵守《中华人民共和国网络安全法》及相关法律法规。

## License

MIT License

Copyright (c) 2024 SentinelScan
