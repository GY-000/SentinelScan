"""
SentinelScan - Web 漏洞自动化扫描平台
Flask 主程序入口
"""
import os
import uuid
import json
import threading
import yaml
from typing import Optional, Dict, List
from datetime import datetime
from flask import Flask, request, jsonify, render_template, send_from_directory

from scanner.port_scanner import scan as port_scan
from scanner.sql_injection import scan as sql_scan
from scanner.xss_detector import scan as xss_scan
from scanner.dir_bruteforce import scan as dir_scan
from scanner.reporter import generate_report

# ---------- 初始化 ----------
app = Flask(__name__)
app.secret_key = os.urandom(24).hex()

# 加载配置
CONFIG_PATH = os.path.join(os.path.dirname(__file__), "config.yaml")
with open(CONFIG_PATH, "r", encoding="utf-8") as f:
    config = yaml.safe_load(f)

SCAN_CONFIG = config.get("scan", {})
DEFAULT_THREADS = SCAN_CONFIG.get("threads", 10)
DEFAULT_TIMEOUT = SCAN_CONFIG.get("timeout", 5)
MAX_PORTS = SCAN_CONFIG.get("max_ports", 1024)

# 任务存储（内存中）
tasks: Dict[str, Dict] = {}
tasks_lock = threading.Lock()


# ---------- 路由 ----------

@app.route("/")
def index():
    """首页 - 扫描表单"""
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def start_scan():
    """发起扫描 - 异步执行"""
    data = request.get_json()
    target = data.get("target", "").strip()
    modules = data.get("modules", [])

    if not target:
        return jsonify({"error": "请输入目标 URL 或 IP"}), 400
    if not modules:
        return jsonify({"error": "请至少选择一个扫描模块"}), 400

    # 自动补全协议
    if "://" not in target:
        target = "http://" + target

    task_id = uuid.uuid4().hex[:12]

    with tasks_lock:
        tasks[task_id] = {
            "target": target,
            "modules": modules,
            "status": "running",
            "progress": 0,
            "results": {},
            "started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }

    # 异步执行扫描
    thread = threading.Thread(target=_run_scan, args=(task_id, target, modules), daemon=True)
    thread.start()

    return jsonify({"task_id": task_id, "status": "started"})


@app.route("/status/<task_id>")
def scan_status(task_id: str):
    """查询扫描进度"""
    with tasks_lock:
        task = tasks.get(task_id)
    if not task:
        return jsonify({"error": "任务不存在"}), 404
    return jsonify({
        "task_id": task_id,
        "status": task["status"],
        "progress": task["progress"],
        "target": task["target"],
        "modules": task["modules"],
    })


@app.route("/report/<task_id>")
def view_report(task_id: str):
    """查看扫描报告"""
    with tasks_lock:
        task = tasks.get(task_id)
    if not task:
        return jsonify({"error": "任务不存在"}), 404
    if task["status"] != "completed":
        return jsonify({"error": "扫描尚未完成"}), 400

    report_path = task.get("report_path", "")
    if not report_path or not os.path.exists(report_path):
        return jsonify({"error": "报告文件不存在"}), 404

    return send_from_directory(
        os.path.dirname(report_path),
        os.path.basename(report_path),
        mimetype="text/html",
    )


# ---------- 扫描执行 ----------

def _run_scan(task_id: str, target: str, modules: List[str]):
    """后台执行扫描任务，逐个模块调用"""
    total = len(modules)
    all_vulns = []
    open_ports = None
    found_dirs = None

    for idx, module in enumerate(modules):
        _update_progress(task_id, int((idx / total) * 100))

        try:
            if module == "port":
                _update_status(task_id, f"端口扫描中...")
                open_ports = port_scan(target, port_range=(1, MAX_PORTS), timeout=DEFAULT_TIMEOUT)

            elif module == "dir":
                _update_status(task_id, f"目录枚举中...")
                found_dirs = dir_scan(target, threads=DEFAULT_THREADS, timeout=DEFAULT_TIMEOUT)

            elif module == "sqli":
                _update_status(task_id, f"SQL 注入检测中...")
                sqli_results = sql_scan(target, threads=DEFAULT_THREADS, timeout=DEFAULT_TIMEOUT)
                all_vulns.extend(sqli_results)

            elif module == "xss":
                _update_status(task_id, f"XSS 检测中...")
                xss_results = xss_scan(target, threads=DEFAULT_THREADS, timeout=DEFAULT_TIMEOUT)
                all_vulns.extend(xss_results)

        except Exception as e:
            # 单个模块失败不影响整体
            all_vulns.append({
                "risk": "信息",
                "type": "扫描异常",
                "detail": f"模块 {module} 执行出错: {str(e)}",
            })

    _update_progress(task_id, 95)
    _update_status(task_id, "生成报告中...")

    # 生成报告
    reports_dir = os.path.join(os.path.dirname(__file__), "reports")
    try:
        report_path = generate_report(
            target=target,
            scan_time=tasks[task_id]["started_at"],
            modules=modules,
            all_vulns=all_vulns,
            open_ports=open_ports,
            found_dirs=found_dirs,
            output_dir=reports_dir,
        )
    except Exception as e:
        report_path = ""
        all_vulns.append({
            "risk": "信息",
            "type": "报告生成异常",
            "detail": f"报告生成失败: {str(e)}",
        })

    with tasks_lock:
        tasks[task_id]["status"] = "completed"
        tasks[task_id]["progress"] = 100
        tasks[task_id]["results"] = {
            "vulns": all_vulns,
            "open_ports": open_ports,
            "found_dirs": found_dirs,
        }
        tasks[task_id]["report_path"] = report_path


def _update_progress(task_id: str, progress: int):
    """更新任务进度"""
    with tasks_lock:
        if task_id in tasks:
            tasks[task_id]["progress"] = progress


def _update_status(task_id: str, msg: str):
    """更新任务状态描述"""
    with tasks_lock:
        if task_id in tasks:
            tasks[task_id]["status"] = msg


# ---------- 启动 ----------

if __name__ == "__main__":
    os.makedirs(os.path.join(os.path.dirname(__file__), "reports"), exist_ok=True)
    print("[SentinelScan] 服务启动: http://127.0.0.1:5000")
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
