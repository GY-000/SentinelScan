"""
报告生成器
基于 Jinja2 模板生成可视化 HTML 安全报告
"""
import os
import json
from typing import Optional, Dict, List
from datetime import datetime
from jinja2 import Environment, FileSystemLoader


# 风险等级颜色映射
RISK_COLORS = {
    "严重": "#e74c3c",
    "高危": "#e67e22",
    "中危": "#f1c40f",
    "低危": "#3498db",
    "信息": "#95a5a6",
}

RISK_ORDER = {"严重": 5, "高危": 4, "中危": 3, "低危": 2, "信息": 1}


def _template_path() -> str:
    """获取报告模板目录"""
    return os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates")


def generate_report(
    target: str,
    scan_time: str,
    modules: List[str],
    all_vulns: List[Dict],
    open_ports: Optional[List[Dict]] = None,
    found_dirs: Optional[List[Dict]] = None,
    output_dir: str = "",
) -> str:
    """
    生成 HTML 安全报告
    target: 扫描目标
    scan_time: 扫描开始时间
    modules: 启用的扫描模块列表
    all_vulns: 所有发现的漏洞列表
    open_ports: 开放端口列表（可选）
    found_dirs: 发现的目录列表（可选）
    output_dir: 输出目录
    返回生成的报告文件路径
    """
    env = Environment(loader=FileSystemLoader(_template_path()))
    template = env.get_template("report_template.html")

    # 统计风险分布
    risk_counts = {"严重": 0, "高危": 0, "中危": 0, "低危": 0, "信息": 0}
    for vuln in all_vulns:
        level = vuln.get("risk", "信息")
        risk_counts[level] = risk_counts.get(level, 0) + 1

    # 按严重程度排序漏洞
    sorted_vulns = sorted(
        all_vulns,
        key=lambda v: RISK_ORDER.get(v.get("risk", "信息"), 0),
        reverse=True,
    )

    # 生成报告
    html = template.render(
        target=target,
        scan_time=scan_time,
        modules=modules,
        vulns=sorted_vulns,
        open_ports=open_ports or [],
        found_dirs=found_dirs or [],
        risk_counts=risk_counts,
        total_vulns=len(sorted_vulns),
        total_ports=len(open_ports) if open_ports else 0,
        total_dirs=len(found_dirs) if found_dirs else 0,
        risk_colors=RISK_COLORS,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )

    # 写入文件
    if not output_dir:
        output_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "reports")

    os.makedirs(output_dir, exist_ok=True)
    filename = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    filepath = os.path.join(output_dir, filename)

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(html)

    return filepath
