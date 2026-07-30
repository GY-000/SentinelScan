"""
端口扫描模块 - TCP Connect 端口探测
支持自定义端口范围，多线程并发扫描，识别常见服务
"""
import socket
import threading
from typing import Optional, Dict, List
from concurrent.futures import ThreadPoolExecutor, as_completed


# 常见端口服务映射
SERVICE_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPC", 135: "RPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    993: "IMAPS", 995: "POP3S", 1080: "SOCKS Proxy",
    1433: "MSSQL", 1521: "Oracle", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 9090: "WebUI",
    9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}


def _check_port(host: str, port: int, timeout: float) -> Optional[Dict]:
    """检测单个端口是否开放"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((host, port))
        if result == 0:
            service = SERVICE_MAP.get(port, "Unknown")
            return {"port": port, "service": service, "state": "open"}
        return None
    except socket.error:
        return None
    finally:
        sock.close()


def scan(target: str, port_range: tuple = (1, 1024), threads: int = 50, timeout: float = 2.0) -> List[Dict]:
    """
    扫描目标 IP/域名的指定端口范围
    target: 目标主机（IP 或域名）
    port_range: (起始端口, 结束端口)
    threads: 并发线程数
    timeout: 连接超时（秒）
    返回开放的端口列表
    """
    # 解析域名到 IP（如果是域名）
    try:
        host = socket.gethostbyname(target)
    except socket.gaierror:
        return [{"error": f"无法解析目标: {target}"}]

    start, end = port_range
    open_ports = []

    with ThreadPoolExecutor(max_workers=min(threads, end - start + 1)) as executor:
        futures = {
            executor.submit(_check_port, host, port, timeout): port
            for port in range(start, end + 1)
        }
        for future in as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)

    open_ports.sort(key=lambda x: x["port"])
    return open_ports
