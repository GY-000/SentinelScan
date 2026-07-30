"""
XSS 反射型检测模块
对 GET/POST 参数注入 XSS 载荷，检查响应是否原样回显
"""
import requests
import urllib.parse as urlparse
from typing import Optional, Dict, List
from urllib.parse import urlencode, urlunparse, parse_qs, urlparse


# XSS 测试载荷
PAYLOADS = [
    ("<script>alert('XSS')</script>", "标准 script 标签"),
    ("<img src=x onerror=alert(1)>", "img onerror 事件"),
    ("<svg/onload=alert(1)>", "svg onload 事件"),
    ("\" onfocus=alert(1) autofocus=\"", "HTML 属性闭合"),
    ("'-alert(1)-'", "JavaScript 上下文注入"),
    ("<body onload=alert(1)>", "body onload 事件"),
    ("<iframe src=javascript:alert(1)>", "iframe javascript 协议"),
    ("javascript:alert(1)", "javascript 协议直接注入"),
]


def _test_xss(url: str, param: str, payload: str, timeout: int) -> Optional[Dict]:
    """测试单个参数是否存在反射型 XSS"""
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    original_value = params.get(param, [""])[0]

    injected_params = params.copy()
    injected_params[param] = [original_value + payload]
    new_query = urlencode(injected_params, doseq=True)
    test_url = urlunparse(parsed._replace(query=new_query))

    try:
        headers = {"User-Agent": "SentinelScan/1.0"}
        resp = requests.get(test_url, headers=headers, timeout=timeout, verify=False, allow_redirects=True)
        body = resp.text

        # 检查载荷是否原样出现在响应中
        if payload in body:
            return {
                "parameter": param,
                "payload": payload,
                "method": "GET",
                "type": "反射型 XSS",
                "risk": "中危",
                "detail": f"载荷在响应中原样回显",
            }
    except requests.exceptions.RequestException:
        pass

    return None


def scan(target_url: str, threads: int = 10, timeout: int = 5) -> List[Dict]:
    """
    扫描目标 URL 的 XSS 漏洞
    target_url: 完整 URL
    threads: 并发数
    timeout: 请求超时
    返回漏洞列表
    """
    results = []
    parsed = urlparse(target_url)
    params = parse_qs(parsed.query)

    if not params:
        return results

    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    for param in params:
        for payload, desc in PAYLOADS:
            finding = _test_xss(target_url, param, payload, timeout)
            if finding:
                finding["payload_desc"] = desc
                results.append(finding)
                break  # 找到一个就换下一个参数

    return results
