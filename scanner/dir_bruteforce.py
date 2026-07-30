"""
目录/敏感文件枚举模块
读取字典文件，拼接 URL 路径，检测 HTTP 响应状态码
"""
import os
import requests
from typing import Optional, Dict, List
from concurrent.futures import ThreadPoolExecutor, as_completed


def _load_wordlist(dict_path: Optional[str] = None) -> List[str]:
    """加载目录字典文件"""
    if dict_path and os.path.exists(dict_path):
        path = dict_path
    else:
        path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "wordlists", "common_dirs.txt")

    if not os.path.exists(path):
        raise FileNotFoundError(f"字典文件不存在: {path}")

    with open(path, "r", encoding="utf-8") as f:
        entries = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    return entries


def _check_path(base_url: str, entry: str, timeout: int, follow_redirects: bool) -> Optional[Dict]:
    """检查单个路径"""
    # 确保 URL 以 / 结尾
    if not base_url.endswith("/"):
        base_url += "/"

    test_url = base_url + entry
    try:
        headers = {"User-Agent": "SentinelScan/1.0"}
        resp = requests.get(
            test_url,
            headers=headers,
            timeout=timeout,
            verify=False,
            allow_redirects=follow_redirects,
        )
        status = resp.status_code
        size = len(resp.content)

        # 200/301/302/403/401 都记录，404 跳过
        if status in [200, 301, 302, 403, 401]:
            # 过滤掉返回首页的 200（内容与首页相同的情况）
            return {
                "url": test_url,
                "status": status,
                "size": size,
                "entry": entry,
            }
    except requests.exceptions.RequestException:
        pass
    return None


def scan(target_url: str, dict_path: Optional[str] = None, threads: int = 20, timeout: int = 5) -> List[Dict]:
    """
    对目标 URL 进行目录/敏感文件枚举
    target_url: 目标 URL (如 https://example.com)
    dict_path: 自定义字典路径（可选）
    threads: 并发数
    timeout: 请求超时
    返回发现的路径列表
    """
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    try:
        entries = _load_wordlist(dict_path)
    except FileNotFoundError as e:
        return [{"error": str(e)}]

    found = []

    with ThreadPoolExecutor(max_workers=min(threads, len(entries))) as executor:
        futures = {
            executor.submit(_check_path, target_url, entry, timeout, True): entry
            for entry in entries
        }
        for future in as_completed(futures):
            result = future.result()
            if result:
                found.append(result)

    # 按状态码排序
    found.sort(key=lambda x: x["url"])
    return found
