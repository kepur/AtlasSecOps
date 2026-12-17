"""授权白帽探测的统一请求头。

目标两条，缺一不可：
1. 像正常用户的浏览器请求（真实 UA 池 + 常见 Accept/Accept-Language），这样探测能拿到
   与真人一致的响应，不被"裸扫描器 UA"直接拦截或返回差异页面；
2. **恒定白帽指纹**——无论用哪个浏览器底座，UA 里都带 `AtlasSecOps-WhiteHat`，并附专用
   `X-AtlasSecOps-Probe` 头，目标方在访问日志里一 grep「AtlasSecOps」即可确认这是授权白帽
   探测、而非匿名攻击者。这是负责任披露（可溯源），**不是隐身规避**——每个请求都带标识。
"""

import random

VERSION = "1.0"
FINGERPRINT = f"AtlasSecOps-WhiteHat/{VERSION}"
PROBE_HEADER = "X-AtlasSecOps-Probe"
# 值里含用途与标识，便于日志/WAF 规则精确识别并放行授权白帽流量
PROBE_VALUE = "authorized-whitehat-scan; tool=AtlasSecOps"

# 常见现代浏览器 UA 底座（桌面 Chrome / Safari / Firefox / Edge）；轮换以贴近真实流量。
_UA_BASES = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
)


def user_agent():
    """真实浏览器 UA + 恒定白帽指纹（日志里始终可 grep 到 AtlasSecOps）。"""
    return f"{random.choice(_UA_BASES)} {FINGERPRINT} (+authorized security probe)"


def headers(host="", extra=None):
    """标准白帽探测头：浏览器样式 + 白帽指纹。host 为空则不设 Host（由连接层决定）。"""
    h = {
        "Connection": "close",
        "User-Agent": user_agent(),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7",
        "Accept-Encoding": "identity",  # 探测解析需未压缩正文
        PROBE_HEADER: PROBE_VALUE,
    }
    if host:
        h["Host"] = host
    if extra:
        h.update(extra)
    return h
