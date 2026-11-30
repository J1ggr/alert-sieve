# -*- coding: utf-8 -*-
"""M10 IOC 确定性提取（不依赖 LLM）：对 alerts.payload 正则提取 IP/域名/hash/URL 落 iocs 表。

私网 IP 默认排除进 iocs 但 source 标 'private'（可在 ioc_config.exclude_private_ip 关闭排除）。
"""
import ipaddress
import json
import re

from . import db

RE_IPV4 = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b")
RE_IPV6 = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|::1\b")
RE_HASH = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")
RE_DOMAIN = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|cn|io|cc|top|xyz|info|edu|gov|me|tv|biz|club|shop|app|dev|site|online|tech|vip|club|ru|uk|jp|us|de|fr|kr|hk|tw|mo|sg)\b")
RE_URL = re.compile(r"\bhttps?://[^\s\"'<>\\]{4,2048}")

DOC_KEYS = ("com", "net", "org", "cn")  # 域名可读性粗滤后缀在 RE_DOMAIN 内体现


def _cfg():
    c = db.get_config("ioc_config")
    if not isinstance(c, dict):
        c = {}
    return {"exclude_private_ip": bool(c.get("exclude_private_ip", True))}


def _is_private_ip(v: str) -> bool:
    try:
        return ipaddress.ip_address(v).is_private
    except ValueError:
        return False


def extract(payload: str) -> dict:
    """单条载荷提取 → {type: [value,...]}（保序去重）"""
    text = str(payload or "")
    out = {"ip": [], "domain": [], "hash": [], "url": []}
    seen = set()

    def add(t, v):
        v = v.strip().rstrip(".,;")
        if v and v.lower() not in seen:
            seen.add(v.lower())
            out[t].append(v)

    for m in RE_URL.findall(text):
        add("url", m)
    for m in RE_IPV4.findall(text):
        add("ip", m)
    for m in RE_IPV6.findall(text):
        add("ip", m)
    for m in RE_DOMAIN.findall(text):
        add("domain", m)
    for m in RE_HASH.findall(text):
        # 64hex 可能是哈希而非 UUID 片段，按 hex 全串接受
        add("hash", m)
    return out


def extract_for_batch(batch_id: int) -> int:
    """跑批 L1/评分完成后调用：全量 alerts.payload 提取落库（幂等：先清旧 regex/private 行）。
    返回插入行数。"""
    cfg = _cfg()
    now = db.now_iso()
    conn = db.connect()
    conn.execute("DELETE FROM iocs WHERE batch_id=? AND source IN ('regex','private')", (batch_id,))
    rows = conn.execute("SELECT id, payload FROM alerts WHERE batch_id=? "
                        "AND payload IS NOT NULL AND payload!=''", (batch_id,)).fetchall()
    ins = []
    for r in rows:
        try:
            found = extract(r["payload"])
        except Exception:  # noqa: BLE001 单条异常不影响整批
            continue
        for t, vals in found.items():
            for v in vals:
                src = "regex"
                if t == "ip" and cfg["exclude_private_ip"] and _is_private_ip(v):
                    src = "private"
                ins.append((batch_id, None, t, v, src, now))
    if ins:
        conn.executemany("INSERT INTO iocs(batch_id,event_id,type,value,source,created_at) "
                         "VALUES(?,?,?,?,?,?)", ins)
    conn.commit()
    conn.close()
    return len(ins)


def merge_llm_ioc(batch_id: int, event_id: int, ioc: dict):
    """LLM 判定输出的 ioc 字段并入（source='llm'，逐项格式校验由关口完成）"""
    now = db.now_iso()
    ins = []
    for t, typ in (("ip", "ip"), ("domain", "domain"), ("hash", "hash"), ("url", "url")):
        for v in (ioc.get(t) or []):
            ins.append((batch_id, event_id, typ, str(v), "llm", now))
    if ins:
        conn = db.connect()
        conn.executemany("INSERT INTO iocs(batch_id,event_id,type,value,source,created_at) "
                         "VALUES(?,?,?,?,?,?)", ins)
        conn.commit()
        conn.close()
    return len(ins)


def aggregate(batch_id: int) -> list:
    """批次级汇总：{type,value,count,events:[event_id...]}，按 count 降序"""
    rows = db.query("SELECT type,value,event_id FROM iocs WHERE batch_id=?", (batch_id,))
    agg = {}
    for r in rows:
        k = (r["type"], r["value"])
        d = agg.setdefault(k, {"type": r["type"], "value": r["value"],
                               "count": 0, "events": []})
        d["count"] += 1
        if r["event_id"] and r["event_id"] not in d["events"]:
            d["events"].append(r["event_id"])
    out = sorted(agg.values(), key=lambda d: -d["count"])
    for d in out:
        d["events"] = d["events"][:50]
    return out


def export_csv(batch_id: int) -> str:
    """CSV 导出文本（公式注入防护由调用方或此处统一处理）"""
    import csv as _csv
    import io as _io
    buf = _io.StringIO()
    w = _csv.writer(buf)
    w.writerow(["type", "value", "count", "events"])
    for d in aggregate(batch_id):
        val = d["value"]
        if val[:1] in ("=", "+", "-", "@"):  # 公式注入防护：值首字符前加单引号
            val = "'" + val
        w.writerow([d["type"], val, d["count"], ";".join(str(e) for e in d["events"])])
    return buf.getvalue()
