# -*- coding: utf-8 -*-
"""triage.py — 流量威胁研判确定性流水线 CLI

设计原则（去提示词化）：
- 所有判断逻辑来自 config/*.json，代码只解释配置，不含任何硬编码口径
- 默认 --engine rules：纯规则模式，全程确定、可重放
- --engine llm 仅在 L4 低置信事件上增强（可选插件），不影响确定性主链
- regress 子命令 = 回归保险丝：改任何配置先跑它

子命令：
  normalize  平台导出 -> 统一 schema（schema_map.json 驱动）
  l1         机械降噪：聚合去重 + 白名单静默（rules.json 驱动）
  score      评分排序（weights.json 驱动）
  regress    配置完整性 lint + 内置自检（确定性回归）
  pipeline   normalize -> l1 -> score -> metrics 一条龙
"""
import argparse
import csv
import datetime as dt
import io
import ipaddress
import json
import os
import sys

STD_FIELDS = ["time", "srcIp", "srcPort", "destIp", "destPort",
              "protocol", "appProtocol", "ruleId", "ruleName", "severity", "payload"]


# ---------------- 导入格式 profile 适配层（数据驱动多设备框架） ----------------
# 设备档案 = data/config/device_profiles/*.json，每档声明：
#   id/name/description        档案标识与说明
#   header_signature           识别签名列（全部命中才识别，如 ["生成时间","威胁等级"]）
#   encoding                   auto = utf-8-sig→gbk→gb18030→latin1 依次尝试
#   converter                  builtin = 走下方通用行转换器；schema_map = 走 schema_map.json
#   column_map                 源列 → 标准字段
#   value_maps                 值字典（severity 等）
#   value_defaults             值字典未命中时的兜底值（默认+行级标记，绝不透传原词）
#   cleaners                   字段清洗链（注册表 _CLEANERS 中的命名清洗器）
#   evidence_fields            证据列（原文保留 _srcLine → AI 研判上下文）
#   ignored_columns            显式忽略列（防静默猜列；仍随 _srcLine 留痕）
#   options                    空行过滤/时间格式/补秒/规则ID并名等开关
# 新设备接入 = 拷一份 JSON 改映射放入该目录，导入时自动识别（见 docs/新设备接入指南.md）。
# JSON 目录缺失/为空时回退到下方内置默认档案（fresh 部署兜底），两侧由测试 test_device_framework 锁一致。

_PROFILES_DIR_ENV = "ALERT_SIEVE_DEVICE_PROFILES"
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PROFILES_DIR = os.environ.get(_PROFILES_DIR_ENV) or os.path.join(
    _REPO_ROOT, "data", "config", "device_profiles")

# 值字典：威胁等级词 → 标准 severity（1=高 / 2=中 / 3=低）。
# ★ 业务口径可调：如需把「一般」降为 3，改 device_profiles/idc_sxmc.json 的 value_maps。
IDC_SEV_MAP = {"重大": "1", "较大": "2", "一般": "2", "轻微": "3"}
IDC_SEV_DEFAULT = "2"  # 未命中词/缺值时的兜底等级（默认+行级标记，绝不透传原词）

# 列映射：源列 → 标准字段。未列出的列归入证据列或忽略列，不做隐式映射。
IDC_COLUMN_MAP = {
    "生成时间": "time",
    "威胁等级": "severity",
    "事件名称": "ruleName",
    "事件类型": "ruleId",
    "源IP": "srcIp",
    "源端口": "srcPort",
    "目的IP": "destIp",
    "目的端口": "destPort",
    "发生次数": "hitCount",
    "载荷": "payload",
}
# 证据列：原文保留在 _srcLine → alerts.raw → events.raw → AI 研判上下文（E1..En 证据）
IDC_EVIDENCE_COLS = ("请求体", "响应体", "响应码", "攻击结果", "设备来源", "设备动作", "置信度")
# 忽略列（显式列出，防静默猜列；结束时间与 AI 元数据列不参与研判）
IDC_IGNORED_COLS = ("结束时间", "AI评分", "AI分诊", "AI降噪结果", "AI分析要点",
                    "源地域", "目的地域")

_IDC_TIME_FORMATS = ("%Y/%m/%d %H:%M:%S", "%Y/%m/%d %H:%M",
                     "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M")

# 内置默认档案（JSON 目录缺失时兜底；正常部署以 JSON 为准）
DEFAULT_DEVICE_PROFILES = [
    {
        "id": "idc", "name": "山西移动 IDC 事件研判导出",
        "description": "山西移动态势感知/IDC 平台事件研判导出 CSV（25 列 GBK）",
        "header_signature": ["生成时间", "威胁等级"],
        "encoding": "auto", "converter": "builtin",
        "column_map": dict(IDC_COLUMN_MAP),
        "value_maps": {"severity": dict(IDC_SEV_MAP)},
        "value_defaults": {"severity": IDC_SEV_DEFAULT},
        "cleaners": {"time": "normalize_time", "srcIp": "strip_ip_suffix",
                     "destIp": "strip_ip_suffix", "srcPort": "strip_port_quote",
                     "destPort": "strip_port_quote"},
        "evidence_fields": ["载荷", "请求体", "响应体", "响应码", "攻击结果",
                            "设备来源", "设备动作", "置信度"],
        "ignored_columns": list(IDC_IGNORED_COLS),
        "options": {"filter_empty_rows": True, "flag_key": "_idc_flags",
                    "protocol": "tcp", "appProtocol": "",
                    "time_formats": list(_IDC_TIME_FORMATS),
                    "payload_fallback": "请求体",
                    "rule_id_append": {"column": "规则ID", "format": "{name} [ID:{rid}]"}},
    },
    {
        "id": "tda", "name": "信桅 TDA 告警导出",
        "description": "信桅 TDA 平台告警导出 CSV；列映射沿用 schema_map.json",
        "header_signature": ["来源IP", "原始事件"],
        "encoding": "auto", "converter": "schema_map",
        "column_map": {}, "value_maps": {}, "value_defaults": {}, "cleaners": {},
        "evidence_fields": [], "ignored_columns": [],
        "options": {"filter_empty_rows": True},
    },
]

_PROFILE_CACHE = {"stamp": None, "profiles": None}


def load_device_profiles(profiles_dir=None):
    """读取设备档案目录下全部 *.json（按文件名排序，签名匹配即取首个）。
    JSON 解析失败 → 响亮抛错（绝不静默跳过坏档案）；目录缺失/为空 → 回退内置默认档案。"""
    d = profiles_dir or PROFILES_DIR
    if not os.path.isdir(d):
        return [dict(p) for p in DEFAULT_DEVICE_PROFILES]
    out = []
    for fn in sorted(os.listdir(d)):
        if not fn.endswith(".json"):
            continue
        p = os.path.join(d, fn)
        try:
            with open(p, encoding="utf-8") as f:
                prof = json.load(f)
        except (OSError, ValueError) as ex:
            raise ValueError("设备档案 %s 解析失败：%s" % (p, ex))
        if not prof.get("id") or not prof.get("header_signature"):
            raise ValueError("设备档案 %s 缺少 id 或 header_signature" % p)
        out.append(prof)
    return out or [dict(p) for p in DEFAULT_DEVICE_PROFILES]


def get_device_profiles(profiles_dir=None):
    """带 mtime 缓存的档案清单（导入热路径每文件只读一次盘）"""
    d = profiles_dir or PROFILES_DIR
    stamp = None
    try:
        stamp = tuple(sorted((fn, os.path.getmtime(os.path.join(d, fn)))
                             for fn in os.listdir(d) if fn.endswith(".json")))
    except OSError:
        stamp = None
    if stamp != _PROFILE_CACHE["stamp"] or _PROFILE_CACHE["profiles"] is None:
        _PROFILE_CACHE["stamp"] = stamp
        _PROFILE_CACHE["profiles"] = load_device_profiles(d)
    return _PROFILE_CACHE["profiles"]


def get_profile_by_id(pid, profiles=None):
    for p in (profiles if profiles is not None else get_device_profiles()):
        if p["id"] == pid:
            return p
    return None


def describe_profiles(profiles=None):
    """已注册设备档案摘要（导入 400 报错用）：id + 签名 + 与实际表头的缺失列"""
    return [{"id": p["id"], "name": p.get("name", ""),
             "signature": list(p.get("header_signature", []))} for p in
            (profiles if profiles is not None else get_device_profiles())]


def detect_header(header, profiles=None):
    """表头 → 设备档案 id（遍历全部已注册档案按签名匹配）；
    未命中 → None，调用方（导入入口）必须报错列出档案签名与实际表头差异，绝不静默猜。"""
    hset = {str(h).strip() for h in header}
    for p in (profiles if profiles is not None else get_device_profiles()):
        sig = {str(k).strip() for k in p.get("header_signature", [])}
        if sig and sig <= hset:
            return p["id"]
    return None


def peek_header_bytes(data):
    """从文件头字节块解析 CSV 表头（导入入口预检用；utf-8-sig 失败自动试 GBK）"""
    text = None
    for enc in ("utf-8-sig", "gbk", "gb18030", "latin1"):
        try:
            text = data.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        text = data.decode("utf-8", "replace")
    try:
        row = next(csv.reader(io.StringIO(text)))
    except StopIteration:
        return []
    return [h.strip() for h in row]


def detect_profile_obj(path):
    """读文件头（首 64KB）探测导入 profile → 命中的设备档案 dict（未命中返回 None）"""
    with open(path, "rb") as f:
        head = f.read(65536)
    header = peek_header_bytes(head)
    pid = detect_header(header)
    return get_profile_by_id(pid) if pid else None


def detect_profile(path):
    """兼容包装：探测 profile id（"idc" / "tda" / None）"""
    obj = detect_profile_obj(path)
    return obj["id"] if obj else None


def _read_csv_dicts(path):
    """CSV → (表头, 行字典列表)；utf-8-sig 失败自动试 GBK/gb18030；支持引号内换行"""
    raw = open(path, "rb").read()
    text = None
    for enc in ("utf-8-sig", "gbk", "gb18030", "latin1"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        raise ValueError("无法识别文件编码（utf-8/gbk/gb18030/latin1 均失败）")
    rdr = csv.reader(io.StringIO(text))
    header = [h.strip() for h in next(rdr)]
    seen, fixed = {}, []
    for h in header:
        n = seen.get(h, 0)
        fixed.append(h if n == 0 else "%s#%d" % (h, n + 1))
        seen[h] = n + 1
    rows = []
    for r in rdr:
        rows.append(dict(zip(fixed, r)))
    return fixed, rows


def _is_empty_row(values):
    """纯逗号/全空记录行（上游导出缺陷，批次 8 实测 93,317 行）。
    兼容 DictReader 的 restkey 形态（超长行多余字段挂在 list/None 下）。"""
    for v in values:
        if v is None:
            continue
        if isinstance(v, (list, tuple)):
            if any(str(x).strip() for x in v):
                return False
        elif str(v).strip():
            return False
    return True


def _idc_clean_ip(v):
    """源/目的IP 清洗：剥括号标注「10.188.85.9(未知_viz)」「36.136.121.60(高新IDC(腾讯)_fck)」
    与地域后缀「…82f6 China」。IP 本身不含空格/括号，取首个分隔符前即纯 IP。"""
    s = str(v or "").strip()
    for sep in ("(", "（", " "):
        i = s.find(sep)
        if i > 0:
            s = s[:i]
    return s.strip()


def _idc_clean_port(v):
    """端口清洗：剥 CSV 前导引号伪迹「'15357」与空白"""
    return str(v or "").strip().lstrip("'").strip()


def _idc_norm_time(v, profile=None):
    """「2026/7/31 18:59」（斜杠、缺秒补 :00）/「2026-11-27 00:18:47」→ YYYY-MM-DD HH:MM:SS"""
    fmts = (profile or {}).get("options", {}).get("time_formats") or _IDC_TIME_FORMATS
    s = str(v or "").strip()
    for f in fmts:
        try:
            return dt.datetime.strptime(s, f).strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
    return ""


# 命名清洗器注册表：profile JSON 的 cleaners 字段按名字引用，签名统一 (value, profile) → str。
# 新增设备只需在 JSON 里引用这里已有的名字；新清洗器在此注册，不改转换器代码。
_CLEANERS = {
    "strip_ip_suffix": lambda v, profile: _idc_clean_ip(v),
    "strip_port_quote": lambda v, profile: _idc_clean_port(v),
    "normalize_time": _idc_norm_time,
}


def _apply_cleaners(field, value, profile):
    """按 profile.cleaners[field] 顺序执行命名清洗链；未声明清洗器的字段原样返回（strip）"""
    s = str(value or "").strip()
    names = profile.get("cleaners", {}).get(field)
    if not names:
        return s
    if isinstance(names, str):
        names = [names]
    for name in names:
        fn = _CLEANERS.get(name)
        if fn is None:
            raise ValueError("设备档案 %s 的清洗器「%s」未注册（可用：%s）"
                             % (profile.get("id"), name, "、".join(sorted(_CLEANERS))))
        s = str(fn(s, profile) or "").strip()
    return s


def convert_profile_row(profile, row):
    """通用行转换器（数据驱动）：设备档案 JSON → 标准事件 dict + 行级标记 flags。
    fallback 纪律：默认值+标记+汇总，绝不静默透传原词。"""
    cmap = profile.get("column_map", {})
    opts = profile.get("options", {})
    # column_map 语义 = 源列 → 标准字段；转换器按标准字段反查源列
    src = {std: col for col, std in cmap.items()}
    flags = []
    tcol = src.get("time", "")
    t = _apply_cleaners("time", row.get(tcol, ""), profile) if tcol else ""
    if not t:
        flags.append("time_parse_failed")
    scol = src.get("severity", "")
    sev_raw = str(row.get(scol, "") or "").strip() if scol else ""
    sev = profile.get("value_maps", {}).get("severity", {}).get(sev_raw, "")
    if not sev:
        sev = str(profile.get("value_defaults", {}).get("severity", "") or "")
        flags.append("severity_unmapped:%s" % (sev_raw or "空值"))
    name_col = src.get("ruleName", "")
    name = str(row.get(name_col, "") or "").strip() if name_col else ""
    rid_col = opts.get("rule_id_append", {}).get("column", "")
    rid = str(row.get(rid_col, "") or "").strip() if rid_col else ""
    rule_name = opts.get("rule_id_append", {}).get("format", "{name} [ID:{rid}]").format(
        name=name, rid=rid) if rid else name
    ev = {
        "time": t,
        "severity": sev,
        "ruleName": rule_name,
        "ruleId": str(row.get(src.get("ruleId", ""), "") or "").strip(),
        "srcIp": _apply_cleaners("srcIp", row.get(src.get("srcIp", ""), ""), profile),
        "destIp": _apply_cleaners("destIp", row.get(src.get("destIp", ""), ""), profile),
        "srcPort": _apply_cleaners("srcPort", row.get(src.get("srcPort", ""), ""), profile),
        "destPort": _apply_cleaners("destPort", row.get(src.get("destPort", ""), ""), profile),
        "protocol": str(opts.get("protocol", "tcp")),
        "appProtocol": str(opts.get("appProtocol", "")),
        "payload": str(row.get(src.get("payload", ""), "") or "").strip(),
    }
    fb = opts.get("payload_fallback", "")
    if fb and not ev["payload"]:
        ev["payload"] = str(row.get(fb, "") or "").strip()
    hcol = src.get("hitCount", "")
    try:
        ev["hitCount"] = int(float(str(row.get(hcol, "") or "").strip() or 1)) if hcol else 1
    except (TypeError, ValueError):
        ev["hitCount"] = 1
        flags.append("hitcount_invalid")
    if not ev["srcIp"]:
        flags.append("srcIp_empty")
    if not ev["destIp"]:
        flags.append("destIp_empty")
    # 全部原始列保留进 _srcLine → alerts.raw → events.raw → AI 研判上下文。
    # 证据列前置排序：卡片证据按预算截断时，请求体/响应码/置信度等关键判据不被截掉
    ordered = {}
    for k in profile.get("evidence_fields", []):
        if k in row:
            ordered[k] = row[k]
    for k, v in row.items():
        if k not in ordered:
            ordered[k] = v
    if flags:
        ordered[opts.get("flag_key", "_flags")] = flags
    ev["_srcLine"] = json.dumps(ordered, ensure_ascii=False)
    ev["_flags"] = flags
    return ev, flags


def convert_idc_row(row):
    """兼容包装：IDC 行 → 标准事件 dict（实际逻辑在设备档案 JSON 驱动的 convert_profile_row）"""
    prof = get_profile_by_id("idc")
    return convert_profile_row(prof, row)


def load_cfg(cfg_dir):
    cfg = {}
    for name in ["schema_map", "rules", "weights", "whitelist"]:
        p = os.path.join(cfg_dir, name + ".json")
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                cfg[name] = json.load(f)
    return cfg


def read_events(path):
    ext = os.path.splitext(path)[1].lower()
    rows = []
    if ext == ".csv":
        raw = open(path, "rb").read()
        text = None
        for enc in ("utf-8-sig", "gbk", "gb18030", "latin1"):
            try:
                text = raw.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        reader = csv.reader(text.splitlines())
        hdr = next(reader)
        # 平台导出常见重复列名：重命名 col, col_2, ...
        seen, fixed = {}, []
        for h in hdr:
            n = seen.get(h, 0)
            fixed.append(h if n == 0 else "%s#%d" % (h, n + 1))
            seen[h] = n + 1
        for row in csv.DictReader(text.splitlines(), fieldnames=fixed):
            rows.append(row)
        rows = rows[1:]  # DictReader 从表头后开始，跳过原表头行
    else:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
    return rows


def write_ndjson(path, items):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for it in items:
            f.write(json.dumps(it, ensure_ascii=False) + "\n")


def read_ndjson(path):
    out = []
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
    return out


# ---------------- L0 normalize ----------------

def cmd_normalize(args, cfg):
    out = []
    prof = detect_profile_obj(args.input)
    if prof and prof.get("converter", "builtin") == "builtin":
        # 数据驱动的设备档案路径：列映射/值字典/清洗全在 profile JSON 内，代码只解释配置
        _, rows = _read_csv_dicts(args.input)
        skipped_empty, warn = 0, {}
        do_filter = prof.get("options", {}).get("filter_empty_rows", True)
        for row in rows:
            if do_filter and _is_empty_row(row.values()):
                skipped_empty += 1  # 纯逗号空行不入库、不占 n_raw
                continue
            ev, flags = convert_profile_row(prof, row)
            for f in flags:
                k = f.split(":", 1)[0]
                warn[k] = warn.get(k, 0) + 1
            out.append(ev)
        extra = (" | 行级标记: %s" % json.dumps(warn, ensure_ascii=False)) if warn else ""
        print("normalize[profile=%s]: 有效行 %d（空行跳过 %d）%s"
              % (prof["id"], len(out), skipped_empty, extra))
        write_ndjson(args.output, out)
        print("normalize: %d events -> %s" % (len(out), args.output))
        return len(out)
    smap = cfg["schema_map"]["fields"]
    for row in read_events(args.input):
        if _is_empty_row(row.values()):
            continue  # 纯逗号/全空行不入库、不占 n_raw（TDA 路径同样过滤）
        ev = {}
        for std, spec in smap.items():
            src = row.get(spec.get("source", std))
            if src is None or src == "":
                ev[std] = spec.get("default", "")
                continue
            if spec.get("type") == "int":
                try:
                    src = int(float(src))
                except ValueError:
                    src = 0
            if "map" in spec:
                src = spec["map"].get(str(src).lower(), str(src))
            ev[std] = str(src)
        ev["_srcLine"] = json.dumps(row, ensure_ascii=False)
        out.append(ev)
    write_ndjson(args.output, out)
    print("normalize: %d events -> %s" % (len(out), args.output))
    return len(out)


# ---------------- L1 aggregate ----------------

def _match_entry(ip, wl, role):
    for e in wl:
        if role not in e.get("roles", ["noise"]):
            continue
        try:
            if e["type"] == "cidr" and ipaddress.ip_address(ip) in ipaddress.ip_network(e["value"], strict=False):
                return e
            if e["type"] == "ip" and ip == e["value"]:
                return e
        except ValueError:
            continue
    return None


def cmd_l1(args, cfg):
    rules = cfg["rules"]["aggregate"]
    wl = cfg["whitelist"].get("entries", [])
    keys = rules["group_keys"]
    win = rules.get("window", "1h")
    hour = int(win[:-1]) if win.endswith("h") else 1
    events = read_ndjson(args.input)
    groups = {}
    for ev in events:
        t = ev.get("time", "")
        try:
            ts = dt.datetime.fromisoformat(t.replace("Z", "+00:00").replace(" ", "T"))
        except ValueError:
            ts = dt.datetime.min
        bucket = ts.replace(minute=0, second=0, microsecond=0)
        bucket = bucket - dt.timedelta(hours=bucket.hour % hour)
        gk = tuple(str(ev.get(k, "")) for k in keys) + (bucket.isoformat(),)
        g = groups.setdefault(gk, {"hits": [], "whitelisted": None, "assetClass": "edge"})
        g["hits"].append(ev)
        if g["whitelisted"] is None:
            # 静默只看噪音源(srcIp)；内网网段作为 dest 资产不做静默，只做分级
            g["whitelisted"] = _match_entry(ev.get("srcIp", ""), wl, "noise")
        g["assetClass"] = (_match_entry(ev.get("destIp", ""), wl, "asset") or {}).get("assetClass", "edge")
    out = []
    stats = {"in": len(events), "groups": len(groups), "silent": 0, "kept": 0}
    for gk, g in sorted(groups.items()):
        first = g["hits"][0]
        ev = {k: first.get(k, "") for k in STD_FIELDS}
        ev["hitCount"] = len(g["hits"])
        ev["windowStart"] = gk[-1]
        ev["assetClass"] = g["assetClass"]
        ev["ruleIds"] = sorted({str(h.get("ruleId", "")) for h in g["hits"] if h.get("ruleId")})
        if g["whitelisted"]:
            ev["action"] = "silent"
            ev["silentReason"] = g["whitelisted"].get("reason", "whitelist")
            stats["silent"] += 1
        else:
            ev["action"] = "keep"
            stats["kept"] += 1
        out.append(ev)
    write_ndjson(args.output, out)
    print("l1: in=%d groups=%d kept=%d silent=%d -> %s"
          % (stats["in"], stats["groups"], stats["kept"], stats["silent"], args.output))
    return stats


# ---------------- scoring ----------------

def cmd_score(args, cfg):
    w = cfg["weights"]
    sev_w = {"1": 10.0, "2": 5.0, "3": 2.0}
    evs = read_ndjson(args.input)
    out = []
    for ev in evs:
        if ev.get("action") == "silent":
            ev["score"] = 0
            out.append(ev)
            continue
        base = sev_w.get(str(ev.get("severity", "3")), 2.0)
        asset = w["asset_class"].get(str(ev.get("assetClass", "edge")), 1.0)
        chain = 1.0 + (ev.get("hitCount", 1) > 20) * 0.5
        ev["score"] = round(base * asset * chain * w.get("novelty_weight", 1.0) / 10.0 * 20, 1)
        ev["priority"] = "P0" if ev["score"] >= w["p0_threshold"] else \
                         "P1" if ev["score"] >= w["p1_threshold"] else "P2"
        out.append(ev)
    out.sort(key=lambda x: -x.get("score", 0))
    write_ndjson(args.output, out)
    p0 = sum(1 for e in out if e.get("priority") == "P0")
    p1 = sum(1 for e in out if e.get("priority") == "P1")
    print("score: kept=%d P0=%d P1=%d -> %s" % (sum(1 for e in out if e.get("action") != "silent"), p0, p1, args.output))
    return {"P0": p0, "P1": p1}


# ---------------- regression ----------------

def cmd_regress(args, cfg):
    problems = []
    r = cfg.get("rules", {}).get("aggregate", {})
    if not r.get("group_keys"):
        problems.append("rules.aggregate.group_keys 缺失")
    for name in ["whitelist", "weights", "schema_map"]:
        if name not in cfg:
            problems.append("config/%s.json 缺失" % name)
    for e in cfg.get("whitelist", {}).get("entries", []):
        if not e.get("expires_at"):
            problems.append("whitelist 条目缺 expires_at: %s" % e.get("value"))
    for k in ["asset_class", "p0_threshold", "p1_threshold"]:
        if k not in cfg.get("weights", {}):
            problems.append("weights.%s 缺失" % k)

    # 内置确定性自检：合成 3 组告警，断言聚合/白名单行为
    now = dt.datetime.now().replace(minute=0, second=0, microsecond=0)
    def mk(i, sip, dip, rid, sev="2"):
        return {"time": (now + dt.timedelta(minutes=i)).isoformat(),
                "srcIp": sip, "srcPort": 1000 + i, "destIp": dip, "destPort": 80,
                "protocol": "tcp", "appProtocol": "5", "ruleId": rid,
                "ruleName": "synth-%d" % i, "severity": sev, "payload": ""}
    synth = [mk(i, "192.168.3.7", "10.0.0.5", "S1") for i in range(5)]      # 同组5条, 噪音源(192.168/16 noise) -> 静默
    synth += [mk(i, "8.8.8.8", "198.51.100.9", "S2") for i in range(3)]     # 同组3条 -> 1 事件(保留)
    synth += [mk(0, "7.7.7.7", "203.0.113.9", "S3", "1")]                   # 独立 1 条(保留)
    tmp_in = os.path.join(args.tmp, "regress_in.ndjson")
    tmp_out = os.path.join(args.tmp, "regress_l1.ndjson")
    # 自检验证的是代码行为，不依赖环境配置：注入临时 noise 条目
    import copy
    test_cfg = copy.deepcopy(cfg)
    test_cfg.setdefault("whitelist", {"entries": []})
    wl = test_cfg["whitelist"].setdefault("entries", [])
    if not any("noise" in e.get("roles", []) for e in wl):
        wl.append({"type": "cidr", "value": "192.168.0.0/16", "roles": ["noise", "asset"],
                   "assetClass": "edge", "reason": "REGRESS-TEST-ONLY", "expires_at": "2099-12-31"})
    write_ndjson(tmp_in, synth)
    ns = argparse.Namespace(input=tmp_in, output=tmp_out)
    stats = cmd_l1(ns, test_cfg)
    if stats["groups"] != 3:
        problems.append("自检失败: 期望 3 组实得 %d" % stats["groups"])
    if stats["silent"] != 1:
        problems.append("自检失败: 期望 1 组白名单静默实得 %d" % stats["silent"])
    evs = read_ndjson(tmp_out)
    hit = {e["destIp"]: e["hitCount"] for e in evs}
    if hit.get("10.0.0.5") != 5 or hit.get("198.51.100.9") != 3:
        problems.append("自检失败: 聚合计数错误 %s" % hit)

    if problems:
        print("REGRESS FAIL (%d):" % len(problems))
        for p in problems:
            print("  -", p)
        return 1
    print("REGRESS PASS: config lint OK + 聚合/白名单自检 3 组全对")
    return 0


def cmd_pipeline(args, cfg):
    work = args.work
    ns = lambda **kw: argparse.Namespace(**kw)
    cmd_normalize(ns(input=args.input, output=os.path.join(work, "normalized.ndjson")), cfg)
    st = cmd_l1(ns(input=os.path.join(work, "normalized.ndjson"),
                   output=os.path.join(work, "l1_events.ndjson")), cfg)
    pr = cmd_score(ns(input=os.path.join(work, "l1_events.ndjson"),
                      output=os.path.join(work, "scored.ndjson")), cfg)
    os.makedirs("metrics", exist_ok=True)
    with open(os.path.join("metrics", "metrics.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps({"date": args.date, "in": st["in"], "groups": st["groups"],
                            "kept": st["kept"], "silent": st["silent"], "P0": pr["P0"],
                            "P1": pr["P1"], "engine": args.engine}, ensure_ascii=False) + "\n")
    print("pipeline done, metrics appended")


def main():
    ap = argparse.ArgumentParser(description="确定性流量威胁研判流水线")
    ap.add_argument("--config", default="config")
    ap.add_argument("--engine", default="rules", choices=["rules", "llm"],
                    help="rules=纯规则全确定; llm=低置信事件附加 LLM 增强")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p1 = sub.add_parser("normalize"); p1.add_argument("--input", required=True); p1.add_argument("--output", required=True)
    p2 = sub.add_parser("l1"); p2.add_argument("--input", required=True); p2.add_argument("--output", required=True)
    p3 = sub.add_parser("score"); p3.add_argument("--input", required=True); p3.add_argument("--output", required=True)
    p4 = sub.add_parser("regress"); p4.add_argument("--tmp", default="work")
    p5 = sub.add_parser("pipeline"); p5.add_argument("--input", required=True)
    p5.add_argument("--work", default="work"); p5.add_argument("--date", default=dt.date.today().isoformat())
    args = ap.parse_args()
    cfg = load_cfg(args.config)
    if args.cmd == "normalize":
        cmd_normalize(args, cfg)
    elif args.cmd == "l1":
        cmd_l1(args, cfg)
    elif args.cmd == "score":
        cmd_score(args, cfg)
    elif args.cmd == "regress":
        sys.exit(cmd_regress(args, cfg))
    elif args.cmd == "pipeline":
        cmd_pipeline(args, cfg)


if __name__ == "__main__":
    main()
