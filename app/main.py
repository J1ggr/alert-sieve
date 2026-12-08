# -*- coding: utf-8 -*-
"""告警研判平台 · FastAPI 服务层（一期）

契约见 docs/一期实现契约.md。要点：
- 引擎 core/triage.py 以子进程调用，本文件不含任何研判逻辑
- 跑批在后台线程执行，进度写 jobs.progress，前端轮询
- 多文件合并导入：逐文件归一化 → alerts 指纹去重(INSERT OR IGNORE) → 合并全量重跑 l1/score → events
- 所有处置/配置操作写 audit_log
"""
import csv
import datetime
import hashlib
import io
import ipaddress
import json
import logging
import os
import re
import shutil
import threading
import time
from typing import List

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import db, engine, iocs, llm, llm_gate, prompts
from .core import triage as core_triage

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
CFG = os.path.join(DATA, "config")
WEB = os.path.join(ROOT, "web")
BATCH_DIR = os.path.join(DATA, "batches")

SEV_W = {"1": 10.0, "2": 5.0, "3": 2.0}
FP_FIELDS = ("time", "srcIp", "destIp", "destPort", "ruleId", "ruleName")
ALIAS = {
    "来源IP": "srcIp", "源IP": "srcIp", "源地址": "srcIp",
    "目的IP": "destIp", "目标IP": "destIp", "目的地址": "destIp",
    "目的端口": "destPort", "目标端口": "destPort",
    "源端口": "srcPort",
    "起始时间": "time", "发生时间": "time", "告警时间": "time", "事件时间": "time",
    "告警子类型": "ruleId", "规则ID": "ruleId", "子类型": "ruleId",
    "事件名称": "ruleName", "威胁名称": "ruleName", "告警名称": "ruleName",
    "请求Body": "payload", "载荷": "payload",
    "危险等级": "severity", "严重级别": "severity", "威胁等级": "severity",
}

# 二期：severity 内置词表（小写匹配；模板 value_maps 优先）。数字 1-5 → 5/3/1 映射（5=最高）
BUILTIN_SEV_MAP = {
    "高": "1", "严重": "1", "紧急": "1", "critical": "1", "high": "1",
    "中": "2", "警告": "2", "medium": "2", "mid": "2", "warn": "2", "warning": "2",
    "低": "3", "提示": "3", "普通": "3", "info": "3", "low": "3",
    "5": "1", "4": "1", "3": "2", "2": "3", "1": "3",
}

# 二期：工单流状态机（禁止回退）
WF_STATES = ["待研判", "研判中", "已确认", "已处置", "已闭环"]
WF_TRANSITIONS = {
    "待研判": {"研判中", "已确认"},
    "研判中": {"已确认"},
    "已确认": {"已处置"},
    "已处置": {"已闭环"},
    "已闭环": set(),
}

# 二期 M5：攻击阶段确定性关键词映射（小写匹配，先匹配先得）
STAGE_RULES = [
    ("侦察", ["扫描", "暴破", "暴力破解", "探测", "情报"]),
    ("驻留", ["webshell", "木马", "后门", "持久"]),
    ("C2", ["远控", "僵尸", "c2", "隧道", "回连"]),
    ("影响", ["ddos", "挖矿", "勒索", "破坏"]),
    ("利用", ["注入", "执行", "上传", "利用", "遍历", "包含"]),
]


def _stage(rule_name: str, rule_id: str = "") -> str:
    t = ("%s|%s" % (rule_name or "", rule_id or "")).lower()
    for stage, kws in STAGE_RULES:
        for kw in kws:
            if kw in t:
                return stage
    return "观察"

app = FastAPI(title="告警研判平台", docs_url="/api/docs")
db.init()
prompts.seed_v2()  # v1.4：插入 prompt v2 行（幂等）
os.makedirs(BATCH_DIR, exist_ok=True)
os.makedirs(os.path.join(DATA, "tmp"), exist_ok=True)


# ---------- 前端入口 ----------

@app.get("/", response_class=HTMLResponse)
def index():
    p = os.path.join(WEB, "index.html")
    if os.path.exists(p):
        return FileResponse(p)
    return HTMLResponse("<h1>告警研判平台</h1><p>前端 web/index.html 尚未就绪，API 见 /api/docs</p>")


# ---------- 工具函数 ----------

def _batch_dir(batch_id):
    d = os.path.join(BATCH_DIR, str(batch_id))
    os.makedirs(d, exist_ok=True)
    return d


def _save_upload(up: UploadFile, dest: str):
    with open(dest, "wb") as f:
        shutil.copyfileobj(up.file, f, 1024 * 1024)


def _detect_encoding(data: bytes):
    for enc in ("utf-8-sig", "gbk", "gb18030", "latin1"):
        try:
            return enc, data.decode(enc)
        except UnicodeDecodeError:
            continue
    raise HTTPException(415, "无法识别文件编码（尝试过 utf-8/gbk/gb18030/latin1）。"
                             "下一步：请确认导出文件未损坏，或联系管理员补充编码支持")


def _csv_rows(text: str):
    return list(csv.reader(io.StringIO(text)))


def _fingerprint(e: dict) -> str:
    return "|".join(str(e.get(k, "")) for k in FP_FIELDS)


def _score_explain(e: dict, weights: dict) -> dict:
    """B2 分数构成：sev_w x asset x chain x novelty，与 triage.py cmd_score 完全同式"""
    base = SEV_W.get(str(e.get("severity", "3")), 2.0)
    asset = float(weights.get("asset_class", {}).get(str(e.get("assetClass", "edge")), 1.0))
    try:
        hit = int(e.get("hitCount", 1) or 1)
    except (TypeError, ValueError):
        hit = 1
    chain = 1.0 + (0.5 if hit > 20 else 0.0)
    novelty = float(weights.get("novelty_weight", 1.0))
    score = round(base * asset * chain * novelty / 10.0 * 20, 1)
    return {"base": base, "asset": asset, "asset_weight": asset,
            "chain": chain, "chain_factor": chain, "novelty": novelty,
            "formula": "sev_w x asset x chain x novelty", "score": score}


def _update_job(job_id, status=None, progress=None, message=None):
    sets, args = [], []
    if status is not None:
        sets.append("status=?"); args.append(status)
    if progress is not None:
        sets.append("progress=?"); args.append(round(float(progress), 4))
    if message is not None:
        sets.append("message=?"); args.append(str(message)[:800])
    if sets:
        args.append(job_id)
        # B1 加固：进度更新自身绝不让后台线程崩死（瞬时 sqlite 锁/readonly 重试一次后静默）
        for attempt in (1, 2):
            try:
                db.execute("UPDATE jobs SET %s WHERE id=?" % ",".join(sets), args)
                return
            except Exception:  # noqa: BLE001
                if attempt == 2:
                    try:
                        import time as _t
                        _t.sleep(0.3)
                        db.execute("UPDATE jobs SET %s WHERE id=?" % ",".join(sets), args)
                    except Exception:  # noqa: BLE001
                        pass


def _render_assets_into(cfg_dir: str):
    """v1.5 资产体系合并：assets 表（唯一录入口）→ 批次 whitelist.json。
    与全局 whitelist 现有 entries 合并，按 (type,value) 去重（DB 优先）；
    asset 角色条目缺 expires_at 自动补 now+180d（引擎校验必需）。
    noise 角色仍由全局 whitelist 手工维护，不受影响。"""
    p = os.path.join(cfg_dir, "whitelist.json")
    wl = {"entries": []}
    if os.path.exists(p):
        try:
            with open(p, encoding="utf-8") as f:
                wl = json.load(f)
        except (json.JSONDecodeError, OSError):
            wl = {"entries": []}
    existing = {}
    for e in wl.get("entries", []):
        existing[(str(e.get("type")), str(e.get("value")).strip())] = e
    default_exp = (datetime.datetime.now() + datetime.timedelta(days=180)).strftime("%Y-%m-%d")
    n_add = 0
    for a in db.query("SELECT type,value,name,level,owner,roles_json,assetClass,zone,ports "
                      "FROM assets"):
        roles = []
        try:
            roles = [str(r) for r in json.loads(a["roles_json"] or '["asset"]')]
        except (TypeError, ValueError):
            roles = ["asset"]
        if "asset" not in roles:
            continue  # noise/其他角色不参与渲染（防误静默，noise 走全局手工白名单）
        key = (str(a["type"] or "cidr"), str(a["value"]).strip())
        if key in existing:
            continue
        entry = {"type": a["type"] or "cidr", "value": a["value"],
                 "roles": roles, "assetClass": a["assetClass"] or "important",
                 "expires_at": default_exp,
                 "reason": "assets表渲染(v1.5)" + (" · " + a["name"] if a["name"] else "")}
        for f in ("name", "level", "owner", "zone", "ports"):
            if a[f]:
                entry[f] = a[f]
        wl.setdefault("entries", []).append(entry)
        existing[key] = entry
        n_add += 1
    if n_add:
        with open(p, "w", encoding="utf-8") as f:
            json.dump(wl, f, ensure_ascii=False, indent=1)
    return n_add


def _prepare_cfg_dir(bdir: str, mapping: dict) -> str:
    """mapping: {源列名 -> 标准字段}；生成批次本地配置目录（不改动 data/config）"""
    if not mapping:
        return CFG
    cfgb = os.path.join(bdir, "config")
    os.makedirs(cfgb, exist_ok=True)
    for name in engine.CONFIG_FILES:
        src = os.path.join(CFG, name + ".json")
        if os.path.exists(src):
            shutil.copyfile(src, os.path.join(cfgb, name + ".json"))
    _render_assets_into(cfgb)
    p = os.path.join(cfgb, "schema_map.json")
    with open(p, encoding="utf-8") as f:
        smap = json.load(f)
    fields = smap.setdefault("fields", {})
    for col, std in mapping.items():
        if std not in fields:
            fields[std] = {}
        fields[std]["source"] = col
    with open(p, "w", encoding="utf-8") as f:
        json.dump(smap, f, ensure_ascii=False, indent=1)
    return cfgb


# ---------- 二期：模板库辅助 ----------

def _as_mapping(mj):
    """mapping_json 兼容 dict 与 JSON 字符串两种入参"""
    if isinstance(mj, dict):
        return mj
    if isinstance(mj, str) and mj.strip():
        try:
            return json.loads(mj)
        except json.JSONDecodeError:
            raise HTTPException(400, "mapping_json 不是合法 JSON。下一步："
                                     "按 {\"columns\":{标准字段:源列名},\"value_maps\":{},\"time_format\":\"\"} 结构填写")
    return {}


def _load_template(tid: int):
    t = db.query_one("SELECT * FROM schema_templates WHERE id=?", (tid,))
    if not t:
        raise HTTPException(404, "模板不存在（id=%s）。下一步：GET /api/templates 查看已有模板" % tid)
    return t


def _render_template_cfg(bdir: str, tpl: dict) -> str:
    """模板 → 批次本地 schema_map（time/srcIp/destIp 必需，缺失报错）"""
    mj = _as_mapping(tpl["mapping_json"])
    cols = mj.get("columns") or {}
    missing = [f for f in ("time", "srcIp", "destIp") if f not in cols]
    if missing:
        raise HTTPException(400, "模板「%s」缺少必需字段映射: %s。下一步：编辑模板补充列映射"
                            % (tpl["name"], "、".join(missing)))
    cfgb = os.path.join(bdir, "config")
    os.makedirs(cfgb, exist_ok=True)
    for name in engine.CONFIG_FILES:
        src = os.path.join(CFG, name + ".json")
        if os.path.exists(src):
            shutil.copyfile(src, os.path.join(cfgb, name + ".json"))
    _render_assets_into(cfgb)
    fields = {}
    for std, col in cols.items():
        spec = {"source": col}
        if std in ("destPort", "srcPort", "hitCount"):
            spec["type"] = "int"
        fields[std] = spec
    vmaps = mj.get("value_maps") or {}
    sev_map = {str(k).lower(): str(v) for k, v in (vmaps.get("severity") or {}).items()}
    for k, v in BUILTIN_SEV_MAP.items():
        sev_map.setdefault(k, v)
    if "severity" in cols:
        fields["severity"] = {"source": cols["severity"], "map": sev_map, "default": "3"}
    else:
        fields["severity"] = {"default": "3", "_doc": "平台未提供等级，按内置词表/默认值降级"}
    fields.setdefault("protocol", {"default": "tcp"})
    fields.setdefault("appProtocol", {"default": ""})
    with open(os.path.join(cfgb, "schema_map.json"), "w", encoding="utf-8") as f:
        json.dump({"_version": "tpl-%s" % tpl["id"], "_doc": "模板渲染 schema_map",
                   "fields": fields}, f, ensure_ascii=False, indent=1)
    with open(os.path.join(bdir, "template.json"), "w", encoding="utf-8") as f:
        json.dump({"template_id": tpl["id"], "name": tpl["name"], "grain": tpl["grain"]},
                  f, ensure_ascii=False)
    return cfgb


def _asset_class_for(ip: str, wl_entries: list) -> str:
    for e in wl_entries:
        if "asset" not in e.get("roles", []):
            continue
        try:
            if e["type"] == "cidr" and ipaddress.ip_address(ip) in ipaddress.ip_network(e["value"], strict=False):
                return e.get("assetClass", "edge")
            if e["type"] == "ip" and ip == e["value"]:
                return e.get("assetClass", "edge")
        except ValueError:
            continue
    return "edge"


def _postprocess_entries(entries: list, tpl: dict, cfg_dir: str) -> dict:
    """模板批次归一化后处理：severity_source 判定 + 指纹 + 资产分级。
    返回 {fingerprint: severity_source} 供 grain=alert 事件回溯。"""
    mj = _as_mapping(tpl["mapping_json"])
    cols = mj.get("columns") or {}
    vmaps = mj.get("value_maps") or {}
    sev_col = cols.get("severity")
    vmap = {str(k).lower(): str(v) for k, v in (vmaps.get("severity") or {}).items()}
    wl = []
    p = os.path.join(cfg_dir, "whitelist.json")
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            wl = json.load(f).get("entries", [])
    fp_sev = {}
    for e in entries:
        raw = {}
        try:
            raw = json.loads(e.get("_srcLine") or "{}")
        except (TypeError, ValueError):
            raw = {}
        raw_sev = str(raw.get(sev_col, "") or "").strip() if sev_col else ""
        rl = raw_sev.lower()
        if not raw_sev or not sev_col:
            src = "default"
        elif rl in vmap:
            src = "platform"
        elif rl in BUILTIN_SEV_MAP:
            src = "inferred"
        elif raw_sev in ("1", "2", "3"):
            src = "platform"
        else:
            src = "default"
        if e.get("severity") not in ("1", "2", "3"):
            e["severity"] = "3"
        # normalize 会把所有值字符串化，hitCount 必须回转 int（score 引擎做 >20 数值比较）
        try:
            e["hitCount"] = int(float(e.get("hitCount", 1) or 1))
        except (TypeError, ValueError):
            e["hitCount"] = 1
        e["severity_source"] = src
        fp = _fingerprint(e)
        e["fingerprint"] = fp
        e["assetClass"] = _asset_class_for(str(e.get("destIp", "")), wl)
        fp_sev.setdefault(fp, src)
    return fp_sev


def _gk_sev_source_fn(batch_id: int, cfg_dir: str, fp_sev: dict):
    """grain=alert 模板批次：按 l1 同口径分组（group_keys+小时窗），组首条指纹回溯 severity_source"""
    rules = {}
    p = os.path.join(cfg_dir, "rules.json")
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            rules = json.load(f)
    agg = rules.get("aggregate", {})
    keys = agg.get("group_keys") or ["srcIp", "destIp", "ruleId"]
    win = agg.get("window", "1h")
    hour = int(win[:-1]) if win.endswith("h") else 1

    def bucket(t):
        try:
            ts = datetime.datetime.fromisoformat(str(t).replace("Z", "+00:00").replace(" ", "T"))
        except ValueError:
            ts = datetime.datetime.min
        ts = ts.replace(minute=0, second=0, microsecond=0)
        return ts - datetime.timedelta(hours=ts.hour % hour)

    rows = db.query("SELECT time,srcIp,destIp,ruleId,fingerprint FROM alerts "
                    "WHERE batch_id=? ORDER BY id", (batch_id,))
    gk_sev = {}
    for r in rows:
        gk = tuple(str(r[k]) for k in keys) + (bucket(r["time"]).isoformat(),)
        if gk not in gk_sev:
            gk_sev[gk] = fp_sev.get(r["fingerprint"], "platform")

    def fn(e):
        gk = tuple(str(e.get(k, "")) for k in keys) + (bucket(e.get("time", "")).isoformat(),)
        return gk_sev.get(gk)

    return fn


def _dump_merged(batch_id: int, path: str):
    """从 alerts 表导出合并后的全量归一化数据（去重口径唯一），供 l1/score 重跑"""
    rows = db.query("SELECT time,srcIp,srcPort,destIp,destPort,ruleId,ruleName,severity,"
                    "appProtocol,payload,raw FROM alerts WHERE batch_id=? ORDER BY id", (batch_id,))
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps({"time": r["time"], "srcIp": r["srcIp"], "srcPort": r["srcPort"],
                                "destIp": r["destIp"], "destPort": r["destPort"],
                                "protocol": "tcp", "appProtocol": r["appProtocol"],
                                "ruleId": r["ruleId"], "ruleName": r["ruleName"],
                                "severity": r["severity"], "payload": r["payload"],
                                "_srcLine": r["raw"]}, ensure_ascii=False) + "\n")


def _write_events(batch_id: int, evs: list, weights: dict,
                  sev_source=None, source_note: str = "") -> tuple:
    """scored.ndjson → events 表（仅保留非静默事件），返回 (kept, p0, p1, silent)。

    sev_source: 回调 event -> severity_source（grain=alert 模板批次按 l1 分组回溯）；
    source_note: grain=event 事件卡片来源标注（写入 score_explain.source）
    """
    conn = db.connect()
    conn.execute("DELETE FROM events WHERE batch_id=?", (batch_id,))
    ins, silent = [], 0
    for e in evs:
        if e.get("action") == "silent":
            silent += 1
            continue
        sev_src = e.get("severity_source") or ""
        if not sev_src and sev_source is not None:
            sev_src = sev_source(e) or ""
        if not sev_src:
            sev_src = "platform"
        explain = _score_explain(e, weights)
        explain["severity_source"] = sev_src
        if source_note:
            explain["source"] = source_note
        ins.append((batch_id, e.get("time", ""), e.get("srcIp", ""), e.get("srcPort", ""),
                    e.get("destIp", ""), e.get("destPort", ""), e.get("ruleId", ""),
                    e.get("ruleName", ""), str(e.get("severity", "")), e.get("score", 0),
                    e.get("priority", ""), e.get("action", "keep"), e.get("hitCount", 1),
                    e.get("assetClass", "edge"),
                    json.dumps(explain, ensure_ascii=False),
                    e.get("_srcLine", ""), sev_src))
    conn.executemany("INSERT INTO events(batch_id,time,srcIp,srcPort,destIp,destPort,ruleId,"
                     "ruleName,severity,score,priority,action,hitCount,assetClass,"
                     "score_explain,raw,severity_source) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", ins)
    # related_json：同源其他事件摘要（卡片"关联"用）
    rows = conn.execute("SELECT id,srcIp,ruleName,priority,time,score FROM events WHERE batch_id=?",
                        (batch_id,)).fetchall()
    by_src = {}
    for r in rows:
        by_src.setdefault(r["srcIp"], []).append(r)
    updates = []
    for r in rows:
        others = sorted(by_src[r["srcIp"]], key=lambda x: -(x["score"] or 0))
        rel = [{"id": o["id"], "ruleName": o["ruleName"], "priority": o["priority"],
                "time": o["time"], "score": o["score"]}
               for o in others if o["id"] != r["id"]][:8]
        updates.append((json.dumps(rel, ensure_ascii=False), r["id"]))
    conn.executemany("UPDATE events SET related_json=? WHERE id=?", updates)
    p0 = sum(1 for e in evs if e.get("priority") == "P0")
    p1 = sum(1 for e in evs if e.get("priority") == "P1")
    conn.commit()
    conn.close()
    return len(ins), p0, p1, silent


def _run_pipeline(batch_id: int, job_id: int, files_meta: list, cfg_dir: str, append: bool = False,
                  tpl: dict = None):
    """后台流水线：逐文件归一化→alerts去重合并→l1→score→events→统计。files_meta=[{path,name}]
    tpl 给定时走模板分支：grain=event 跳过 L1 直接评分；grain=alert 正常聚合但回溯 severity_source"""
    t0 = time.time()
    bdir = _batch_dir(batch_id)
    grain = (tpl or {}).get("grain", "alert")
    try:
        _update_job(job_id, status="running", progress=0.02, message="开始跑批")
        files_stat = []
        if append:
            row = db.query_one("SELECT files_json FROM batches WHERE id=?", (batch_id,))
            files_stat = json.loads((row["files_json"] if row else "") or "[]")
        weights = engine.load_configs(cfg_dir).get("weights", {})
        nfiles = len(files_meta)
        fp_sev = {}
        processed_all = []
        for i, fm in enumerate(files_meta):
            _update_job(job_id, progress=0.05 + 0.5 * i / max(nfiles, 1),
                        message="归一化 %s (%d/%d)" % (fm["name"], i + 1, nfiles))
            seq = len(files_stat) + i
            norm_path = os.path.join(bdir, "normalized_%d.ndjson" % seq)
            engine.run_normalize(fm["path"], norm_path, cfg_dir)
            entries = engine.read_ndjson(norm_path)
            if tpl:
                fp_sev = _postprocess_entries(entries, tpl, cfg_dir)
                with open(norm_path, "w", encoding="utf-8") as f:
                    for e in entries:
                        f.write(json.dumps(e, ensure_ascii=False) + "\n")
                if grain == "event":
                    processed_all.extend(entries)
            rows = [(batch_id, fm["name"], idx, e.get("time", ""), e.get("srcIp", ""),
                     str(e.get("srcPort", "")), e.get("destIp", ""), str(e.get("destPort", "")),
                     e.get("ruleId", ""), e.get("ruleName", ""), str(e.get("severity", "")),
                     e.get("appProtocol", ""), e.get("payload", ""), _fingerprint(e),
                     e.get("_srcLine", ""))
                    for idx, e in enumerate(entries, start=2)]
            conn = db.connect()
            before = conn.execute("SELECT COUNT(*) AS c FROM alerts WHERE batch_id=?",
                                  (batch_id,)).fetchone()["c"]
            conn.executemany("INSERT OR IGNORE INTO alerts(batch_id,file,line_no,time,srcIp,srcPort,"
                             "destIp,destPort,ruleId,ruleName,severity,appProtocol,payload,"
                             "fingerprint,raw) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
            conn.commit()
            after = conn.execute("SELECT COUNT(*) AS c FROM alerts WHERE batch_id=?",
                                 (batch_id,)).fetchone()["c"]
            conn.close()
            files_stat.append({"file": fm["name"], "rows": len(entries),
                               "dedup_drop": len(entries) - (after - before)})

        scorep = os.path.join(bdir, "scored.ndjson")
        if grain == "event":
            # 平台已聚合导出：跳过 L1，按指纹去重后直接评分（hitCount 取源 count 列）
            _update_job(job_id, progress=0.6, message="grain=event 跳过聚合，直接评分")
            combined, seen = [], set()
            for e in processed_all:
                fp = e.get("fingerprint") or _fingerprint(e)
                if fp in seen:
                    continue
                seen.add(fp)
                combined.append(e)
            ev_in = os.path.join(bdir, "events_in.ndjson")
            with open(ev_in, "w", encoding="utf-8") as f:
                for e in combined:
                    f.write(json.dumps(e, ensure_ascii=False) + "\n")
            engine.run_score(ev_in, scorep, cfg_dir)
            sev_source, source_note = None, "来自%s聚合导出" % tpl["name"]
        else:
            _update_job(job_id, progress=0.6, message="聚合降噪 l1（合并全量重跑）")
            merged = os.path.join(bdir, "merged.ndjson")
            _dump_merged(batch_id, merged)
            l1p = os.path.join(bdir, "l1_events.ndjson")
            engine.run_l1(merged, l1p, cfg_dir)
            _update_job(job_id, progress=0.78, message="评分分级 score")
            engine.run_score(l1p, scorep, cfg_dir)
            sev_source = _gk_sev_source_fn(batch_id, cfg_dir, fp_sev) if tpl else None
            source_note = ""
        _update_job(job_id, progress=0.88, message="事件入库")
        evs = engine.read_ndjson(scorep)
        n_events, p0, p1, silent = _write_events(batch_id, evs, weights,
                                                 sev_source=sev_source, source_note=source_note)

        _update_job(job_id, progress=0.92, message="IOC 确定性提取")
        ioc_n = 0
        try:
            ioc_n = iocs.extract_for_batch(batch_id)  # L1/评分后对 alerts.payload 正则提取
        except Exception as ex:  # noqa: BLE001 IOC 提取失败不阻断跑批主链
            _update_job(job_id, message="IOC 提取失败（不阻断）：%s" % str(ex)[:200])

        n_raw = sum(f.get("rows", 0) for f in files_stat)
        cfg_snapshot = engine.load_configs(cfg_dir)
        conn = db.connect()
        conn.execute("UPDATE batches SET n_raw=?, n_events=?, p0=?, p1=?, files_json=?, "
                     "config_json=?, config_hash=?, status='done' WHERE id=?",
                     (n_raw, n_events, p0, p1,
                      json.dumps(files_stat, ensure_ascii=False),
                      json.dumps(cfg_snapshot, ensure_ascii=False),
                      engine.config_hash(cfg_dir), batch_id))
        dur = round(time.time() - t0, 1)
        conn.execute("INSERT INTO metrics(batch_id,ts,data) VALUES(?,?,?)",
                     (batch_id, db.now_iso(),
                      json.dumps({"in": n_raw, "alerts": after, "groups": n_events + silent,
                                  "kept": n_events, "silent": silent, "dedup_drop_total":
                                      sum(f.get("dedup_drop", 0) for f in files_stat),
                                  "P0": p0, "P1": p1, "engine": "rules", "duration_s": dur,
                                  "iocs": ioc_n,
                                  "config_hash": engine.config_hash(cfg_dir)},
                                 ensure_ascii=False)))
        conn.commit()
        conn.close()
        _update_job(job_id, status="done", progress=1.0,
                    message="完成：原始 %d 行，事件 %d，P0 %d，P1 %d，耗时 %.1fs"
                            % (n_raw, n_events, p0, p1, dur))
        db.audit("batch_done", "batch:%d" % batch_id,
                 "raw=%d events=%d P0=%d P1=%d dur=%ss files=%s"
                 % (n_raw, n_events, p0, p1, dur, [f["file"] for f in files_stat]))
    except Exception as ex:
        msg = str(ex)[:600]
        _update_job(job_id, status="failed", message="失败：%s" % msg)
        db.execute("UPDATE batches SET status='failed' WHERE id=?", (batch_id,))
        db.audit("batch_failed", "batch:%d" % batch_id, msg)


# ---------- M1 导入预览 ----------

@app.post("/api/import/preview")
async def import_preview(file: UploadFile = File(...)):
    data = await file.read()
    if not data:
        raise HTTPException(400, "文件为空。下一步：重新从态势感知平台导出后再试")
    enc, text = _detect_encoding(data)
    rows = _csv_rows(text)
    if not rows:
        raise HTTPException(400, "未解析到表头。下一步：确认文件是 CSV 导出格式")
    header = [h.strip() for h in rows[0]]
    sample = rows[1:21]
    row_count_est = len(rows) - 1
    smap_sources = {}
    for std, spec in engine.load_configs(CFG).get("schema_map", {}).get("fields", {}).items():
        src = spec.get("source")
        if src and (src not in smap_sources or std == "ruleId"):
            smap_sources[src] = std
    alias = dict(ALIAS)
    alias.update(smap_sources)
    suggested = {}
    for col in header:
        std = alias.get(col)
        if std and col not in suggested.values():
            suggested[col] = std
    # 二期 v1.2：模板匹配（源列名集合 × 模板 columns 值集合 的 Jaccard，≥0.6 命中取最高分）
    hset = set(header)
    best_tpl, best_score = None, 0.0
    for t in db.query("SELECT id,name,grain,mapping_json FROM schema_templates"):
        try:
            mj = json.loads(t["mapping_json"] or "{}")
        except (TypeError, ValueError):
            continue
        tcols = {str(v).strip() for v in (mj.get("columns") or {}).values() if v}
        if not tcols:
            continue
        j = len(hset & tcols) / len(hset | tcols)
        if j > best_score:
            best_tpl, best_score = t, j
    hit = best_tpl is not None and best_score >= 0.6
    return {"encoding": enc, "columns": header, "sample_rows": sample,
            "row_count_est": row_count_est, "suggested_map": suggested,
            "detected_profile": core_triage.detect_header(header),
            "matched_template_id": best_tpl["id"] if hit else None,
            "matched_template_name": best_tpl["name"] if hit else None,
            "match_score": round(best_score, 4),
            "suggested_grain": best_tpl["grain"] if hit else "alert"}


# ---------- 二期 v1.2：多平台模板库 CRUD ----------

TPL_FIELDS = "id,name,platform,grain,mapping_json,created_at,updated_at"


@app.get("/api/templates")
def templates_list():
    return db.query("SELECT %s FROM schema_templates ORDER BY id" % TPL_FIELDS)


@app.get("/api/templates/{tpl_id}")
def template_detail(tpl_id: int):
    t = db.query_one("SELECT %s FROM schema_templates WHERE id=?" % TPL_FIELDS, (tpl_id,))
    if not t:
        raise HTTPException(404, "模板不存在。下一步：GET /api/templates 查看已有模板")
    return t


@app.post("/api/templates")
def template_create(payload: dict):
    name = str(payload.get("name") or "").strip()
    if not name:
        raise HTTPException(400, "模板名称必填。下一步：补充 name 后重试")
    grain = payload.get("grain", "alert")
    if grain not in ("alert", "event"):
        raise HTTPException(400, "grain 必须为 alert 或 event。下一步："
                                 "alert=原始告警导出，event=平台已聚合导出")
    mj = _as_mapping(payload.get("mapping_json"))
    if db.query_one("SELECT id FROM schema_templates WHERE name=?", (name,)):
        raise HTTPException(409, "模板名「%s」已存在。下一步：改名称后重试" % name)
    now = db.now_iso()
    tid = db.execute("INSERT INTO schema_templates(name,platform,grain,mapping_json,"
                     "created_at,updated_at) VALUES(?,?,?,?,?,?)",
                     (name, str(payload.get("platform") or ""), grain,
                      json.dumps(mj, ensure_ascii=False), now, now))
    db.audit("template_create", "template:%d" % tid, {"name": name, "grain": grain})
    return {"id": tid, "name": name, "grain": grain}


@app.put("/api/templates/{tpl_id}")
def template_update(tpl_id: int, payload: dict):
    old = db.query_one("SELECT * FROM schema_templates WHERE id=?", (tpl_id,))
    if not old:
        raise HTTPException(404, "模板不存在。下一步：GET /api/templates 查看已有模板")
    name = str(payload.get("name") or old["name"]).strip()
    dup = db.query_one("SELECT id FROM schema_templates WHERE name=? AND id<>?", (name, tpl_id))
    if dup:
        raise HTTPException(409, "模板名「%s」已被占用。下一步：改名称后重试" % name)
    grain = payload.get("grain", old["grain"])
    if grain not in ("alert", "event"):
        raise HTTPException(400, "grain 必须为 alert 或 event")
    mj = _as_mapping(payload.get("mapping_json", old["mapping_json"]))
    now = db.now_iso()
    db.execute("UPDATE schema_templates SET name=?,platform=?,grain=?,mapping_json=?,updated_at=? "
               "WHERE id=?",
               (name, str(payload.get("platform") or old["platform"] or ""), grain,
                json.dumps(mj, ensure_ascii=False), now, tpl_id))
    db.audit("template_update", "template:%d" % tpl_id,
             {"old": {"name": old["name"], "platform": old["platform"], "grain": old["grain"],
                      "mapping_json": old["mapping_json"]}})
    return {"id": tpl_id, "name": name, "grain": grain}


@app.delete("/api/templates/{tpl_id}")
def template_delete(tpl_id: int):
    old = db.query_one("SELECT * FROM schema_templates WHERE id=?", (tpl_id,))
    if not old:
        raise HTTPException(404, "模板不存在。下一步：GET /api/templates 查看已有模板")
    db.execute("DELETE FROM schema_templates WHERE id=?", (tpl_id,))
    db.audit("template_delete", "template:%d" % tpl_id,
             {"name": old["name"], "grain": old["grain"]})
    return {"ok": True, "deleted": old["name"]}


# ---------- 二期 v1.5：AI 自动生成模板（LLM 出草稿，人工确认后入库） ----------

_STD_FIELDS = ("time", "srcIp", "srcPort", "destIp", "destPort",
               "ruleId", "ruleName", "severity", "appProtocol", "payload")
_SEV_VALUES = ("critical", "high", "medium", "low", "info")

AI_TPL_PROMPT = """你是安全告警接入映射专家。给出某态势感知/NDR/WAF 平台导出 CSV 的列名与样例值，请把它映射为平台标准字段。
标准字段定义：
- time 告警时间(必填)；srcIp 源IP(必填)；srcPort 源端口；destIp 目的IP(必填)；destPort 目的端口
- ruleId 规则/特征ID；ruleName 规则/告警名称；severity 严重等级；appProtocol 应用协议；payload 载荷/详情/攻击载荷
只输出一个 JSON 对象，禁止 markdown、禁止任何解释文字：
{"template_name":"不超过20字的模板名","platform_guess":"平台类型","grain":"alert或event","columns":{"标准字段":"源列名"},"severity_map":{"源列取值":"critical/high/medium/low/info"},"unmatched":["无法映射的源列名"],"notes":"一句话说明"}
硬性规则：
1. columns 的值必须是源列名原文，一个源列名只能映射一个标准字段
2. severity_map 仅当等级列取值不是 1/2/3 数字时才给；映射值必须是 critical/high/medium/low/info 之一
3. 时间若分散在多列，选信息最全的一列并在 notes 说明
4. 宁缺毋滥：没有把握的映射放 unmatched，不要硬猜"""


def _parse_ai_tpl(content: str, cols: list):
    """解析并校验 LLM 模板草稿：标准字段白名单 + 源列存在性双重校验，防编造。
    返回 (draft, warnings)。"""
    draft_raw = llm_gate._extract_json(content)
    if not isinstance(draft_raw, dict):
        raise HTTPException(502, "AI 返回内容不是合法 JSON，无法解析。下一步：重试一次或改用手动映射")
    colset = {str(c).strip() for c in cols}
    warnings = []
    mapping, used = {}, set()
    for std, src in (draft_raw.get("columns") or {}).items():
        std, src = str(std).strip(), str(src).strip()
        if std not in _STD_FIELDS:
            warnings.append("忽略未知标准字段「%s」" % std)
            continue
        if src not in colset:
            warnings.append("忽略「%s → %s」：源列名不在文件表头中" % (std, src))
            continue
        if src in used:
            warnings.append("忽略「%s → %s」：该源列已映射给其他字段" % (std, src))
            continue
        used.add(src)
        mapping[std] = src
    missing = [f for f in ("time", "srcIp", "destIp") if f not in mapping]
    if missing:
        warnings.append("缺少必需映射：%s（按模板导入会报错，请在向导中补齐）" % "、".join(missing))
    sev_map = {}
    for k, v in (draft_raw.get("severity_map") or {}).items():
        if str(v).lower() in _SEV_VALUES:
            sev_map[str(k)] = str(v).lower()
        else:
            warnings.append("忽略非法 severity 映射 %s → %s" % (k, v))
    grain = draft_raw.get("grain") if draft_raw.get("grain") in ("alert", "event") else "alert"
    draft = {
        "name": str(draft_raw.get("template_name") or "").strip()[:40] or "AI生成模板",
        "platform": str(draft_raw.get("platform_guess") or "").strip()[:30],
        "grain": grain,
        "columns": mapping,
        "value_maps": sev_map,
        "unmatched": [str(x)[:60] for x in (draft_raw.get("unmatched") or []) if str(x).strip()][:20],
        "notes": str(draft_raw.get("notes") or "")[:200],
    }
    return draft, warnings


@app.post("/api/templates/ai_draft")
def template_ai_draft(payload: dict):
    """AI 自动整理模板：拿列名+样例值让 LLM 生成映射草稿。
    只返回草稿不落库——人工在模板向导里核对修改后，走 POST /api/templates 保存。"""
    cols = payload.get("columns") or []
    if isinstance(cols, str):
        cols = [c.strip() for c in cols.split(",") if c.strip()]
    rows = payload.get("sample_rows") or []
    if not cols:
        raise HTTPException(400, "缺少 columns（源列名清单）。下一步：先在导入中心对文件做预览，再点 AI 生成模板")
    cfgv = llm.get_cfg()
    if not cfgv.get("enabled"):
        raise HTTPException(400, "LLM 未启用。下一步：运营中心保存 llm_config 并开启 enabled")
    # 样例压缩：每列取前 5 行中首个非空值、截断 40 字符；另附前 3 个完整行——控制 token
    samples = []
    for i, c in enumerate(cols):
        v = ""
        for r in rows[:5]:
            if isinstance(r, (list, tuple)):
                cell = r[i] if i < len(r) else ""
            elif isinstance(r, dict):
                cell = r.get(c, "")
            else:
                cell = ""
            if cell not in (None, ""):
                v = str(cell)
                break
        samples.append("%s: %s" % (c, v[:40]))
    user_msg = ("源列名与样例值（列名: 首个非空样例）：\n" + "\n".join(samples)
                + "\n\n完整样例行（前3行）：\n"
                + json.dumps([[str(x)[:40] for x in r] for r in rows[:3]], ensure_ascii=False))
    try:
        content = llm.chat([{"role": "system", "content": AI_TPL_PROMPT},
                            {"role": "user", "content": user_msg}],
                           max_tokens=900, temperature=0)
    except llm.LLMError as ex:
        raise HTTPException(502, "LLM 调用失败：%s" % str(ex)[:300])
    draft, warnings = _parse_ai_tpl(content, cols)
    db.audit("template_ai_draft", "template:ai",
             {"model": cfgv.get("model", ""), "cols": len(cols),
              "mapped": len(draft["columns"]), "sev_map": len(draft["value_maps"])})
    return {"draft": draft, "warnings": warnings}


# ---------- M1.5 批次与多导出合并 ----------

@app.post("/api/batches")
async def create_batch(files: List[UploadFile] = File(...), name: str = Form(""),
                       mapping_json: str = Form(""), template_id: int = Form(0)):
    if not files:
        raise HTTPException(400, "未选择文件。下一步：导入中心至少选择 1 个告警导出文件")
    # 格式预检：读第一个文件表头探测导入 profile（idc / tda / None）。
    # 不识别且未给显式映射/模板 → 响亮报错列出表头，绝不静默猜列（批次 8 全 P2 事故的根因防线）
    head = await files[0].read(65536)
    await files[0].seek(0)
    header = core_triage.peek_header_bytes(head)
    profile = core_triage.detect_header(header)
    if profile is None and not template_id and not mapping_json:
        # 逐档案列出签名与实际表头的缺失列，指明该补哪个特征列
        hset = {str(h).strip() for h in header}
        diffs = []
        for pd in core_triage.describe_profiles():
            miss = [k for k in pd["signature"] if k not in hset]
            diffs.append("「%s」(%s) 签名%s" % (
                pd["id"], pd["name"], "缺失列: " + "、".join(miss) if miss else "不完整"))
        raise HTTPException(400, "无法识别导出格式：未匹配任何已注册设备档案。已注册：%s。"
                                 "识别到的表头：%s。下一步：在导入向导手动映射列，"
                                 "或先创建模板再导入；若是新设备导出，按 docs/新设备接入指南.md "
                                 "新增档案 JSON 即可自动识别"
                                 % ("；".join(diffs), " | ".join(header[:30])))
    mapping = None
    if mapping_json:
        try:
            mapping = json.loads(mapping_json)
        except json.JSONDecodeError:
            raise HTTPException(400, "mapping_json 不是合法 JSON。下一步：使用 preview 返回的 suggested_map")
    tpl = None
    if template_id:
        tpl = dict(_load_template(template_id))  # 给了模板就用模板渲染 schema_map，忽略 mapping_json
    batch_id = db.execute("INSERT INTO batches(name,created_at,status) VALUES(?,?, 'running')",
                          (name or "未命名批次", db.now_iso()))
    bdir = _batch_dir(batch_id)
    cfg_dir = _render_template_cfg(bdir, tpl) if tpl else _prepare_cfg_dir(bdir, mapping)
    files_meta = []
    for i, up in enumerate(files):
        fname = os.path.basename(up.filename or "file_%d.csv" % i)
        path = os.path.join(bdir, "input_%d_%s" % (i, fname))
        _save_upload(up, path)
        files_meta.append({"path": path, "name": fname})
    job_id = db.execute("INSERT INTO jobs(kind,status,progress,message,created_at,batch_id) "
                        "VALUES('pipeline','pending',0,'排队中',?,?)",
                        (db.now_iso(), batch_id))
    threading.Thread(target=_run_pipeline, daemon=True,
                     args=(batch_id, job_id, files_meta, cfg_dir, False, tpl)).start()
    return {"batch_id": batch_id, "job_id": job_id}


@app.post("/api/batches/{batch_id}/append")
async def append_batch(batch_id: int, files: List[UploadFile] = File(...),
                       template_id: int = Form(0)):
    b = db.query_one("SELECT id,status FROM batches WHERE id=?", (batch_id,))
    if not b:
        raise HTTPException(404, "批次不存在。下一步：先在导入中心创建批次")
    if b["status"] == "running":
        raise HTTPException(409, "批次正在跑批中。下一步：等待当前任务完成后再追加")
    if not files:
        raise HTTPException(400, "未选择文件。下一步：至少选择 1 个要追加的导出文件")
    bdir = _batch_dir(batch_id)
    tpl = None
    if template_id:
        tpl = dict(_load_template(template_id))
        cfg_dir = _render_template_cfg(bdir, tpl)
    else:
        # 追加未指定模板时沿用批次首建时的模板（template.json 侧车文件）
        tj = os.path.join(bdir, "template.json")
        if os.path.exists(tj):
            with open(tj, encoding="utf-8") as f:
                meta = json.load(f)
            tpl = dict(_load_template(meta.get("template_id", 0)))
            cfg_dir = _render_template_cfg(bdir, tpl)
        else:
            cfg_dir = os.path.join(bdir, "config")
            if not os.path.isdir(cfg_dir):
                cfg_dir = CFG
    files_meta = []
    base = int(time.time())
    for i, up in enumerate(files):
        fname = os.path.basename(up.filename or "append_%d.csv" % i)
        path = os.path.join(bdir, "input_%d_%s" % (base + i, fname))
        _save_upload(up, path)
        files_meta.append({"path": path, "name": fname})
    job_id = db.execute("INSERT INTO jobs(kind,status,progress,message,created_at,batch_id) "
                        "VALUES('pipeline','pending',0,'追加导入排队中',?,?)",
                        (db.now_iso(), batch_id))
    db.execute("UPDATE batches SET status='running' WHERE id=?", (batch_id,))
    threading.Thread(target=_run_pipeline, daemon=True,
                     args=(batch_id, job_id, files_meta, cfg_dir, True, tpl)).start()
    return {"batch_id": batch_id, "job_id": job_id}


@app.get("/api/jobs/{job_id}")
def get_job(job_id: int):
    j = db.query_one("SELECT id,kind,status,progress,message,created_at FROM jobs WHERE id=?",
                     (job_id,))
    if not j:
        raise HTTPException(404, "任务不存在。下一步：检查 job_id 是否正确")
    return j


@app.get("/api/batches")
def list_batches():
    rows = db.query("SELECT id,name,created_at,status,n_raw,n_events,p0,p1,files_json,config_hash "
                    "FROM batches ORDER BY id DESC")
    for r in rows:
        try:
            r["files_json"] = json.loads(r.get("files_json") or "[]")
        except Exception:
            r["files_json"] = []
    return rows


@app.get("/api/batches/{batch_id}")
def batch_detail(batch_id: int):
    b = db.query_one("SELECT * FROM batches WHERE id=?", (batch_id,))
    if not b:
        raise HTTPException(404, "批次不存在。下一步：先在导入中心创建批次")
    try:
        b["files_json"] = json.loads(b.get("files_json") or "[]")
    except Exception:
        b["files_json"] = []
    b["files"] = b["files_json"]
    b["config_hash"] = b.get("config_hash") or ""
    return b


# ---------- M2 告警逐条浏览 ----------

ALERT_SORTABLE = {"id", "time", "srcIp", "destIp", "ruleId", "ruleName", "severity"}
ALERT_COLS = ("id,batch_id,file,line_no,time,srcIp,srcPort,destIp,destPort,"
              "ruleId,ruleName,severity,appProtocol")


@app.get("/api/alerts")
def list_alerts(batch_id: int, page: int = 1, size: int = 50, q: str = "", ruleId: str = "",
                srcIp: str = "", destIp: str = "", port: str = "", severity: str = "",
                time_from: str = "", time_to: str = "", sort: str = "id"):
    where, args = ["batch_id=?"], [batch_id]
    if q:
        where.append("(srcIp LIKE ? OR destIp LIKE ? OR ruleName LIKE ? OR ruleId LIKE ?)")
        args += ["%%%s%%" % q] * 4
    if ruleId:
        where.append("ruleId LIKE ?"); args.append("%%%s%%" % ruleId)
    if srcIp:
        where.append("srcIp LIKE ?"); args.append("%%%s%%" % srcIp)
    if destIp:
        where.append("destIp LIKE ?"); args.append("%%%s%%" % destIp)
    if port:
        where.append("(srcPort=? OR destPort=?)"); args += [port, port]
    if severity:
        where.append("severity=?"); args.append(str(severity))
    if time_from:
        where.append("time>=?"); args.append(time_from)
    if time_to:
        where.append("time<=?"); args.append(time_to)
    if ":" in sort:
        sfield, sdir = sort.split(":", 1)
        sdir = "DESC" if sdir.lower().startswith("d") else "ASC"
    else:
        sfield, sdir = sort.lstrip("-"), ("DESC" if sort.startswith("-") else "ASC")
    if sfield not in ALERT_SORTABLE:
        sfield, sdir = "id", "ASC"
    order = "%s %s" % (sfield, sdir)
    wsql = " AND ".join(where)
    total = db.query_one("SELECT COUNT(*) AS c FROM alerts WHERE %s" % wsql, args)["c"]
    page, size = max(page, 1), min(max(size, 1), 200)
    rows = db.query("SELECT %s FROM alerts WHERE %s ORDER BY %s LIMIT ? OFFSET ?"
                    % (ALERT_COLS, wsql, order), args + [size, (page - 1) * size])
    return {"total": total, "page": page, "size": size, "rows": rows}


@app.get("/api/alerts/{alert_id}")
def alert_detail(alert_id: int):
    a = db.query_one("SELECT * FROM alerts WHERE id=?", (alert_id,))
    if not a:
        raise HTTPException(404, "告警不存在。下一步：刷新列表确认该行是否已被清理")
    return a


# ---------- M4 事件看板 ----------

@app.get("/api/events")
def list_events(batch_id: int = 0, batch_ids: str = "", priority: str = "", q: str = "",
                verdict: str = "", workflow: str = "", source: str = "",
                ai_suggestion: str = "",
                limit: int = 100, offset: int = 0):
    """v1.5.1：batch_ids（逗号分隔）为合并查看模式，优先于 batch_id"""
    batch_names = {}
    if batch_ids.strip():
        ids = []
        for tok in batch_ids.split(","):
            tok = tok.strip()
            if tok.isdigit() and int(tok) not in ids:
                ids.append(int(tok))
        if not ids:
            raise HTTPException(400, "batch_ids 为空或格式非法。下一步：勾选批次后重试")
        qs = ",".join("?" * len(ids))
        where, args = ["batch_id IN (%s)" % qs], ids
        for b in db.query("SELECT id,name FROM batches WHERE id IN (%s)" % qs, ids):
            batch_names[str(b["id"])] = b["name"]
    else:
        if not batch_id:
            raise HTTPException(400, "缺少 batch_id。下一步：选择批次后重试")
        where, args = ["batch_id=?"], [batch_id]
    if priority:
        where.append("priority=?"); args.append(priority)
    if ai_suggestion:
        if ai_suggestion not in ("threat", "uncertain", "false_positive"):
            raise HTTPException(400, "ai_suggestion 取值非法。下一步：使用 threat / uncertain / false_positive 之一，或留空查看全部")
        where.append("llm_suggestion=?"); args.append(ai_suggestion)
    if source == "llm_pending":
        # 仅 LLM 待复核：LLM 已判定（含自动误报）但人工未处置
        where.append("verdict_source LIKE 'llm%'")
    elif source == "llm":
        where.append("verdict_source LIKE 'llm%'")
    elif source == "ai_threat":
        # v1.4 B1：AI 确证威胁待复核（LLM 建议 threat 且人工未处置）
        where.append("llm_suggestion='threat' AND verdict=''")
    elif source == "human":
        where.append("verdict_source='human'")
    if verdict:
        if verdict in ("_none", "pending"):
            where.append("verdict=''")
        else:
            where.append("verdict=?"); args.append(verdict)
    if workflow:
        if workflow in ("_none", "pending"):
            where.append("workflow='待研判'")
        else:
            where.append("workflow=?"); args.append(workflow)
    if q:
        where.append("(srcIp LIKE ? OR destIp LIKE ? OR ruleName LIKE ?)")
        args += ["%%%s%%" % q] * 3
    wsql = " AND ".join(where)
    total = db.query_one("SELECT COUNT(*) AS c FROM events WHERE %s" % wsql, args)["c"]
    rows = db.query("SELECT id,batch_id,time,srcIp,srcPort,destIp,destPort,ruleId,ruleName,"
                    "severity,score,priority,hitCount,assetClass,verdict,verdict_note,"
                    "workflow,severity_source,verdict_source,llm_confidence,"
                    "llm_suggestion,llm_kill_chain,llm_exercise "
                    "FROM events WHERE %s "
                    "ORDER BY CASE priority WHEN 'P0' THEN 0 WHEN 'P1' THEN 1 ELSE 2 END, "
                    "score DESC LIMIT ? OFFSET ?" % wsql,
                    args + [min(limit, 500), max(offset, 0)])
    return {"total": total, "rows": rows, "batch_names": batch_names}


# ---------- 二期 B8 批量操作（单事务，audit 一条） ----------

@app.post("/api/events/bulk")
def events_bulk(payload: dict):
    ids = payload.get("ids") or []
    action = payload.get("action", "")
    note = payload.get("note", "")
    if not ids:
        raise HTTPException(400, "ids 不能为空。下一步：事件看板勾选至少 1 条再批量操作")
    valid_actions = ("confirmed", "false_positive", "workflow:已处置", "workflow:已闭环")
    if action not in valid_actions:
        raise HTTPException(400, "非法 action %s。下一步：action 必须为 %s"
                            % (action, " / ".join(valid_actions)))
    now = db.now_iso()
    done, failed = 0, []
    conn = db.connect()
    try:
        for eid in ids:
            try:
                eid = int(eid)
            except (TypeError, ValueError):
                failed.append({"id": eid, "reason": "事件 id 非法"}); continue
            row = conn.execute("SELECT id,workflow FROM events WHERE id=?", (eid,)).fetchone()
            if row is None:
                failed.append({"id": eid, "reason": "事件不存在"}); continue
            if action == "confirmed":
                cur_wf = row["workflow"] or "待研判"
                conn.execute("UPDATE events SET verdict='confirmed', verdict_note=?, verdict_at=?, "
                             "workflow=CASE WHEN workflow IN ('待研判','研判中') THEN '已确认' "
                             "ELSE workflow END, "
                             "workflow_at=CASE WHEN workflow IN ('待研判','研判中') THEN ? "
                             "ELSE workflow_at END WHERE id=?", (note, now, now, eid))
                if cur_wf in ("待研判", "研判中"):
                    conn.execute("INSERT INTO workflow_log(eid,from_state,to_state,actor,note,ts) "
                                 "VALUES(?,?,?,?,?,?)",
                                 (eid, cur_wf, "已确认", "local", note or "批量确认", now))
            elif action == "false_positive":
                conn.execute("UPDATE events SET verdict='false_positive', verdict_note=?, "
                             "verdict_at=? WHERE id=?", (note, now, eid))
            else:
                to = action.split(":", 1)[1]
                cur_wf = row["workflow"] or "待研判"
                if to not in WF_TRANSITIONS.get(cur_wf, set()):
                    allowed = "、".join(sorted(WF_TRANSITIONS.get(cur_wf, set()))) or "无（已闭环）"
                    failed.append({"id": eid, "reason": "非法流转 %s→%s，允许: %s"
                                   % (cur_wf, to, allowed)})
                    continue
                conn.execute("UPDATE events SET workflow=?, workflow_at=? WHERE id=?",
                             (to, now, eid))
                conn.execute("INSERT INTO workflow_log(eid,from_state,to_state,actor,note,ts) "
                             "VALUES(?,?,?,?,?,?)",
                             (eid, cur_wf, to, "local", note or "批量流转", now))
            done += 1
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    db.audit("bulk", "events", {"action": action, "count": done,
                                "total_ids": len(ids), "note": note})
    return {"done": done, "failed": failed}


@app.get("/api/events/{eid}")
def event_detail(eid: int):
    e = db.query_one("SELECT * FROM events WHERE id=?", (eid,))
    if not e:
        raise HTTPException(404, "事件不存在。下一步：刷新事件列表")
    # 事件层 raw 在一期流水线中未回填（恒空）——改为动态聚合该事件键下的样本告警
    try:
        samples = db.query(
            "SELECT id,line_no,file,time,srcIp,srcPort,destIp,destPort,ruleId,ruleName,severity,payload,raw "
            "FROM alerts WHERE batch_id=? AND srcIp=? AND destIp=? AND destPort IS ? AND ruleId=? "
            "AND ((raw IS NOT NULL AND raw!='') OR (payload IS NOT NULL AND payload!='')) "
            "ORDER BY time LIMIT 5",
            (e["batch_id"], e["srcIp"], e["destIp"], e.get("destPort"), e["ruleId"]))
    except Exception:
        samples = []
    e["samples"] = samples
    if samples:
        e["raw"] = "\n\n".join(s.get("raw") or "" for s in samples if s.get("raw"))
        e["raw_parsed"] = samples
    else:
        try:
            e["raw_parsed"] = json.loads(e.get("raw") or "{}")
        except (TypeError, ValueError):
            e["raw_parsed"] = {}
    try:
        e["score_explain_parsed"] = json.loads(e.get("score_explain") or "{}")
    except (TypeError, ValueError):
        e["score_explain_parsed"] = {}
    try:
        e["related"] = json.loads(e.get("related_json") or "[]")
    except (TypeError, ValueError):
        e["related"] = []
    # v1.5.2 研判上下文：方向 / 资产归属 / 端口画像比对 / IOC / 同目标攻击面
    ents = _asset_entries_cached()
    s_in = _is_internal(e["srcIp"], ents)
    d_in = _is_internal(e["destIp"], ents)
    da = _match_asset(e["destIp"], ents) or {}
    sa = _match_asset(e["srcIp"], ents) or {}
    direction = "内→内" if (s_in and d_in) else ("外→内" if d_in else ("内→外" if s_in else "外→外"))
    port_anomaly = None
    prof = da.get("ports_map") or {}
    if prof:
        try:
            hp = int(float(e["destPort"]))
            if hp not in prof:
                port_anomaly = hp
        except (TypeError, ValueError):
            pass
    ioc_rows = db.query("SELECT DISTINCT type,value FROM iocs WHERE event_id=? LIMIT 20", (eid,))
    iocs_out = [{"type": r["type"], "value": r["value"], "source": "AI"} for r in ioc_rows]
    seen_ioc = {(i["type"], i["value"].lower()) for i in iocs_out}
    for s in samples[:5]:  # 载荷确定性提取补充（正则 IOC 按批次存储无 event_id，现场跑保持同源）
        for t, vals in iocs.extract(s.get("payload", "")).items():
            for v in vals:
                if (t, v.lower()) not in seen_ioc:
                    seen_ioc.add((t, v.lower()))
                    iocs_out.append({"type": t, "value": v, "source": "载荷"})
    iocs_out = iocs_out[:20]
    same_dst_srcs = db.query_one(
        "SELECT COUNT(DISTINCT srcIp) AS c FROM events WHERE batch_id=? AND destIp=?",
        (e["batch_id"], e["destIp"]))["c"]
    e["ctx"] = {
        "direction": direction,
        "src_zone": (sa.get("zone") or ("内" if s_in else "外")),
        "dest_zone": (da.get("zone") or ("内" if d_in else "外")),
        "dest_asset": None if not da else {
            "name": da.get("name", ""), "zone": da.get("zone", ""),
            "assetClass": da.get("assetClass", ""), "level": da.get("level", ""),
            "owner": da.get("owner", ""),
            "ports": ",".join("%d/%s" % (p, proto) if proto else str(p)
                              for p, proto in sorted(prof.items())) if prof else ""},
        "src_registered": bool(sa),
        "src_internal": s_in,
        "port_anomaly": port_anomaly,
        "iocs": iocs_out,
        "same_dst_srcs": same_dst_srcs,
    }
    return e


@app.post("/api/events/{eid}/severity")
def set_event_severity(eid: int, payload: dict):
    """研判模式键盘 1/2/3 定级覆盖"""
    sev = str(payload.get("severity", ""))
    if sev not in ("1", "2", "3"):
        raise HTTPException(400, "severity 必须为 1/2/3。下一步：按键 1(高) 2(中) 3(低)")
    e = db.query_one("SELECT id,severity FROM events WHERE id=?", (eid,))
    if not e:
        raise HTTPException(404, "事件不存在")
    db.execute("UPDATE events SET severity=? WHERE id=?", (sev, eid))
    db.audit("event_severity", "event:%d" % eid, {"old": e["severity"], "new": sev})
    return {"ok": True, "severity": sev}


# ---------- 二期 M9 工单流 ----------

def _wf_stats(batch_id: int) -> dict:
    wf = {s: 0 for s in WF_STATES}
    for r in db.query("SELECT workflow, COUNT(*) AS n FROM events WHERE batch_id=? "
                      "GROUP BY workflow", (batch_id,)):
        if r["workflow"] in wf:
            wf[r["workflow"]] = r["n"]
    total = sum(wf[s] for s in WF_STATES)
    wf["处置率"] = round((wf["已处置"] + wf["已闭环"]) / total, 4) if total else 0.0
    return wf


@app.get("/api/workflow/{eid}")
def workflow_get(eid: int):
    e = db.query_one("SELECT id,workflow,workflow_at FROM events WHERE id=?", (eid,))
    if not e:
        raise HTTPException(404, "事件不存在。下一步：刷新事件列表")
    history = db.query("SELECT from_state,to_state,note,ts FROM workflow_log "
                       "WHERE eid=? ORDER BY id", (eid,))
    return {"current": e["workflow"] or "待研判", "workflow_at": e["workflow_at"] or "",
            "history": history}


@app.post("/api/workflow/{eid}")
def workflow_post(eid: int, payload: dict):
    to = str(payload.get("to") or "")
    if to not in ("研判中", "已确认", "已处置", "已闭环"):
        raise HTTPException(400, "非法目标状态「%s」。下一步：to 必须为 研判中/已确认/已处置/已闭环" % to)
    e = db.query_one("SELECT id,workflow FROM events WHERE id=?", (eid,))
    if not e:
        raise HTTPException(404, "事件不存在。下一步：刷新事件列表")
    cur = e["workflow"] or "待研判"
    allowed = WF_TRANSITIONS.get(cur, set())
    if to not in allowed:
        raise HTTPException(400, "非法流转 %s→%s。下一步：当前状态允许流转到 %s"
                            % (cur, to, "、".join(sorted(allowed)) or "无（已闭环，禁止回退）"))
    now = db.now_iso()
    conn = db.connect()
    conn.execute("UPDATE events SET workflow=?, workflow_at=? WHERE id=?", (to, now, eid))
    conn.execute("INSERT INTO workflow_log(eid,from_state,to_state,actor,note,ts) "
                 "VALUES(?,?,?,?,?,?)",
                 (eid, cur, to, str(payload.get("actor") or "local"),
                  str(payload.get("note") or ""), now))
    conn.commit()
    conn.close()
    db.audit("workflow", "event:%d" % eid,
             {"from": cur, "to": to, "note": payload.get("note", "")})
    return {"ok": True, "from": cur, "to": to, "workflow_at": now,
            "next": sorted(WF_TRANSITIONS.get(to, set()))}


# ---------- 处置反馈 + 撤销 ----------

def _golden_for_event(eid: int):
    out = []
    for r in db.query("SELECT * FROM golden_set ORDER BY id DESC"):
        try:
            if json.loads(r["payload"]).get("eid") == eid:
                out.append(r)
        except (TypeError, ValueError):
            continue
    return out


@app.post("/api/feedback/{eid}")
def feedback(eid: int, payload: dict):
    verdict = payload.get("verdict")
    if verdict not in ("confirmed", "false_positive"):
        raise HTTPException(400, "verdict 必须为 confirmed 或 false_positive。"
                                 "下一步：事件卡片点「确认威胁」或「标记误报」")
    e = db.query_one("SELECT * FROM events WHERE id=?", (eid,))
    if not e:
        raise HTTPException(404, "事件不存在")
    note = payload.get("note", "")
    now = db.now_iso()
    cur_wf = e["workflow"] or "待研判"
    wf_moved = verdict == "confirmed" and cur_wf in ("待研判", "研判中")
    # 一次事务：verdict + workflow 联动 + golden + 白名单
    conn = db.connect()
    conn.execute("UPDATE events SET verdict=?, verdict_note=?, verdict_at=? WHERE id=?",
                 (verdict, note, now, eid))
    if wf_moved:
        conn.execute("UPDATE events SET workflow='已确认', workflow_at=? WHERE id=?", (now, eid))
        conn.execute("INSERT INTO workflow_log(eid,from_state,to_state,actor,note,ts) "
                     "VALUES(?,?,?,?,?,?)", (eid, cur_wf, "已确认", "local",
                                             note or "复盘确认联动", now))
    seed = {"eid": eid, "batch_id": e["batch_id"], "verdict": verdict, "note": note,
            "features": {k: e[k] for k in ("srcIp", "destIp", "ruleId", "ruleName", "priority")},
            "expect": {"action": "escalate" if verdict == "confirmed" else "false_positive"}}
    conn.execute("INSERT INTO golden_set(added,source,payload) VALUES(?,?,?)",
                 (datetime.date.today().isoformat(),
                  "批次%s人工复盘" % e["batch_id"], json.dumps(seed, ensure_ascii=False)))
    if verdict == "false_positive" and payload.get("add_whitelist"):
        exp = (datetime.date.today() + datetime.timedelta(days=90)).isoformat()
        conn.execute("INSERT INTO assets(type,value,name,roles_json,assetClass,expires_at,"
                     "reason,created_at) VALUES('ip',?, '误报白名单素材', '[\"noise\"]', "
                     "'edge', ?, ?, ?)",
                     (e["srcIp"], exp, "复盘标记误报: %s" % note, now))
    conn.commit()
    conn.close()
    db.audit("feedback", "event:%d" % eid,
             {"verdict": verdict, "note": note, "add_whitelist": bool(payload.get("add_whitelist")),
              "workflow": "已确认" if wf_moved else cur_wf})
    return {"ok": True, "golden_written": True, "verdict_at": now,
            "workflow": "已确认" if wf_moved else cur_wf,
            "undo_window": "5 分钟内可调用 POST /api/feedback/%d/undo" % eid}


@app.post("/api/feedback/{eid}/undo")
def feedback_undo(eid: int):
    e = db.query_one("SELECT id,verdict,verdict_at FROM events WHERE id=?", (eid,))
    if not e:
        raise HTTPException(404, "事件不存在")
    if not e["verdict"]:
        raise HTTPException(400, "该事件当前无处置记录。下一步：无需撤销")
    try:
        vt = datetime.datetime.fromisoformat(e["verdict_at"])
        age = (datetime.datetime.now() - vt).total_seconds()
    except (TypeError, ValueError):
        age = 1e9
    if age > 300:
        raise HTTPException(400, "已超过 5 分钟撤销窗口（%d 秒前处置）。"
                                 "下一步：处置记录已入审计，可重新研判覆盖" % int(age))
    gids = [g["id"] for g in _golden_for_event(eid)]
    conn = db.connect()
    for gid in gids:
        conn.execute("DELETE FROM golden_set WHERE id=?", (gid,))
    conn.execute("UPDATE events SET verdict='', verdict_note='', verdict_at='' WHERE id=?", (eid,))
    conn.commit()
    conn.close()
    db.audit("feedback_undo", "event:%d" % eid,
             {"cleared_golden": gids, "age_s": int(age)})
    return {"ok": True, "golden_deleted": len(gids), "verdict_cleared": True}


@app.get("/api/golden")
def golden_list():
    return db.query("SELECT * FROM golden_set ORDER BY id DESC LIMIT 500")


# ---------- 统计 ----------

@app.get("/api/stats/{batch_id}")
def stats(batch_id: int):
    b = db.query_one("SELECT * FROM batches WHERE id=?", (batch_id,))
    if not b:
        raise HTTPException(404, "批次不存在。下一步：先跑一个批次")
    files = json.loads(b["files_json"] or "[]")
    dedup_total = sum(f.get("dedup_drop", 0) for f in files)
    by_priority = db.query("SELECT priority, COUNT(*) AS n FROM events WHERE batch_id=? "
                           "GROUP BY priority ORDER BY priority", (batch_id,))
    by_rule = db.query("SELECT ruleId, ruleName, COUNT(*) AS n FROM events WHERE batch_id=? "
                       "GROUP BY ruleId ORDER BY n DESC LIMIT 10", (batch_id,))
    by_hour = db.query("SELECT substr(time,12,2) AS h, COUNT(*) AS n FROM events "
                       "WHERE batch_id=? GROUP BY h ORDER BY h", (batch_id,))
    top_src = db.query("SELECT srcIp, COUNT(*) AS n FROM events WHERE batch_id=? "
                       "GROUP BY srcIp ORDER BY n DESC LIMIT 10", (batch_id,))
    trend_rows = db.query("SELECT id,created_at,n_raw,n_events,p0,p1 FROM batches "
                          "WHERE status='done' ORDER BY id DESC LIMIT 10")
    trend = [{"date": r["created_at"][:10], "p0": r["p0"], "p1": r["p1"],
              "n_raw": r["n_raw"], "n_events": r["n_events"]} for r in reversed(trend_rows)]
    return {"summary": {"n_raw": b["n_raw"], "n_events": b["n_events"], "p0": b["p0"],
                        "p1": b["p1"], "dedup_total": dedup_total},
            "by_priority": by_priority, "by_rule": by_rule, "by_hour": by_hour,
            "top_src": top_src, "trend": trend, "workflow_stats": _wf_stats(batch_id)}


# ---------- v1.7 同源关联（入口 stub）：路由必须注册在 /api/chains/{batch_id} 之前，
# 否则 "correlation" 会被 {batch_id} 捕获后 422；引擎实现在下方「同源关联引擎」区段 ----------

@app.get("/api/chains/correlation")
def chains_correlation(batch_id: int):
    return _chains_correlation_impl(batch_id)


# ---------- 二期 M5 攻击链视图 ----------

@app.get("/api/chains/{batch_id}")
def chains(batch_id: int, window_hours: float = 24, min_events: int = 2):
    if not db.query_one("SELECT id FROM batches WHERE id=?", (batch_id,)):
        raise HTTPException(404, "批次不存在。下一步：先跑一个批次")
    # 同源合并：同 srcIp 全批次合并成一条链（window_hours 仅用于事件归组展示，不切链）
    rows = db.query("SELECT id,time,srcIp,destIp,destPort,ruleId,ruleName,severity,priority "
                    "FROM events WHERE batch_id=? ORDER BY time", (batch_id,))
    ents = _asset_entries_cached()
    by_src = {}
    for r in rows:
        s_in = _is_internal(r["srcIp"], ents)
        d_in = _is_internal(r["destIp"], ents)
        direction = "in_in" if (s_in and d_in) else ("out_in" if d_in else ("in_out" if s_in else "ext_ext"))
        ev = {"id": r["id"], "time": r["time"], "ruleId": r["ruleId"],
              "ruleName": r["ruleName"], "destIp": r["destIp"], "destPort": r["destPort"],
              "priority": r["priority"], "stage": _stage(r["ruleName"], r["ruleId"]),
              "direction": direction}
        by_src.setdefault(r["srcIp"], []).append(ev)
    out = []
    for src, evs in by_src.items():
        if len(evs) < min_events:
            continue
        stages, ports, targets = [], [], []
        dirs = {"out_in": 0, "in_in": 0, "in_out": 0, "ext_ext": 0}
        for e in evs:
            dirs[e["direction"]] += 1
            if e["stage"] not in stages:
                stages.append(e["stage"])
            try:
                p = int(float(e["destPort"]))
            except (TypeError, ValueError):
                p = e["destPort"]
            if p not in ports:
                ports.append(p)
            if e["destIp"] and e["destIp"] not in targets:
                targets.append(e["destIp"])
        times = [e["time"] for e in evs if e["time"]]
        first, last = (min(times), max(times)) if times else ("", "")
        try:
            span = round((datetime.datetime.fromisoformat(last.replace(" ", "T")) -
                          datetime.datetime.fromisoformat(first.replace(" ", "T"))).total_seconds()
                         / 3600.0, 1)
        except (TypeError, ValueError):
            span = 0.0
        out.append({"srcIp": src, "first_time": first, "last_time": last,
                    "span_hours": span, "event_count": len(evs),
                    "stage_sequence": stages, "ports": ports,
                    "port_jump": len(ports) >= 3, "targets": targets, "events": evs,
                    "dirs": dirs,
                    "pure_third": dirs["ext_ext"] == len(evs) and len(evs) > 0})
    out.sort(key=lambda c: -c["event_count"])
    return {"chains": out, "total": len(out), "window_hours": window_hours,
            "min_events": min_events}


# ---------- v1.7 同源关联引擎（六维度，/api/chains/correlation，独立于现有 /api/chains 契约） ----------
# 路由必须声明在 /api/chains/{batch_id} 之前，否则 "correlation" 会被 {batch_id} 捕获后 422

# 同源关联阈值配置（全部可调；调小更敏感、调大更保守）
CORR_CFG = {
    "cseg_min_src": 3,          # 维度1：C 段内最少活跃源 IP 数
    "cseg_min_shared_rules": 2, # 维度1：C 段内被 ≥2 源共享的最少规则数
    "rule_window_min": 10,      # 维度2：手法组合指纹时间桶（分钟，桶近似滑动窗）
    "rule_fp_min_src": 2,       # 维度2：相同规则集合最少跨源数
    "rule_fp_min_events": 6,    # 维度2：该指纹桶内最少事件总量（过滤偶发噪声）
    "payload_fp_min_src": 2,    # 维度3：相同载荷/URL 指纹最少跨源数（单凭此即 high）
    "payload_window_hour": 1,   # 维度3：载荷指纹时间桶（小时）
    "target_min_events": 5,     # 维度4：仅统计事件数 ≥ 此值的源
    "target_jaccard": 0.6,      # 维度4：目标集合 Jaccard 阈值
    "target_bucket_cap": 60,    # 维度4：按主目标聚类后单桶最大源数（超限跳过防退化 O(n²)）
    "stage_seq_min_stages": 2,  # 维度5：阶段序列最少不同阶段数（过滤单一阶段平凡序列）
    "stage_seq_gap_min": 30,    # 维度5：序列同组内两源时间窗最大间隔（分钟）
    "burst_median_mult": 5,     # 维度6：小时事件量超批次小时中位数的倍数
    "burst_min_hour_events": 20,# 维度6：突发小时最少事件量（防小批次误触发）
    "burst_max_members": 30,    # 维度6：单突发组最多成员（按事件量取前）
    "merge_shared_members": 2,  # 跨维度组合：共享 ≥ 此数成员的组合并（basis 取并集）
    "max_groups": 200,          # 组数上限（按成员事件总量排序取前）
    "max_members_per_group": 60,# 单组成员数上限（按事件量取前，防超大组刷屏）
}

_CORR_BASIS_DOC = {
    "c_segment": "同C段", "rule_combo": "手法组合", "payload_fp": "载荷指纹",
    "target_overlap": "目标重叠", "stage_seq": "序列一致", "burst": "时间突发",
}


def _corr_cseg(ip: str) -> str:
    p = str(ip or "").split(".")
    return ".".join(p[:3]) if len(p) == 4 else str(ip or "?")


def _corr_ts(t: str):
    try:
        return datetime.datetime.fromisoformat(str(t).replace(" ", "T"))
    except (TypeError, ValueError):
        return None


def _corr_bucket(t: str, minutes: int) -> str:
    # 快路径：平台标准时间串 "YYYY-MM-DD HH:MM:SS" 直接字符串切片，免 datetime/strftime 开销
    t = str(t or "")
    if len(t) >= 16 and t[10] in (" ", "T"):
        try:
            m = int(t[14:16])
        except ValueError:
            return "?"
        return "%s%02d" % (t[:14], (m // minutes) * minutes)
    ts = _corr_ts(t)
    if ts is None:
        return "?"
    base = ts.replace(minute=(ts.minute // minutes) * minutes,
                      second=0, microsecond=0)
    return base.strftime("%Y-%m-%d %H:%M")


def _corr_hour(t: str) -> str:
    t = str(t or "")
    if len(t) >= 13 and t[10] in (" ", "T"):
        return t[:13] + ":00"
    ts = _corr_ts(t)
    return ts.strftime("%Y-%m-%d %H:00") if ts else "?"


_URL_RE = re.compile(r"https?://[^\s'\"]+", re.I)
_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_NUM_RE = re.compile(r"\d+")


def _corr_payload_fp(payload: str) -> str:
    """载荷/URL 归一化指纹：提 URL 取路径、去 IP/时间戳/数字参数后 hash。
    批次数据实况：payload 存于 alerts 表（events 表无该列），故本指纹在告警层计算后归并到源 IP。"""
    p = str(payload or "").strip()
    if not p:
        return ""
    try:
        from urllib.parse import unquote
        p = unquote(p)
    except Exception:  # noqa: BLE001
        pass
    m = _URL_RE.search(p)
    if m:  # URL 型载荷：保留路径骨架，去查询参数值
        path = m.group(0).split("?")[0]
        p = path
    p = _IP_RE.sub("<ip>", p)
    p = _NUM_RE.sub("<n>", p)
    if "<n><n>" in p:  # 仅在出现相邻数字占位时才做折叠（免全量正则）
        p = re.sub(r"<n>(?:<n>)+", "<n>", p)
    return hashlib.sha1(p.encode("utf-8", "ignore")).hexdigest()[:16]


def _corr_summary(basis: list, n_src: int, n_events: int, extra: str) -> str:
    parts = []
    if "payload_fp" in basis:
        parts.append("%d 个 IP 载荷/URL 归一化指纹一致，疑似同一工具批量发起" % n_src)
    if "c_segment" in basis:
        parts.append("同 C 段 %d IP 共享手法，疑似代理池/同源团伙" % n_src)
    if "rule_combo" in basis:
        parts.append("%d IP 在 %d 分钟窗内使用相同规则组合" % (n_src, CORR_CFG["rule_window_min"]))
    if "target_overlap" in basis:
        parts.append("%d IP 目标集合高度重叠，疑似协同探测" % n_src)
    if "stage_seq" in basis:
        parts.append("%d IP 攻击阶段序列一致且时间相邻" % n_src)
    if "burst" in basis:
        parts.append(extra or "时段事件量突增，跨源集中爆发")
    if not parts:
        parts.append("%d 个 IP 行为同源" % n_src)
    return "；".join(parts[:3]) + "（%d 事件）" % n_events


class _CorrGroup:
    __slots__ = ("members", "basis", "conf", "extra")

    def __init__(self, members, basis, conf, extra=""):
        self.members = members   # {src: {...}}
        self.basis = basis       # [str]
        self.conf = conf         # "high"|"medium"
        self.extra = extra


def _corr_union_groups(groups: list) -> list:
    """跨维度组合：共享 ≥ merge_shared_members 个成员的组合并（basis 取并集，置信度就高）。
    并查集按组索引，组数有限，非 O(n²) 事件级比对。"""
    n = len(groups)
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    by_src = {}
    for gi, g in enumerate(groups):
        for s in g.members:
            by_src.setdefault(s, []).append(gi)
    for s, gis in by_src.items():
        if len(gis) < 2:
            continue
        k = CORR_CFG["merge_shared_members"]
        # 同一源出现在多个组：仅当这些组之间共享 ≥k 个成员才合并——此处逐对检查组间共享成员数
        for i in range(len(gis)):
            for j in range(i + 1, len(gis)):
                a, b = gis[i], gis[j]
                if find(a) == find(b):
                    continue
                shared = len(groups[a].members.keys() & groups[b].members.keys())
                if shared >= k:
                    parent[find(b)] = find(a)
    merged = {}
    for gi, g in enumerate(groups):
        r = find(gi)
        if r not in merged:
            merged[r] = _CorrGroup({}, [], "medium", g.extra)
        m = merged[r]
        m.members.update(g.members)
        for b in g.basis:
            if b not in m.basis:
                m.basis.append(b)
        if g.conf == "high":
            m.conf = "high"
        if g.extra and not m.extra:
            m.extra = g.extra
    return list(merged.values())


def _chains_correlation_impl(batch_id: int):
    """同源关联：六维度（C段/手法组合/载荷指纹/目标重叠/序列一致/时间突发）纯哈希分组，
    无事件级两两比对（维度4 先按主目标聚桶再仅比桶内）。不动现有 /api/chains 契约。
    入口 stub 在上方 /api/chains/{batch_id} 之前注册。"""
    if not db.query_one("SELECT id FROM batches WHERE id=?", (batch_id,)):
        raise HTTPException(404, "批次不存在。下一步：先跑一个批次")
    t0 = time.perf_counter()
    rows = db.query("SELECT srcIp,destIp,time,ruleId,ruleName FROM events "
                    "WHERE batch_id=? ORDER BY time", (batch_id,))
    if not rows:
        return {"groups": [], "total": 0, "basis_doc": _CORR_BASIS_DOC,
                "cfg": CORR_CFG, "elapsed_ms": 0}

    # 源聚合（单遍）：事件量 / 规则集 / 目标集 / 阶段序列 / C段 / 首末时间 / 小时分布（维度6 复用）
    srcs = {}
    hour_n = {}
    for r in rows:
        h = _corr_hour(r["time"])
        hour_n[h] = hour_n.get(h, 0) + 1
        s = srcs.setdefault(r["srcIp"], {
            "src_ip": r["srcIp"], "count": 0, "rules": set(), "dests": set(),
            "dest_n": {}, "stages": [], "cseg": _corr_cseg(r["srcIp"]),
            "first": r["time"], "last": r["time"]})
        s["count"] += 1
        if r["ruleId"]:
            s["rules"].add(r["ruleId"])
        if r["ruleName"]:
            s["rules"].add(r["ruleName"])
        if r["destIp"]:
            s["dests"].add(r["destIp"])
            s["dest_n"][r["destIp"]] = s["dest_n"].get(r["destIp"], 0) + 1
        st = _stage(r["ruleName"], r["ruleId"])
        if st not in s["stages"]:
            s["stages"].append(st)
        if s["first"] and r["time"] and r["time"] < s["first"]:
            s["first"] = r["time"]
        if r["time"] and r["time"] > s["last"]:
            s["last"] = r["time"]

    raw_groups = []  # [_CorrGroup]

    # 维度1 同 C 段：/24 分组，段内 ≥3 活跃源且 ≥2 条规则被 ≥2 源共享 → high
    cseg_srcs = {}
    for s in srcs.values():
        cseg_srcs.setdefault(s["cseg"], []).append(s)
    for cseg, ss in cseg_srcs.items():
        if len(ss) < CORR_CFG["cseg_min_src"]:
            continue
        rule_n = {}
        for s in ss:
            for r in s["rules"]:
                rule_n[r] = rule_n.get(r, 0) + 1
        shared = sorted(r for r, n in rule_n.items()
                        if n >= 2)[:CORR_CFG["cseg_min_shared_rules"] * 3]
        if len(shared) < CORR_CFG["cseg_min_shared_rules"]:
            continue
        raw_groups.append(_CorrGroup(
            {s["src_ip"]: s for s in ss}, ["c_segment"], "high",
            "共享规则 %d 条" % len(shared)))

    # 维度2 手法组合指纹：时间桶内相同规则集合（排序串 hash）跨 ≥2 源 → high（每源指纹只算一次）
    src_fp = {k: hashlib.sha1("|".join(sorted(s["rules"])).encode("utf-8")).hexdigest()[:16]
              for k, s in srcs.items()}
    combo = {}  # (bucket, fp) -> {src: count}
    for r in rows:
        key = (_corr_bucket(r["time"], CORR_CFG["rule_window_min"]), src_fp[r["srcIp"]])
        c = combo.setdefault(key, {})
        c[r["srcIp"]] = c.get(r["srcIp"], 0) + 1
    for (bucket, fp), c in combo.items():
        if len(c) < CORR_CFG["rule_fp_min_src"]:
            continue
        total = sum(c.values())
        if total < CORR_CFG["rule_fp_min_events"]:
            continue
        members = {k: srcs[k] for k in c}
        first = min(srcs[k]["first"] for k in c)
        last = max(srcs[k]["last"] for k in c)
        raw_groups.append(_CorrGroup(
            members, ["rule_combo"], "high",
            "%s 窗内相同规则组合 %d 事件" % (bucket, total)))

    # 维度3 载荷/URL 归一化指纹：alerts 表 payload（events 无该列，降级说明见 _corr_payload_fp），
    # 同指纹同小时桶跨 ≥2 源 → high（单凭此即 high）
    for a in db.query("SELECT srcIp,time,payload FROM alerts WHERE batch_id=? "
                      "AND payload NOT IN ('','NULL')", (batch_id,)):
        fp = _corr_payload_fp(a["payload"])
        if not fp:
            continue
        s = srcs.get(a["srcIp"])
        if s is None:  # 该告警被聚合掉/源不在事件表（极少），跳过
            continue
        pfp = s.get("_pfps")
        if pfp is None:
            pfp = s["_pfps"] = {}
        key = (_corr_hour(a["time"]), fp)
        pfp[key] = pfp.get(key, 0) + 1
    pf = {}  # (hour, fp) -> set(src)
    for s in srcs.values():
        for key in (s.get("_pfps") or {}):
            pf.setdefault(key, set()).add(s["src_ip"])
    for key, ps in pf.items():
        if len(ps) < CORR_CFG["payload_fp_min_src"]:
            continue
        raw_groups.append(_CorrGroup(
            {k: srcs[k] for k in ps}, ["payload_fp"], "high",
            "%s 指纹 %s" % (key[0], key[1][:8])))

    # 维度4 目标集合重叠：仅事件数 ≥5 的源，按主目标聚桶后仅比桶内（防 O(n²)），
    # Jaccard ≥0.6 并查集成组 → medium
    big = [s for s in srcs.values() if s["count"] >= CORR_CFG["target_min_events"] and s["dests"]]
    top_dest = {}
    for s in big:
        d = max(s["dest_n"].items(), key=lambda kv: kv[1])[0]
        top_dest.setdefault(d, []).append(s)
    for d, ss in top_dest.items():
        if len(ss) < 2 or len(ss) > CORR_CFG["target_bucket_cap"]:
            continue
        uf = list(range(len(ss)))

        def find(x):
            while uf[x] != x:
                uf[x] = uf[uf[x]]
                x = uf[x]
            return x
        for i in range(len(ss)):
            for j in range(i + 1, len(ss)):
                a, b = ss[i]["dests"], ss[j]["dests"]
                jac = len(a & b) / len(a | b)
                if jac >= CORR_CFG["target_jaccard"]:
                    uf[find(j)] = find(i)
        clusters = {}
        for i in range(len(ss)):
            clusters.setdefault(find(i), []).append(ss[i])
        for cl in clusters.values():
            if len(cl) < 2:
                continue
            raw_groups.append(_CorrGroup(
                {s["src_ip"]: s for s in cl}, ["target_overlap"], "medium",
                "主目标 %s" % d))

    # 维度5 行为序列指纹：≥2 个不同阶段且序列一致 + 时间窗相邻 → medium
    seq_map = {}
    for s in srcs.values():
        if len(s["stages"]) < CORR_CFG["stage_seq_min_stages"]:
            continue
        seq_map.setdefault(tuple(s["stages"]), []).append(s)
    for seq, ss in seq_map.items():
        ss.sort(key=lambda x: x["first"])
        cur = [ss[0]]
        gap = datetime.timedelta(minutes=CORR_CFG["stage_seq_gap_min"])

        def flush(bucket):
            if len(bucket) >= 2:
                raw_groups.append(_CorrGroup(
                    {s["src_ip"]: s for s in bucket}, ["stage_seq"], "medium",
                    "序列 " + "→".join(seq)))
        for prev, s in zip(ss, ss[1:]):
            pt, t = _corr_ts(prev["last"]), _corr_ts(s["first"])
            if pt and t and (t - pt) <= gap:
                cur.append(s)
            else:
                flush(cur)
                cur = [s]
        flush(cur)

    # 维度6 时间突发：小时事件量超批次小时中位数 5 倍 → 该窗内跨源归组 medium（低优先兜底，
    # 排除已入高置信组的源，避免大量重复归组）。hour_n 已在源聚合单遍中统计
    highs = {s for g in raw_groups if g.conf == "high" for s in g.members}
    vals = sorted(hour_n.values())
    med = vals[len(vals) // 2] if vals else 0
    if med > 0:
        for h, n in sorted(hour_n.items(), key=lambda kv: -kv[1]):
            if n < med * CORR_CFG["burst_median_mult"] or n < CORR_CFG["burst_min_hour_events"]:
                continue
            in_h = {}
            for r in rows:
                if _corr_hour(r["time"]) == h and r["srcIp"] not in highs:
                    in_h.setdefault(r["srcIp"], 0)
                    in_h[r["srcIp"]] += 1
            if len(in_h) < 2:
                continue
            top = sorted(in_h.items(), key=lambda kv: -kv[1])[:CORR_CFG["burst_max_members"]]
            raw_groups.append(_CorrGroup(
                {k: srcs[k] for k, _ in top}, ["burst"], "medium",
                "%s 事件量 %d（中位数×%.1f）" % (h, n, n / med)))

    # 跨维度组合 + 上限 + 输出
    groups = _corr_union_groups(raw_groups)
    for g in groups:
        g.members = dict(sorted(g.members.items(),
                                key=lambda kv: -kv[1]["count"])[:CORR_CFG["max_members_per_group"]])
    groups.sort(key=lambda g: -sum(m["count"] for m in g.members.values()))
    groups = groups[:CORR_CFG["max_groups"]]
    out = []
    for i, g in enumerate(groups, 1):
        ms = sorted(g.members.values(), key=lambda s: -s["count"])
        anchor = ms[0]
        times = [x["first"] for x in ms if x["first"]] + [x["last"] for x in ms if x["last"]]
        out.append({
            "group_id": "g%d" % i,
            "confidence": g.conf,
            "basis": g.basis,
            "anchor": {"src_ip": anchor["src_ip"], "event_count": anchor["count"]},
            "members": [{"src_ip": s["src_ip"], "event_count": s["count"],
                         "c_segment": s["cseg"],
                         "shared_rules": sorted(s["rules"])[:12],
                         "first_seen": s["first"], "last_seen": s["last"]}
                        for s in ms],
            "window": {"start": min(times) if times else "", "end": max(times) if times else ""},
            "summary": _corr_summary(g.basis, len(ms),
                                     sum(m["count"] for m in g.members.values()), g.extra),
        })
    return {"groups": out, "total": len(out), "basis_doc": _CORR_BASIS_DOC,
            "cfg": CORR_CFG,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1)}


# ---------- v1.5 内网视角（内对内）：direction 判定 + 沦陷资产榜 + 横向链 + 回流清单 ----------

def _asset_entries():
    """资产判定条目：DB assets(asset 角色) ∪ 全局 whitelist(asset 角色)。
    预解析网络对象。公网段编址的企业内网（如 111.111/16）靠资产条目覆盖，不误判为外。"""
    entries = []
    seen = set()

    def add(e):
        key = (str(e["type"]), str(e["value"]).strip())
        if key in seen or not e["value"]:
            return
        seen.add(key)
        try:
            if e["type"] == "cidr":
                e["net"] = ipaddress.ip_network(e["value"], strict=False)
                e["plen"] = e["net"].prefixlen
            else:
                e["ipobj"] = ipaddress.ip_address(e["value"])
        except ValueError:
            return
        ports = {}
        for m in _PORT_RE.finditer(str(e.get("ports") or "")):
            p = int(m.group(1))
            if 1 <= p <= 65535:
                ports.setdefault(p, (m.group(2) or "").lower())
        e["ports_map"] = ports
        entries.append(e)

    for a in db.query("SELECT type,value,name,level,owner,assetClass,zone,ports FROM assets"):
        add({"type": a["type"] or "cidr", "value": a["value"], "name": a["name"],
             "level": a["level"], "owner": a["owner"], "assetClass": a["assetClass"],
             "zone": a["zone"] or "", "ports": a["ports"] or ""})
    gp = os.path.join(CFG, "whitelist.json")
    if os.path.exists(gp):
        try:
            with open(gp, encoding="utf-8") as f:
                for e in json.load(f).get("entries", []):
                    if "asset" in e.get("roles", []):
                        add({"type": e.get("type", "cidr"), "value": e.get("value"),
                             "name": e.get("name", ""), "level": e.get("level", ""),
                             "owner": e.get("owner", ""), "assetClass": e.get("assetClass", "important"),
                             "zone": e.get("zone", ""), "ports": e.get("ports", "")})
        except (json.JSONDecodeError, OSError):
            pass
    return entries


def _match_asset(ip, entries):
    """命中资产条目：主机条目精确 / 网段条目包含（网段按前缀长度降序 = 最长前缀优先）"""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for e in entries:
        if "ipobj" in e and e["ipobj"] == a:
            return e
    best = None
    for e in entries:
        if "net" in e and a in e["net"]:
            if best is None or e["plen"] > best["plen"]:
                best = e
    return best


def _is_internal(ip, entries):
    """内网判定：命中资产条目 → 内（优先，覆盖公网段编址）；否则 RFC1918 私网 → 内"""
    if not ip:
        return False
    if _match_asset(ip, entries):
        return True
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _internal_view(batch_id):
    """内网视角聚合：四向计数 / 沦陷资产榜 / 内对内横向链 / 未登记内网 IP"""
    entries = _asset_entries()
    rows = db.query("SELECT id,time,srcIp,destIp,destPort,ruleId,ruleName,severity,priority,score "
                    "FROM events WHERE batch_id=? ORDER BY time", (batch_id,))
    evs = []
    for r in rows:
        s_in = _is_internal(r["srcIp"], entries)
        d_in = _is_internal(r["destIp"], entries)
        direction = "in_in" if (s_in and d_in) else ("out_in" if d_in else ("in_out" if s_in else "skip"))
        if direction == "skip":
            continue
        ev = dict(r)
        ev["s_in"], ev["d_in"], ev["direction"] = s_in, d_in, direction
        ev["stage"] = _stage(r["ruleName"], r["ruleId"])
        evs.append(ev)

    def brief(e, kind):
        return {"kind": kind, "id": e["id"], "time": e["time"], "ruleId": e["ruleId"],
                "ruleName": e["ruleName"], "severity": e["severity"], "priority": e["priority"],
                "stage": e["stage"],
                "srcIp": e["srcIp"], "destIp": e["destIp"], "destPort": e["destPort"]}

    # 未登记内网 IP（RFC1918 内但无资产条目）
    unreg = {}
    for e in evs:
        for ip, is_in in ((e["srcIp"], e["s_in"]), (e["destIp"], e["d_in"])):
            if is_in and ip and ip != "0.0.0.0" and not _match_asset(ip, entries):
                u = unreg.setdefault(ip, {"ip": ip, "count": 0, "first_time": e["time"],
                                          "ports": set()})
                u["count"] += 1
                if e["time"] and e["time"] < u["first_time"]:
                    u["first_time"] = e["time"]
                try:
                    u["ports"].add(int(float(e["destPort"])))
                except (TypeError, ValueError):
                    pass

    # 沦陷资产榜（目的侧为内）
    victims = {}
    for e in evs:
        dip = e["destIp"]
        if not dip:
            continue
        v = victims.setdefault(dip, {
            "ip": dip, "attack_events": 0, "rules": set(), "srcs": set(), "stages": [],
            "p0": 0, "first_attacked": e["time"], "last_attacked": e["time"],
            "cross_zone_n": 0, "port_anomaly_n": [], "lateral_events": 0,
            "entry_candidates": [], "beacon_candidates": []})
        if e["time"]:
            if e["time"] < v["first_attacked"]:
                v["first_attacked"] = e["time"]
            if e["time"] > v["last_attacked"]:
                v["last_attacked"] = e["time"]
        if e["direction"] == "in_out":
            continue  # 目的侧是外，不算被攻击；回连候选按 src 侧单独统计
        v["attack_events"] += 1
        v["rules"].add(e["ruleId"] or e["ruleName"])
        v["srcs"].add(e["srcIp"])
        if e["stage"] not in v["stages"]:
            v["stages"].append(e["stage"])
        if e["priority"] == "P0":
            v["p0"] += 1
        dst_zone = _zone_of_cached(dip, entries)
        src_zone = _zone_of_cached(e["srcIp"], entries) if e["s_in"] else ""
        if e["s_in"] and src_zone and dst_zone and src_zone != dst_zone:
            v["cross_zone_n"] += 1
        prof = _ports_of_cached(dip, entries)
        if prof:
            try:
                hitp = int(float(e["destPort"]))
                if hitp not in prof:
                    v["port_anomaly_n"].append(hitp)
            except (TypeError, ValueError):
                pass
        if e["direction"] == "out_in" and len(v["entry_candidates"]) < 5:
            v["entry_candidates"].append(brief(e, "entry"))
        elif e["direction"] == "in_in":
            v["lateral_events"] += 1

    # 横向源标记（同一 IP 发起过内→内）+ 回连候选 + 时间线
    lateral_srcs = {}
    for e in evs:
        if e["direction"] == "in_in":
            lateral_srcs.setdefault(e["srcIp"], 0)
            lateral_srcs[e["srcIp"]] += 1
    for e in evs:
        if e["direction"] == "in_out" and e["srcIp"] in victims and \
                len(victims[e["srcIp"]]["beacon_candidates"]) < 5:
            victims[e["srcIp"]]["beacon_candidates"].append(brief(e, "beacon"))
    out_victims = []
    for ip, v in victims.items():
        a = _match_asset(ip, entries)
        v["asset_name"] = (a or {}).get("name", "")
        v["zone"] = (a or {}).get("zone", "") or "unknown"
        v["level"] = (a or {}).get("level", "")
        v["owner"] = (a or {}).get("owner", "")
        v["registered"] = bool(a)
        v["dual_evidence"] = ip in lateral_srcs and v["attack_events"] > 0
        v["lateral_source"] = ip in lateral_srcs
        v["port_anomaly"] = len(v["port_anomaly_n"]) > 0
        v["port_anomaly_ports"] = sorted(set(v["port_anomaly_n"]))[:20]
        v["cross_zone"] = v["cross_zone_n"] > 0
        v["rule_count"] = len(v["rules"])
        v["src_count"] = len(v["srcs"])
        score = (40 if v["dual_evidence"] else 0) + (25 if v["cross_zone"] else 0) + \
                (20 if v["port_anomaly"] else 0) + v["p0"] * 5 + v["attack_events"] / 100.0
        v["score"] = min(100.0, round(score, 1))
        # 沦陷时间线：被打(外→内) + 横向(内→内，作为源或目标) + 回连(内→外) 按时间合并
        tl = []
        for e in evs:
            if e["time"] and (e["destIp"] == ip or e["srcIp"] == ip) and \
                    (e["direction"] == "in_in" or e["direction"] == "out_in" and e["destIp"] == ip
                     or e["direction"] == "in_out" and e["srcIp"] == ip):
                kind = {"out_in": "entry", "in_in": "lateral", "in_out": "beacon"}[e["direction"]]
                tl.append(brief(e, kind))
        tl.sort(key=lambda x: x["time"] or "")
        v["timeline"] = tl[:20]
        v["timeline_total"] = len(tl)
        for k in ("rules", "srcs", "stages", "port_anomaly_n"):
            v[k] = (sorted(v[k]) if isinstance(v[k], set) else v[k]) if k != "stages" else v[k]
        v["stages"] = v["stages"][:6]
        del v["port_anomaly_n"]
        out_victims.append(v)
    out_victims.sort(key=lambda v: (-v["score"], -v["attack_events"]))

    # 内对内横向链（按 srcIp 聚合，复用攻击链口径）
    lat_groups = {}
    for e in evs:
        if e["direction"] != "in_in":
            continue
        g = lat_groups.setdefault(e["srcIp"], {
            "srcIp": e["srcIp"], "events": [], "targets": set(), "ports": set(), "stages": [],
            "cross_zone_n": 0, "port_anomaly_n": 0, "first": e["time"], "last": e["time"]})
        g["events"].append(e)
        g["targets"].add(e["destIp"])
        try:
            g["ports"].add(int(float(e["destPort"])))
        except (TypeError, ValueError):
            pass
        if e["stage"] not in g["stages"]:
            g["stages"].append(e["stage"])
        if e["time"]:
            if e["time"] < g["first"]:
                g["first"] = e["time"]
            if e["time"] > g["last"]:
                g["last"] = e["time"]
        szone = _zone_of_cached(e["srcIp"], entries)
        dzone = _zone_of_cached(e["destIp"], entries)
        if szone and dzone and szone != dzone:
            g["cross_zone_n"] += 1
        prof = _ports_of_cached(e["destIp"], entries)
        if prof:
            try:
                if int(float(e["destPort"])) not in prof:
                    g["port_anomaly_n"] += 1
            except (TypeError, ValueError):
                pass
    laterals = []
    for src, g in lat_groups.items():
        a = _match_asset(src, entries)
        laterals.append({
            "srcIp": src, "asset_name": (a or {}).get("name", ""),
            "zone": (a or {}).get("zone", "") or "unknown",
            "event_count": len(g["events"]), "target_count": len(g["targets"]),
            "targets": sorted(g["targets"])[:30], "ports": sorted(g["ports"])[:30],
            "stages": g["stages"][:6], "first_time": g["first"], "last_time": g["last"],
            "cross_zone_n": g["cross_zone_n"], "port_anomaly_n": g["port_anomaly_n"],
            "unreg_targets": sum(1 for t in g["targets"] if t in unreg),
            "sample": [brief(e, "lateral") for e in g["events"][:10]]})
    laterals.sort(key=lambda g: (-g["cross_zone_n"], -g["port_anomaly_n"], -g["event_count"]))

    summary = {
        "n_in_in": sum(1 for e in evs if e["direction"] == "in_in"),
        "n_out_in": sum(1 for e in evs if e["direction"] == "out_in"),
        "n_in_out": sum(1 for e in evs if e["direction"] == "in_out"),
        "p0_in_in": sum(1 for e in evs if e["direction"] == "in_in" and e["priority"] == "P0"),
        "dual_evidence_n": sum(1 for v in out_victims if v["dual_evidence"]),
        "victims_total": len(out_victims),
        "lateral_chains": len(laterals),
        "unreg_n": len(unreg),
        "asset_entries": len(entries),
    }
    return {"summary": summary,
            "victims": out_victims[:50], "victims_total": len(out_victims),
            "laterals": laterals[:50], "laterals_total": len(laterals),
            "unreg": [{"ip": u["ip"], "count": u["count"], "first_time": u["first_time"],
                       "ports": sorted(u["ports"])[:20]}
                      for u in sorted(unreg.values(), key=lambda x: -x["count"])][:50],
            "unreg_total": len(unreg)}


def _zone_of_cached(ip, entries):
    a = _match_asset(ip, entries)
    return (a or {}).get("zone", "") or ""


def _ports_of_cached(ip, entries):
    a = _match_asset(ip, entries)
    return (a or {}).get("ports_map") or {}


@app.get("/api/internal/{batch_id}")
def internal_view(batch_id: int, window_hours: float = 24):
    """内网视角：内对内告警降噪与沦陷溯源（v1.5 契约 §3）。
    说明：基于态势感知告警，只能看到被检测到的攻击尝试；入口为时间序推断。"""
    if not db.query_one("SELECT id FROM batches WHERE id=?", (batch_id,)):
        raise HTTPException(404, "批次不存在。下一步：先跑一个批次")
    return _internal_view(batch_id)


# ---------- 二期 M6 大屏聚合 API ----------

@app.get("/api/screen")
def screen_default():
    return _screen(None)


@app.get("/api/screen/{batch_id}")
def screen_batch(batch_id: int):
    return _screen(batch_id)


def _screen(batch_id):
    if batch_id:
        b = db.query_one("SELECT * FROM batches WHERE id=?", (batch_id,))
        if not b:
            raise HTTPException(404, "批次不存在。下一步：GET /api/batches 查看已有批次")
    else:
        b = db.query_one("SELECT * FROM batches WHERE status='done' ORDER BY id DESC LIMIT 1")
        if not b:
            raise HTTPException(404, "暂无完成批次。下一步：先在导入中心跑一个批次")
    bid = b["id"]
    files = json.loads(b["files_json"] or "[]")
    dedup_total = sum(f.get("dedup_drop", 0) for f in files)
    silent = 0
    m = db.query_one("SELECT data FROM metrics WHERE batch_id=? ORDER BY id DESC LIMIT 1", (bid,))
    if m:
        try:
            silent = int(json.loads(m["data"]).get("silent", 0))
        except (TypeError, ValueError):
            silent = 0
    n_raw, n_events = b["n_raw"] or 0, b["n_events"] or 0
    p0, p1 = b["p0"] or 0, b["p1"] or 0
    funnel = [{"stage": "原始告警", "v": n_raw},
              {"stage": "聚合事件", "v": n_events + silent},
              {"stage": "保留事件", "v": n_events},
              {"stage": "P0", "v": p0},
              {"stage": "P1", "v": p1}]
    keep_rate = round(n_events / n_raw, 4) if n_raw else 0.0
    # 分类×分级矩阵（Top10 分类）
    matrix = {}
    for r in db.query("SELECT ruleId, severity, COUNT(*) AS n FROM events WHERE batch_id=? "
                      "GROUP BY ruleId, severity", (bid,)):
        d = matrix.setdefault(r["ruleId"], {"ruleId": r["ruleId"], "1": 0, "2": 0, "3": 0})
        if str(r["severity"]) in d:
            d[str(r["severity"])] = r["n"]
    by_class_severity = sorted(matrix.values(),
                               key=lambda d: -(d["1"] + d["2"] + d["3"]))[:10]
    top_src = [{"ip": r["srcIp"], "n": r["n"]} for r in
               db.query("SELECT srcIp, COUNT(*) AS n FROM events WHERE batch_id=? "
                        "GROUP BY srcIp ORDER BY n DESC LIMIT 10", (bid,))]
    top_dst = [{"ip": r["destIp"], "n": r["n"]} for r in
               db.query("SELECT destIp, COUNT(*) AS n FROM events WHERE batch_id=? "
                        "GROUP BY destIp ORDER BY n DESC LIMIT 10", (bid,))]
    by_hour = [{"h": r["h"], "n": r["n"]} for r in
               db.query("SELECT substr(time,12,2) AS h, COUNT(*) AS n FROM events "
                        "WHERE batch_id=? GROUP BY h ORDER BY h", (bid,))]
    p0_scroll = db.query("SELECT id,time,ruleName,srcIp,destIp,hitCount FROM events "
                         "WHERE batch_id=? AND priority='P0' ORDER BY time DESC LIMIT 20", (bid,))
    trend_rows = db.query("SELECT id,created_at,n_raw,n_events,p0,p1 FROM batches "
                          "WHERE status='done' ORDER BY id DESC LIMIT 10")
    trend = [{"date": r["created_at"][:10], "p0": r["p0"], "p1": r["p1"],
              "n_raw": r["n_raw"], "n_events": r["n_events"]} for r in reversed(trend_rows)]
    return {"batch": {"id": bid, "name": b["name"], "created_at": b["created_at"]},
            "summary": {"n_raw": n_raw, "n_events": n_events, "p0": p0, "p1": p1,
                        "keep_rate": keep_rate, "dedup_total": dedup_total},
            "ai_effect": _llm_effect(bid),
            "internal": _internal_summary(bid),
            "funnel": funnel, "by_class_severity": by_class_severity,
            "top_src": top_src, "top_dst": top_dst, "by_hour": by_hour,
            "p0_scroll": p0_scroll, "workflow_stats": _wf_stats(bid), "trend": trend}


def _internal_summary(bid):
    """大屏内网态势轻量摘要（只计数，不建 victims/timeline——完整视图走 /api/internal）"""
    ents = _asset_entries()
    n_in_in = n_out_in = n_in_out = p0_in_in = 0
    lateral_srcs, unreg = set(), set()
    for r in db.query("SELECT srcIp,destIp,destPort,priority FROM events WHERE batch_id=?", (bid,)):
        s_in, d_in = _is_internal(r["srcIp"], ents), _is_internal(r["destIp"], ents)
        if s_in and d_in:
            n_in_in += 1
            lateral_srcs.add(r["srcIp"])
            if r["priority"] == "P0":
                p0_in_in += 1
            for ip in (r["srcIp"], r["destIp"]):
                if ip and ip != "0.0.0.0" and not _match_asset(ip, ents):
                    unreg.add(ip)
        elif d_in:
            n_out_in += 1
        elif s_in:
            n_in_out += 1
    return {"n_in_in": n_in_in, "n_out_in": n_out_in, "n_in_out": n_in_out,
            "p0_in_in": p0_in_in, "lateral_chains": len(lateral_srcs),
            "unreg_n": len(unreg), "asset_entries": len(ents)}


# ---------- 配置读写（写入 audit_log） ----------

FILE_CFG_KEYS = {"schema_map", "rules", "weights", "whitelist"}


@app.get("/api/config/{key}")
def get_cfg(key):
    val = db.get_config(key)
    if val is None and key in FILE_CFG_KEYS:
        p = os.path.join(CFG, key + ".json")
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                return json.load(f)
        raise HTTPException(404, "配置 %s 不存在。下一步：检查 data/config 目录" % key)
    if val is None:
        raise HTTPException(404, "配置 %s 不存在。下一步：可用键 llm_config/prompt_template/"
                                 "schema_map/rules/weights/whitelist" % key)
    if key == "llm_config" and isinstance(val, dict):  # 泄漏防护：任何出口不回明文 key
        val = {k: v for k, v in val.items() if k != "api_key"}
        val["has_key"] = bool(llm.decrypt_key(llm.get_cfg().get("api_key", "")))
    return val


@app.post("/api/config/{key}")
def set_cfg(key: str, payload: dict):
    if key not in FILE_CFG_KEYS | {"llm_config", "prompt_template"}:
        raise HTTPException(400, "非法配置键 %s。下一步：可用键 llm_config/prompt_template/"
                                 "schema_map/rules/weights/whitelist" % key)
    db.set_config(key, payload)
    db.audit("config_write", "config:%s" % key, payload)
    return {"ok": True, "note": "改动 rules/weights/whitelist 后请跑 POST /api/regress 验证"}


# ---------- 资产台账 ----------

@app.get("/api/assets")
def list_assets():
    return db.query("SELECT * FROM assets ORDER BY id DESC LIMIT 1000")


@app.post("/api/assets/import")
def import_assets(payload: dict):
    n = 0
    for it in payload.get("items", []):
        db.execute("INSERT INTO assets(type,value,name,level,owner,roles_json,assetClass,"
                   "zone,ports,expires_at,reason,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                   (it.get("type", "cidr"), it.get("value", ""), it.get("name", ""),
                    it.get("level", ""), it.get("owner", ""),
                    json.dumps(it.get("roles", ["asset"]), ensure_ascii=False),
                    it.get("assetClass", "important"),
                    str(it.get("zone", "") or ""), str(it.get("ports", "") or ""),
                    it.get("expires_at", ""), it.get("reason", ""), db.now_iso()))
        n += 1
    db.audit("assets_import", "assets", {"count": n})
    return {"imported": n}


# ---------- v1.5.3 资产标准化模板导入 + 单条添加（确定性解析，不走 AI） ----------

_STD_COLS = ["类型", "IP/网段", "名称", "资产分类", "区域", "等级", "责任人", "开放端口", "备注"]
_STD_TYPES = ("host", "cidr")
_CLASS_VALUES = ("important", "normal", "edge")
_ZONE_MAP = {"office": "office", "办公": "office", "server": "server", "服务器": "server",
             "服务器区": "server", "dmz": "dmz", "DMZ": "dmz", "DMZ区": "dmz",
             "iot": "iot", "物联网": "iot", "互联网": "unknown"}


def _std_row_to_item(r: dict):
    typ = str(r.get("类型") or "host").strip().lower()
    if typ not in _STD_TYPES:
        raise ValueError("类型必须是 host 或 cidr")
    value = str(r.get("IP/网段") or "").strip()
    if not value:
        raise ValueError("IP/网段不能为空")
    cls = str(r.get("资产分类") or "important").strip().lower()
    if cls not in _CLASS_VALUES:
        cls = "important"
    zone = _ZONE_MAP.get(str(r.get("区域") or "").strip(), "unknown")
    return {"type": typ, "value": value, "name": str(r.get("名称") or "").strip(),
            "assetClass": cls, "zone": zone, "level": str(r.get("等级") or "").strip(),
            "owner": str(r.get("责任人") or "").strip(),
            "ports": str(r.get("开放端口") or "").strip(),
            "reason": str(r.get("备注") or "").strip()}


def _std_parse_rows(raw):
    header = ["" if c is None else str(c).strip() for c in raw[0]]
    if "IP/网段" not in header:
        raise HTTPException(400, "表头缺少「IP/网段」列。下一步：请使用「下载导入模板」拿到的标准模板填写")
    valid, invalid = [], []
    for i, row in enumerate(raw[1:], start=2):
        if all(c is None or str(c).strip() == "" for c in row):
            continue
        r = {header[j]: (row[j] if j < len(row) else "") for j in range(len(header))}
        try:
            valid.append(_std_row_to_item(r))
        except ValueError as ex:
            invalid.append({"row": i, "reason": str(ex),
                            "raw": " ".join(str(c) for c in row[:4])[:120]})
    return valid, invalid


@app.get("/api/assets/template")
def assets_template():
    """下载资产标准化导入模板（xlsx，含示例行，导入前请删除）"""
    try:
        import openpyxl
    except ImportError:
        raise HTTPException(500, "服务端缺少 openpyxl。下一步：pip install openpyxl 后重启服务")
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "资产导入"
    ws.append(_STD_COLS)
    ws.append(["host", "203.0.113.10", "业务服务器", "important", "server", "等保三级",
               "张三", "22/tcp,443/tcp", "示例行，导入前请删除"])
    ws.append(["cidr", "203.0.113.0/24", "办公网段", "normal", "office", "", "李四", "", "示例行，导入前请删除"])
    for i, w in enumerate((10, 22, 28, 14, 12, 14, 12, 22, 30), start=1):
        ws.column_dimensions[openpyxl.utils.get_column_letter(i)].width = w
    buf = io.BytesIO()
    wb.save(buf)
    db.audit("assets_template_download", "assets", {})
    return Response(buf.getvalue(),
                    media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": "attachment; filename=asset_import_template.xlsx"})


@app.post("/api/assets/import_standard")
async def assets_import_standard(file: UploadFile = File(...)):
    """标准化模板上传：确定性列解析（不走 AI），返回校验结果与 token，确认后入库"""
    data = await file.read()
    if not data:
        raise HTTPException(400, "文件为空")
    name = (file.filename or "").lower()
    if name.endswith((".xlsx", ".xlsm")):
        import openpyxl
        wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        raw = [list(r) for r in wb.worksheets[0].iter_rows(values_only=True)]
    elif name.endswith(".csv"):
        enc, text = _detect_encoding(data)
        raw = _csv_rows(text)
    else:
        raise HTTPException(400, "仅支持 xlsx/xlsm/csv。下一步：使用下载的标准模板填写")
    if not raw:
        raise HTTPException(400, "文件没有数据行")
    valid, invalid = _std_parse_rows(raw)
    if not valid:
        raise HTTPException(400, "没有有效行：共 %d 行校验失败，首条错误：第 %d 行 %s"
                             % (len(invalid), invalid[0]["row"], invalid[0]["reason"]))
    token = hashlib.sha1(os.urandom(16)).hexdigest()[:16]
    with open(os.path.join(_ASSET_TMP, "asset_std_%s.json" % token), "w", encoding="utf-8") as f:
        json.dump({"items": valid, "invalid": invalid, "file": file.filename}, f, ensure_ascii=False)
    db.audit("assets_std_upload", "assets", {"valid": len(valid), "invalid": len(invalid)})
    return {"token": token, "valid": valid[:20], "valid_count": len(valid), "invalid": invalid}


@app.post("/api/assets/import_standard/apply")
def assets_import_standard_apply(payload: dict):
    token = str((payload or {}).get("token") or "")
    if not re.match(r"^[0-9a-f]{16}$", token):
        raise HTTPException(400, "token 非法。下一步：重新上传文件")
    p = os.path.join(_ASSET_TMP, "asset_std_%s.json" % token)
    if not os.path.exists(p):
        raise HTTPException(404, "预览已过期（1 小时）。下一步：重新上传文件")
    with open(p, encoding="utf-8") as f:
        data = json.load(f)
    os.remove(p)
    n = 0
    for it in data["items"]:
        db.execute("INSERT INTO assets(type,value,name,level,owner,roles_json,assetClass,"
                   "zone,ports,expires_at,reason,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                   (it.get("type", "cidr"), it.get("value", ""), it.get("name", ""),
                    it.get("level", ""), it.get("owner", ""),
                    json.dumps(["asset"], ensure_ascii=False), it.get("assetClass", "important"),
                    str(it.get("zone", "") or ""), str(it.get("ports", "") or ""),
                    "", it.get("reason", ""), db.now_iso()))
        n += 1
    db.audit("assets_std_import", "assets", {"count": n, "invalid": len(data.get("invalid", []))})
    return {"imported": n, "invalid": data.get("invalid", [])}


@app.post("/api/assets/add")
def asset_add(payload: dict):
    """单条添加：host 类型支持逗号分隔多个 IP 一次录入多条"""
    value = str((payload or {}).get("value") or "").strip()
    if not value:
        raise HTTPException(400, "IP/网段不能为空。下一步：填单个 IP（host）或 CIDR 网段（cidr）")
    typ = str(payload.get("type") or "host").strip().lower()
    if typ not in _STD_TYPES:
        typ = "host"
    cls = str(payload.get("assetClass") or "important").strip().lower()
    if cls not in _CLASS_VALUES:
        cls = "important"
    zone = _ZONE_MAP.get(str(payload.get("zone") or "").strip(), "unknown")
    base = dict(payload)
    if typ == "host":
        parts = [x.strip() for x in re.split(r"[,，、;；|\s]+", value) if x.strip()] or [value]
        items = [dict(base, value=v) for v in parts]
    else:
        items = [base]
    n = 0
    for it in items:
        db.execute("INSERT INTO assets(type,value,name,level,owner,roles_json,assetClass,"
                   "zone,ports,expires_at,reason,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                   (typ, it.get("value", ""), str(it.get("name") or ""), str(it.get("level") or ""),
                    str(it.get("owner") or ""), json.dumps(["asset"], ensure_ascii=False), cls,
                    str(it.get("zone") or zone), str(it.get("ports") or ""),
                    "", str(it.get("reason") or ""), db.now_iso()))
        n += 1
    db.audit("assets_add", "assets", {"count": n, "value": value})
    return {"imported": n}


# ---------- v1.5：资产台账上传 + AI 列映射（LLM 只出 spec，数据由确定性构建器产出） ----------

ZONE_VALUES = ("office", "server", "dmz", "iot", "unknown")
_ASSET_TMP = os.path.join(DATA, "tmp")
_PORT_RE = re.compile(r"(\d{1,5})(?:/([A-Za-z][A-Za-z0-9-]*))?")
_IP_SPLIT_RE = re.compile(r"[,，、;；|/\s]+")

ASSET_SPEC_PROMPT = """你是安全资产管理专家。给出某单位资产台账（如七清表）导出 xlsx/CSV 的列名与样例值，
请输出一份「列映射 spec」，用于把台账行转换成告警平台的资产条目。
目标资产条目字段：value=IP（必填，从 IP 列拆分）、name=资产名、zone=网络区域、level=等级描述、
owner=责任人/部门、ports=开放端口画像。
只输出一个 JSON 对象，禁止 markdown、禁止解释：
{"name_col":"列名","ip_cols":["列名",...],"zone_cols":["列名"],"zone_map":[{"when_contains":"关键词","zone":"office|server|dmz|iot"}],"level_cols":["列名"],"owner_cols":["列名"],"ports_cols":["列名"],"assetclass_rules":[{"when_contains":"关键词","assetClass":"core|important"}],"ignore_cols":["列名"],"notes":"一句话"}
硬性规则：
1. 所有列名必须从给出的列名清单中原文取用，不得改写
2. ip_cols 至少 1 个：优先"主键/接入 IP"列，多 IP / 关联 IP 列也要选入
3. zone_map 把中文区域/局点词映射到 office/server/dmz/iot 之一（机房名/云资源池通常映射 server）
4. assetclass_rules 按等级/系统分类关键词给 assetClass（安全类系统/定级备案 → core）
5. 运维管理列（机柜/供电/传输/编号/电话/是否接入XX 等）放 ignore_cols
6. 宁缺毋滥：没把握的列放 ignore_cols，不要硬猜"""


def _asset_rows_to_text(rows, cols, per_cell=30, max_rows=4):
    """列名 + 每列首非空样例 + 前 N 完整行（控制 token）"""
    samples = []
    for j, c in enumerate(cols):
        v = ""
        for r in rows[:5]:
            cell = r[j] if j < len(r) else ""
            if cell not in (None, ""):
                v = str(cell)
                break
        samples.append("%s: %s" % (c, v[:per_cell]))
    full = [[str(x)[:per_cell] if x is not None else "" for x in r]
            for r in rows[:max_rows]]
    return "\n".join(samples) + "\n\n完整样例行（前%d行）：\n" % max_rows + \
        json.dumps(full, ensure_ascii=False)


def _parse_asset_spec(content, cols):
    """校验 LLM 列映射 spec：列名必须存在于表头，zone/assetClass 值域收敛。返回 (spec, warnings)"""
    raw = llm_gate._extract_json(content)
    if not isinstance(raw, dict):
        raise HTTPException(502, "AI 返回内容不是合法 JSON，无法解析。下一步：重试或改用 JSON 粘贴导入")
    colset = {str(c).strip() for c in cols if str(c).strip()}
    warnings = []

    def pick(v):
        return [str(x).strip() for x in (v or []) if str(x).strip() in colset]

    ip_cols = pick(raw.get("ip_cols"))
    if not ip_cols:
        raise HTTPException(502, "AI spec 未给出有效的 IP 列（ip_cols 为空或列名不在表头）。"
                                 "下一步：重试或改用 JSON 粘贴导入")
    for key in ("name_col", "zone_cols", "level_cols", "owner_cols", "ports_cols", "ignore_cols"):
        for c in ([raw.get(key)] if isinstance(raw.get(key), str) else (raw.get(key) or [])):
            if str(c).strip() and str(c).strip() not in colset:
                warnings.append("忽略不存在列「%s」(%s)" % (c, key))
    zone_map = []
    for it in (raw.get("zone_map") or []):
        z = str(it.get("zone", "")).lower()
        if z in ZONE_VALUES and str(it.get("when_contains", "")).strip():
            zone_map.append({"when_contains": str(it["when_contains"])[:30], "zone": z})
    ac_rules = []
    for it in (raw.get("assetclass_rules") or []):
        ac = str(it.get("assetClass", "")).lower()
        if ac in ("core", "important") and str(it.get("when_contains", "")).strip():
            ac_rules.append({"when_contains": str(it["when_contains"])[:30], "assetClass": ac})
    spec = {"name_col": str(raw.get("name_col", "")).strip() if str(raw.get("name_col", "")).strip() in colset else "",
            "ip_cols": ip_cols,
            "zone_cols": pick(raw.get("zone_cols")),
            "zone_map": zone_map,
            "level_cols": pick(raw.get("level_cols")),
            "owner_cols": pick(raw.get("owner_cols")),
            "ports_cols": pick(raw.get("ports_cols")),
            "assetclass_rules": ac_rules,
            "ignore_cols": pick(raw.get("ignore_cols")),
            "notes": str(raw.get("notes", ""))[:200]}
    return spec, warnings


def _split_ips(raw_val):
    """一行多 IP 拆分：按 ,，;；| / 空白 拆，过滤「无/-/0」与非 IP"""
    out = []
    for tok in _IP_SPLIT_RE.split(str(raw_val or "")):
        tok = tok.strip()
        if not tok or tok in ("无", "-", "—", "/", "0", "N/A", "无/"):
            continue
        try:
            out.append(str(ipaddress.ip_address(tok.strip("()[] "))))
        except ValueError:
            continue
    return out


def _parse_ports(raw_val):
    """端口画像解析："22" "22/ssh" "22,443/https 8443" → {port: proto}"""
    out = {}
    for m in _PORT_RE.finditer(str(raw_val or "")):
        p = int(m.group(1))
        if 1 <= p <= 65535:
            out.setdefault(p, (m.group(2) or "").lower())
    return out


def _build_asset_items(rows, cols, spec, max_items=5000):
    """按 spec 确定性构建资产条目。返回 (items, skipped_rows)"""
    idx = {c: i for i, c in enumerate(cols)}
    items, skipped = [], 0

    def cell(r, col):
        i = idx.get(col)
        if i is None or i >= len(r):
            return ""
        v = r[i]
        return "" if v is None else str(v)

    def match_rules(rules, text):
        for it in rules:
            if it["when_contains"] in text:
                return it.get("zone") or it.get("assetClass")
        return None

    for r in rows:
        ips = []
        for col in spec["ip_cols"]:
            for ip in _split_ips(cell(r, col)):
                if ip not in ips:
                    ips.append(ip)
        if not ips:
            skipped += 1
            continue
        if len(items) + len(ips) > max_items:
            break
        name = cell(r, spec["name_col"]) if spec["name_col"] else ""
        zone_text = " ".join(cell(r, c) for c in spec["zone_cols"])
        zone = match_rules(spec["zone_map"], zone_text) or "unknown"
        level = " ".join(x for x in (cell(r, c) for c in spec["level_cols"]) if x)
        owner = " ".join(x for x in (cell(r, c) for c in spec["owner_cols"]) if x)[:100]
        ports = {}
        for c in spec["ports_cols"]:
            ports.update(_parse_ports(cell(r, c)))
        ports_s = ",".join("%d/%s" % (p, proto) if proto else str(p)
                           for p, proto in sorted(ports.items()))[:200]
        ac = match_rules(spec["assetclass_rules"], level + " " + zone_text) or "important"
        for ip in ips:
            items.append({"type": "ip", "value": ip,
                          "name": name[:80], "level": level[:60], "owner": owner,
                          "roles": ["asset"], "assetClass": ac,
                          "zone": zone, "ports": ports_s,
                          "reason": "台账导入v1.5"})
    return items, skipped


def _load_asset_preview(token):
    if not re.match(r"^[0-9a-f]{16}$", str(token or "")):
        raise HTTPException(400, "token 非法。下一步：重新上传台账文件")
    p = os.path.join(_ASSET_TMP, "asset_preview_%s.json" % token)
    if not os.path.exists(p):
        raise HTTPException(410, "预览已过期（1 小时）。下一步：重新上传台账文件")
    with open(p, encoding="utf-8") as f:
        return json.load(f)


@app.post("/api/assets/upload")
async def assets_upload(file: UploadFile = File(...)):
    """台账 xlsx/CSV 上传解析：行存临时文件（1h），返回 token + 列名 + 样例"""
    data = await file.read()
    if not data:
        raise HTTPException(400, "文件为空。下一步：重新导出台账后再试")
    name = (file.filename or "").lower()
    rows, cols = [], []
    if name.endswith((".xlsx", ".xlsm")):
        try:
            import openpyxl
            wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
            ws = wb.worksheets[0]
            raw = [list(r) for r in ws.iter_rows(values_only=True)]
        except Exception as ex:  # noqa: BLE001
            raise HTTPException(400, "xlsx 解析失败：%s" % str(ex)[:200])
    elif name.endswith(".csv"):
        enc, text = _detect_encoding(data)
        raw = _csv_rows(text)
        if not raw:
            raise HTTPException(400, "CSV 未解析到表头。下一步：确认导出格式")
    else:
        raise HTTPException(400, "仅支持 xlsx/xlsm/csv。下一步：另存为上述格式再上传")
    if not raw:
        raise HTTPException(400, "文件没有数据行。下一步：确认台账内容")
    # 合并表头：空列名向前补齐（七清表「关联IP地址」跨列合并实况）
    header = ["" if c is None else str(c).strip() for c in raw[0]]
    cols, carry = [], ""
    for h in header:
        if h:
            carry = h
            cols.append(h)
        else:
            cols.append(carry + "(续)" if carry else "未命名列%d" % len(cols))
    rows = [list(r[:len(cols)]) for r in raw[1:] if any(x not in (None, "") for x in r[:len(cols)])]
    if not rows:
        raise HTTPException(400, "文件除表头外没有数据行。下一步：确认台账内容")
    token = hashlib.sha1(os.urandom(16)).hexdigest()[:16]
    os.makedirs(_ASSET_TMP, exist_ok=True)
    with open(os.path.join(_ASSET_TMP, "asset_preview_%s.json" % token), "w",
              encoding="utf-8") as f:
        json.dump({"cols": cols, "rows": rows, "ts": time.time()}, f, ensure_ascii=False)
    db.audit("assets_upload", "assets",
             {"file": file.filename, "rows": len(rows), "cols": len(cols)})
    return {"token": token, "columns": cols, "rows": len(rows),
            "sample_rows": [[("" if x is None else str(x))[:40] for x in r]
                            for r in rows[:10]]}


@app.post("/api/assets/ai_draft")
def assets_ai_draft(payload: dict):
    """AI 列映射：返回 spec + 按确定性构建器产出的草稿条目预览（≤50）"""
    token = payload.get("token", "")
    pv = _load_asset_preview(token)
    cols, rows = pv["cols"], pv["rows"]
    cfgv = llm.get_cfg()
    if not cfgv.get("enabled"):
        raise HTTPException(400, "LLM 未启用。下一步：运营中心保存 llm_config 并开启 enabled，"
                                 "或改用 JSON 粘贴导入")
    try:
        content = llm.chat([{"role": "system", "content": ASSET_SPEC_PROMPT},
                            {"role": "user",
                             "content": "台账列名与样例：\n" +
                                        _asset_rows_to_text(rows, cols)}],
                           max_tokens=900, temperature=0)
    except llm.LLMError as ex:
        raise HTTPException(502, "LLM 调用失败：%s" % str(ex)[:300])
    spec, warnings = _parse_asset_spec(content, cols)
    items, skipped = _build_asset_items(rows, cols, spec)
    pv["spec"] = spec
    with open(os.path.join(_ASSET_TMP, "asset_preview_%s.json" % token), "w",
              encoding="utf-8") as f:
        json.dump(pv, f, ensure_ascii=False)
    db.audit("assets_ai_draft", "assets",
             {"model": cfgv.get("model", ""), "ip_cols": spec["ip_cols"],
              "items": len(items), "skipped_rows": skipped})
    return {"spec": spec, "warnings": warnings,
            "items_preview": items[:50], "items_total": len(items),
            "skipped_rows": skipped, "unique_ips": len({i["value"] for i in items})}


@app.post("/api/assets/apply")
def assets_apply(payload: dict):
    """人工在预览确认后执行：按 spec 全量构建并写入 assets 表"""
    token = payload.get("token", "")
    pv = _load_asset_preview(token)
    spec = pv.get("spec") or payload.get("spec") or {}
    if not spec.get("ip_cols"):
        raise HTTPException(400, "缺少有效 spec。下一步：先调 /api/assets/ai_draft 生成列映射")
    # spec 列名二次校验（防临时文件被改后列错位）
    spec, _ = _parse_asset_spec(json.dumps(spec), pv["cols"])
    items, skipped = _build_asset_items(pv["rows"], pv["cols"], spec)
    for it in items:
        db.execute("INSERT INTO assets(type,value,name,level,owner,roles_json,assetClass,"
                   "zone,ports,expires_at,reason,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                   (it["type"], it["value"], it["name"], it["level"], it["owner"],
                    json.dumps(it["roles"], ensure_ascii=False), it["assetClass"],
                    it["zone"], it["ports"], "", it["reason"], db.now_iso()))
    try:
        os.remove(os.path.join(_ASSET_TMP, "asset_preview_%s.json" % token))
    except OSError:
        pass
    db.audit("assets_apply", "assets",
             {"imported": len(items), "skipped_rows": skipped,
              "unique_ips": len({i["value"] for i in items})})
    return {"imported": len(items), "skipped_rows": skipped,
            "unique_ips": len({i["value"] for i in items})}


# ---------- 回归 / 审计 / LLM 占位 ----------

@app.post("/api/regress")
def regress():
    try:
        r = engine.run_regress(os.path.join(DATA, "tmp"))
    except Exception as ex:
        r = {"ok": False, "output": str(ex)[:600]}
    db.audit("regress", "engine", {"ok": r["ok"]})
    return r


@app.get("/api/audit")
def audit_list(limit: int = 200):
    return db.query("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (min(limit, 1000),))


# ---------- 三期 M7：LLM 配置 / 测试 / 判定 ----------

@app.get("/api/llm/config")
def llm_config_get():
    cfg = llm.get_cfg()
    return {"enabled": bool(cfg.get("enabled")), "provider": "openai_compat",
            "base_url": cfg.get("base_url", ""), "model": cfg.get("model", ""),
            "timeout": cfg.get("timeout", 60),
            "max_concurrency": cfg.get("max_concurrency", 4),
            "proxy": str(cfg.get("proxy", "") or ""),
            "sensitive_only_local": bool(cfg.get("sensitive_only_local", False)),
            "has_key": bool(cfg.get("api_key")),  # 永不返回明文 key
            "broken": llm.breaker_open()}


@app.put("/api/llm/config")
def llm_config_put(payload: dict):
    if payload.get("sensitive_only_local") and payload.get("base_url") \
            and not llm.is_local_url(str(payload["base_url"])):
        raise HTTPException(400, "敏感开关已开启：base_url 必须指向内网/本机 Provider。"
                                 "下一步：改 base_url 或关闭 sensitive_only_local")
    llm.save_cfg(payload)
    safe = {k: v for k, v in payload.items() if k != "api_key"}
    db.audit("llm_config_save", "config:llm_config",
             {**safe, "api_key_updated": bool(payload.get("api_key"))})
    return {"ok": True, "has_key": bool(llm.get_cfg().get("api_key"))}


@app.post("/api/llm/test")
def llm_test(payload: dict = None):
    return llm.test((payload or {}).get("profile_id"))


# ---------- v1.5.3 模型档案：多模型并存 + 切换生效 ----------

@app.get("/api/llm/profiles")
def llm_profiles_list():
    act = llm.active_profile_id()
    out = []
    for p in llm.get_profiles():
        out.append({"id": p["id"], "name": p.get("name", ""),
                    "base_url": p.get("base_url", ""), "model": p.get("model", ""),
                    "timeout": p.get("timeout", 60),
                    "max_concurrency": p.get("max_concurrency", 4),
                    "thinking": p.get("thinking", "auto"),
                    "reasoning_effort": p.get("reasoning_effort", ""),
                    "proxy": p.get("proxy", ""),
                    "sensitive_only_local": bool(p.get("sensitive_only_local")),
                    "has_key": bool(p.get("api_key")), "active": p["id"] == act})
    return {"profiles": out, "active_id": act,
            "enabled": bool(llm.get_cfg().get("enabled")),
            "broken": bool(llm.breaker_open())}


@app.post("/api/llm/profiles")
def llm_profiles_save(payload: dict):
    try:
        pl = llm.save_profile(payload or {})
    except llm.LLMError as ex:
        raise HTTPException(400, str(ex))
    db.audit("llm_profile_save", "config:llm_profiles",
             {"id": pl["id"], "name": pl.get("name")})
    return {"ok": True, "id": pl["id"]}


@app.post("/api/llm/profiles/{pid}/activate")
def llm_profiles_activate(pid: int):
    try:
        llm.activate_profile(pid)
    except llm.LLMError as ex:
        raise HTTPException(404, str(ex))
    db.audit("llm_profile_activate", "config:llm_profiles", {"id": pid})
    return {"ok": True, "active_id": pid}


@app.delete("/api/llm/profiles/{pid}")
def llm_profiles_delete(pid: int):
    try:
        llm.delete_profile(pid)
    except llm.LLMError as ex:
        raise HTTPException(400, str(ex))
    db.audit("llm_profile_delete", "config:llm_profiles", {"id": pid})
    return {"ok": True}


def _llm_effect(batch_id: int) -> dict:
    """v1.4 B1 效果口径（SQL 直查同口径）。verdict='' 即仍在人工队列"""
    bid = int(batch_id)
    ai_judged = db.query_one(
        "SELECT COUNT(*) AS c FROM events WHERE batch_id=? AND verdict_source LIKE 'llm%'",
        (bid,))["c"]
    auto_fp = db.query_one(
        "SELECT COUNT(*) AS c FROM events WHERE batch_id=? AND verdict='false_positive' "
        "AND verdict_source='llm_auto'", (bid,))["c"]
    ai_threat_pending = db.query_one(
        "SELECT COUNT(*) AS c FROM events WHERE batch_id=? AND verdict='' "
        "AND llm_suggestion='threat'", (bid,))["c"]
    ai_uncertain = db.query_one(
        "SELECT COUNT(*) AS c FROM events WHERE batch_id=? AND llm_suggestion='uncertain' "
        "AND verdict=''", (bid,))["c"]
    human_pending = db.query_one(
        "SELECT COUNT(*) AS c FROM events WHERE batch_id=? AND verdict=''", (bid,))["c"]
    # v1.5.1：全队列待 AI 判定（未判过）+ AI 误报建议待采纳
    all_pending = db.query_one(
        "SELECT COUNT(*) AS c FROM events WHERE batch_id=? AND verdict='' "
        "AND llm_suggestion IS NULL", (bid,))["c"]
    fp_suggest = db.query_one(
        "SELECT COUNT(*) AS c FROM events WHERE batch_id=? AND verdict='' "
        "AND llm_suggestion='false_positive'", (bid,))["c"]
    denom = auto_fp + human_pending
    pct = round(auto_fp / denom * 100, 1) if denom else 0.0
    return {"ai_judged": ai_judged, "auto_fp": auto_fp,
            "ai_threat_pending": ai_threat_pending, "ai_uncertain": ai_uncertain,
            "human_pending": human_pending, "queue_removed_pct": pct,
            "all_pending": all_pending, "fp_suggest": fp_suggest}


@app.get("/api/llm/effect")
def llm_effect(batch_id: int):
    if not db.query_one("SELECT id FROM batches WHERE id=?", (batch_id,)):
        raise HTTPException(404, "批次不存在。下一步：GET /api/batches 查看已有批次")
    return _llm_effect(batch_id)
    r = llm.test()
    db.audit("llm_test", "llm", {"ok": r.get("ok"), "latency_ms": r.get("latency_ms")})
    return r


_AUTH_ERR_RE = re.compile(
    r"\b40[123]\b|API\s?key|api_key|Unauthorized|Authentication|Access Denied|"
    r"Model Not Exist|model not exist|Insufficient Balance|invalid api key",
    re.I)


def _is_auth_error(msg: str) -> bool:
    """v1.5.7（M7）鉴权/配置类错误识别：词边界正则替代裸子串匹配。
    "401" 裸子串会误中 "HTTP 1401" 或载荷中的 401；漏判 "Unauthorized" 变体则
    导致空响应潮重试 12 次×20s 白等。判定错误 → 立即终止重试（响亮失败）。"""
    return bool(_AUTH_ERR_RE.search(msg or ""))


def _parse_cef_ext(text: str) -> dict:
    """CEF 扩展区（key=value，tab 分隔，值可单引号包裹）→ dict。
    dptech 态势感知「原始事件」是 CEF 扩展串而非 syslog+JSON——首个 '{' 常出现在攻击
    载荷里（如 sort={${passthru(...)}}），旧逻辑误当 JSON 解析必失败，导致 URI/请求行/
    ids_match_feature 等字段证据全部丢失（热修 v1.5.6 根因）。"""
    out = {}
    m = re.search(r"CEF:\d+\|", text)
    ext = text[m.end():] if m else text
    for tok in ext.split("\t"):
        mm = re.match(r"([A-Za-z0-9_.]+)=(.*)", tok.strip(), re.S)
        if mm:
            k, v = mm.group(1), mm.group(2).strip()
            if len(v) >= 2 and v[0] == "'" and v[-1] == "'":
                v = v[1:-1]
            v = v.replace("\\=", "=")  # CEF 转义：\= → =
            if k not in out and v != "":
                out[k] = v
    return out


def _hex_ascii(s: str):
    """hex 字符串 → ASCII（全 hex 且偶数长度才尝试）；失败返回 None（调用方保留原文）"""
    s = str(s or "").strip()
    if len(s) < 4 or len(s) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", s):
        return None
    try:
        return bytes.fromhex(s).decode("ascii")
    except (ValueError, UnicodeDecodeError):
        return None


def _looks_structured(text: str) -> bool:
    """v1.5.7 完整性自检：判断告警原文是否为结构化形态（CEF/JSON/已知字段名）。
    结构化特征存在而解析失败 = 完整性事故，必须报响亮警告并附原文兜底；
    纯文本（普通扫描 payload）解析不出字段是正常形态，不算失败。"""
    if re.search(r"CEF:\d+\|", text):
        return True
    if text.lstrip().startswith(("{", "[")):
        return True
    return any(k in text for k in ("请求Body", "请求响应码", "响应内容", "原始事件",
                                   "http_req_line", "http_req_hdr", "ids_match_feature",
                                   "qBody", "qHeaders", '"message"', "uri=", "url=",
                                   "http_method=", "http_host="))


# v1.5.7 解析器注册表：每项 (名称, 探测函数)，函数统一返回 (成功?, 字段dict, 失败原因)。
# 失败原因必须汇入 digest problems 进 AI 上下文/审计日志，禁止 except→{} 静默。
def _p_syslog_json(payload: str, raw: str):
    """syslog 前缀 + 内层 JSON → message dict。"""
    start = payload.find("{")
    if start < 0:
        return False, {}, "无 JSON 段（非 syslog+JSON 形态）"
    # 态势感知导出含非法 JSON 转义（如 UA 的 \(），先清洗 \ 后非合法转义字符的反斜杠。
    # 注意：清洗会改写载荷内反斜杠原文（\x41→x41），problems 会标注该失真，原文以兜底为准。
    seg = re.sub(r'\\(?!["\\/bfnrtu])', "", payload[start:])
    try:
        msg = (json.loads(seg) or {}).get("message") or {}
    except (ValueError, IndexError) as ex:
        return False, {}, "JSON 解析失败: %s" % str(ex)[:80]
    if not msg:
        return False, {}, "JSON 段无 message 键或为空"
    return True, msg, None


def _p_raw_json(payload: str, raw: str):
    """raw 列 JSON（CSV 行字段/其他厂商导出）→ dict。"""
    if not raw:
        return False, {}, "raw 为空"
    try:
        obj = json.loads(raw)
    except (ValueError, TypeError) as ex:
        return False, {}, "JSON 解析失败: %s" % str(ex)[:80]
    if not isinstance(obj, dict):
        return False, {}, "raw 非对象型 JSON"
    return True, obj, None


def _p_cef_ext(payload: str, raw: str):
    """CEF 扩展串（payload 或 raw.原始事件）→ dict。"""
    for src in (payload, raw):
        if "CEF:" in src:
            cef = _parse_cef_ext(src)
            if cef:
                return True, cef, None
            return False, {}, "CEF: 标记存在但扩展区解析出 0 个字段"
    return False, {}, "无 CEF: 标记"


DIGEST_PARSERS = (
    ("syslog_json", _p_syslog_json),
    ("raw_json", _p_raw_json),
    ("cef", _p_cef_ext),
)


def _http_digest(s: dict):
    """dptech 态势感知 HTTP 告警 → 紧凑摘要（确定性预处理）。
    证据字段保送（v1.5.6 热修）：URL/uri/http_req_line/请求体/ids_match_feature(hex解码)/
    响应码+解码响应体 是判误报/确证的核心证据，完整传递不截断；设备指纹/规则ID/ATT&CK
    字段保留；device_id/tenant_id/log_id 等治理字段压到最末。
    v1.5.7 防静默加固：
    - 返回 (digest|None, problems)：解析器注册表逐个探测，失败原因全部汇入 problems，
      绝不 except→{} 静默（防同类事故②）；
    - 字段级完整性自检：结构化原文存在但 URL/请求体/响应码全缺 → problems；
    - 所有截断带 …[截断 N 字] 标记；qHeaders 字符串形态兼容解析。"""
    import base64 as _b64
    from urllib.parse import unquote as _unquote
    payload = str(s.get("payload") or "")
    raw = str(s.get("raw") or "")
    structured = _looks_structured(payload + " " + raw)
    problems = []

    # —— 解析器注册表 dispatch：按格式探测选择，全部尝试、失败原因必录 ——
    parsed_syslog = parsed_row = parsed_cef = False
    msg = row = cef = {}
    notes = []  # 单个解析器失败：仅当全部失败或造成证据丢失时升级为 problems
    cef_attempted = False
    for name, fn in DIGEST_PARSERS:
        try:
            ok, data, reason = fn(payload, raw)
        except Exception as ex:  # noqa: BLE001 解析器自身异常也算失败原因，绝不静默
            ok, data, reason = False, {}, "%s 异常: %s" % (type(ex).__name__, str(ex)[:80])
        if name == "cef" and "CEF:" in (payload + raw):
            cef_attempted = True
        if not ok and reason:
            notes.append("%s: %s" % (name, reason))
        if ok:
            if name == "syslog_json":
                msg, parsed_syslog = data, True
            elif name == "raw_json":
                row, parsed_row = data, True
            elif name == "cef":
                cef, parsed_cef = data, True
    if not (parsed_syslog or parsed_row or parsed_cef):
        # 全部解析器失败：失败原因全录（结构化→integrity 事故；纯文本→正常无字段）
        problems.extend(notes)
    elif cef_attempted and not parsed_cef:
        # CEF 源存在但解析失败：即使其他解析器成功，CEF 字段级证据已丢失，必须留痕
        cef_note = next((n for n in notes if n.startswith("cef:")), "cef: CEF 解析失败")
        problems.append(cef_note)
    if parsed_syslog and re.search(r'\\(?![\\"/bfnrtu])', payload):
        # 仅当清洗实际改写了载荷原文（含非法转义反斜杠）时才标注失真（M1），正常路径不产生噪音
        problems.append("syslog_json: 载荷含非法转义反斜杠已被清洗改写，该字段原文以兜底摘录为准")
    # v1.5.6 行为保持：syslog 失败时用 raw.原始事件 内层再探一次
    if not msg and row.get("原始事件"):
        ok, data, reason = _p_syslog_json(str(row.get("原始事件") or ""), "")
        if ok:
            msg = data
        elif reason:
            problems.append("syslog_json(raw.原始事件): %s" % reason)
    # CEF 只在 syslog/row 都没拿到时再探（保持 v1.5.6 优先级）
    if not cef and not msg and not row:
        cef = _parse_cef_ext(payload if "CEF:" in payload else str(row.get("原始事件") or ""))
    if not msg and not cef and not row:
        if structured:
            # 结构化数据全解析器失败 = 完整性事故（同类事故②根因形态）：响亮标注
            problems.append("integrity: 结构化原文（CEF/JSON/字段特征）存在但全部解析器失败")
        return None, problems

    lines = []
    # —— 关键证据字段：保送，不截断 ——
    method = cef.get("http_method") or msg.get("method") or ""
    host = cef.get("http_host") or msg.get("httpHostname") or ""
    uri = cef.get("uri") or cef.get("url") or row.get("URL") or ""
    req_line = cef.get("http_req_line") or ""
    if req_line:
        lines.append("请求行: %s" % req_line)
    elif method or uri or host:
        param = str(msg.get("httpUrlParam") or "")
        if len(param) > 150:
            param = param[:150] + "…[截断 %d 字]" % (len(param) - 150)
        lines.append("请求行: %s %s%s%s" % (method or "<method缺失>", host, uri,
                                           ("?" + param) if param else ""))
    else:
        lines.append("请求行: <缺失>（原始事件无可解析的 HTTP 请求行字段）")
    if uri and uri not in (req_line or ""):
        lines.append("URL: %s" % uri)
    imf = cef.get("ids_match_feature") or ""
    if imf:
        dec = _hex_ascii(imf)
        if dec is not None:
            plain = _unquote(dec)
            lines.append("ids_match_feature(hex解码): %s" % plain)
            if plain != dec:
                lines.append("ids_match_feature(解码前URL编码): %s" % dec)
        else:
            lines.append("ids_match_feature(hex原文·解码失败): %s" % imf)
    body = msg.get("qBody") or row.get("请求Body") or cef.get("qBody") or ""
    lines.append("请求体: %s" % (body or "<缺失>"))
    status = msg.get("httpStatus") or row.get("请求响应码") or ""
    rbody_b64 = msg.get("rBody") or row.get("响应内容") or ""
    if rbody_b64:
        # v1.5.7：b64decode 默认 validate=False 极少抛错，改为显式校验失败时标注原文
        try:
            dec = _b64.b64decode(rbody_b64, validate=True).decode("utf-8", errors="replace")
            if len(dec) > 400:
                dec = dec[:400] + "…[截断 %d 字]" % (len(dec) - 400)
            lines.append("响应: HTTP %s · rBody(base64解码): %s" % (status or "<缺失>", dec))
        except Exception:  # noqa: BLE001 binascii.Error/ValueError 等
            rbody_show = rbody_b64[:120] + ("…[截断 %d 字]" % (len(rbody_b64) - 120)
                                           if len(rbody_b64) > 120 else "")
            lines.append("响应: HTTP %s · rBody(base64解码失败·原文): %s"
                         % (status or "<缺失>", rbody_show))
    else:
        lines.append("响应: HTTP %s%s" % (status or "<缺失>",
                                          "" if status else "（响应码缺失）"))
    heads = msg.get("qHeaders") or []
    hmap = {}
    if isinstance(heads, list):
        for h in heads:
            if isinstance(h, dict) and h.get("name"):
                hmap[str(h["name"]).lower()] = str(h.get("value", ""))
    elif isinstance(heads, str) and heads.strip():
        # v1.5.7 兼容其他厂商：qHeaders 为字符串形态（"k: v\nk2: v2"），逐行解析
        for ln in heads.splitlines():
            if ":" in ln:
                k, _, v = ln.partition(":")
                hmap[k.strip().lower()] = v.strip()
    if not hmap and cef.get("http_req_hdr"):
        for ln in cef["http_req_hdr"].split("\\n"):
            if ":" in ln:
                k, _, v = ln.partition(":")
                hmap[k.strip().lower()] = v.strip()
    pts = []
    if hmap.get("authorization", "").lower().startswith("bearer "):
        pts.append("Authorization: Bearer JWT(长度%d，疑似业务会话)" % len(hmap["authorization"]))
    ck = hmap.get("cookie", "")
    if ck:
        pts.append("Cookie: 含access_token=%s · 含会话字段=%s" % ("access_token=" in ck, len(ck) > 200))
    if hmap.get("referer"):
        ref = hmap["referer"]
        if len(ref) > 70:
            ref = ref[:70] + "…[截断 %d 字]" % (len(ref) - 70)
        pts.append("Referer: %s" % ref)
    if hmap.get("user-agent"):
        ua = hmap["user-agent"]
        if len(ua) > 80:
            ua = ua[:80] + "…[截断 %d 字]" % (len(ua) - 80)
        pts.append("UA: %s" % ua)
    elif not hmap and (msg.get("qHeaders") is not None or cef.get("http_req_hdr")):
        # v1.5.7：头部源存在但 0 个头被解析 = 请求头证据丢失，显式标注
        pts.append("<请求头解析失败：源存在但未解析出任何头字段>")
    if pts:
        lines.append("请求头要点: " + " · ".join(pts))
    # —— 设备指纹 / 规则 / ATT&CK 字段：保留 ——
    for k, label in (("rule_id", "规则ID"), ("att_tac", "ATT&CK战术"), ("att_tec", "ATT&CK技术"),
                     ("kill_chain_phase", "杀伤链阶段"), ("severity_score", "设备评分"),
                     ("confidence", "设备置信度"), ("attack_res", "攻击结果"),
                     ("threat_desc", "威胁描述"), ("dstAssetName", "目的资产"), ("vendor", "厂商"),
                     ("devIp", "探针"), ("threattype", "威胁类型")):
        v = msg.get(k) or cef.get(k)
        if v not in (None, "", "NULL"):
            lines.append("%s=%s" % (label, v))
    # —— 治理字段：压到最末，超预算时优先截断 ——
    gov = ["%s=%s" % (k, str(cef.get(k))[:40])
           for k in ("device_id", "tenant_id", "log_id", "device_ip", "device_name")
           if cef.get(k)]
    if gov:
        lines.append("治理: " + " ".join(gov))
    # —— CEF 原始长串：冗余源（字段级证据已在上方），截断并显式标注 ——
    if cef:
        cef_src = payload if "CEF:" in payload else str(row.get("原始事件") or "")
        if len(cef_src) > 300:
            lines.append("CEF原文(冗余·截断): %s…[截断 %d 字]" % (cef_src[:300], len(cef_src) - 300))
    # —— v1.5.7 字段级完整性自检：结构化原文含 URL/载荷特征而摘要未捕获 → problems ——
    missing = []
    if not uri and not req_line and re.search(r"(uri|url|http_req_line)[\"']?\s*[=:]",
                                              payload + raw, re.I):
        missing.append("URL/请求行")
    if not body and re.search(r"(qBody|请求Body|请求体|body)[\"']?\s*[=:]",
                              payload + raw, re.I):
        missing.append("请求体")
    if not status and re.search(r"(httpStatus|请求响应码|status)[\"']?\s*[=:]",
                                payload + raw, re.I):
        missing.append("响应码")
    if missing:
        problems.append("integrity: 关键字段(%s)在原文中存在但摘要未捕获，已附原文兜底"
                        % "/".join(missing))
    elif cef and not msg and not row and not any(
            cef.get(k) for k in ("http_method", "uri", "url", "http_req_line",
                                 "qBody", "http_req_hdr", "httpStatus")):
        # H3：CEF 事件解析成功但 URL/请求体/响应码全缺（28911 实证形态）
        problems.append("integrity: CEF 事件未解析出任何 HTTP 字段（URL/请求体/响应码全缺），"
                        "已附原文兜底")
    out = "\n".join(lines)
    return (out or None), problems


def _integrity_warnings(e: dict, samples: list) -> list:
    """v1.5.7 完整性自检：汇总样本级解析失败原因。
    返回非空 = 关键判据证据可能丢失，卡片头部将加 [数据完整性警告] 并附原文兜底。"""
    ws = []
    for s in (samples or [])[:5]:
        for p in (s.get("digest_problems") or []):
            ws.append("样本#%s: %s" % (s.get("id", "?"), p))
    return ws


def _event_evidence(e: dict):
    """事件 → (samples, related, evidence_ids)。与 /api/events/{id} 详情同一取样口径"""
    sample_query_problem = None
    try:
        samples = db.query(
            "SELECT id,line_no,file,time,srcIp,srcPort,destIp,destPort,ruleId,ruleName,severity,payload,raw "
            "FROM alerts WHERE batch_id=? AND srcIp=? AND destIp=? AND destPort IS ? AND ruleId=? "
            "AND ((raw IS NOT NULL AND raw!='') OR (payload IS NOT NULL AND payload!='')) "
            "ORDER BY time LIMIT 5",
            (e["batch_id"], e["srcIp"], e["destIp"], e.get("destPort"), e["ruleId"]))
    except Exception as ex:  # noqa: BLE001
        # v1.5.7 防静默（H2）：查询失败 = 证据全空，原因计入完整性警告，绝不 except→[] 无痕迹
        samples = []
        sample_query_problem = "样本查询失败(证据全空): %s" % str(ex)[:120]
    samples = [dict(s) for s in samples]
    for s in samples:  # v1.5.2：HTTP 告警确定性摘要，供 AI 看到被 500 字符截断丢失的关键字段
        try:
            digest, problems = _http_digest(s)
        except Exception as ex:  # noqa: BLE001
            # v1.5.7 防静默：摘要器自身异常必须留痕（同类事故②的调用方吞错形态）
            digest, problems = None, ["digest 异常: %s" % str(ex)[:120]]
        s["http_digest"] = digest
        s["digest_problems"] = problems or []
    if sample_query_problem and not samples:
        # 无样本时挂占位条目，确保警告文本作为证据进入卡片（_integrity_warnings 可取到）
        samples = [{"id": "query", "http_digest": None,
                    "digest_problems": [sample_query_problem]}]
    try:
        related = json.loads(e.get("related_json") or "[]")
    except (TypeError, ValueError):
        related = []
    n = len(samples[:5]) + len(related[:3])
    return samples, related, {"E%d" % i for i in range(1, max(n, 1) + 1)}


_ASSET_ENTRIES_CACHE = {"ts": 0.0, "entries": None}


def _asset_entries_cached(ttl=60.0):
    """条目缓存（60s）：批量 LLM 判定时避免逐事件查库。资产变更后 60s 内生效。"""
    now = time.time()
    if _ASSET_ENTRIES_CACHE["entries"] is None or now - _ASSET_ENTRIES_CACHE["ts"] > ttl:
        _ASSET_ENTRIES_CACHE["entries"] = _asset_entries()
        _ASSET_ENTRIES_CACHE["ts"] = now
    return _ASSET_ENTRIES_CACHE["entries"]


def _judge_core(eid: int) -> dict:
    """单事件 L4 判定全链：卡片→缓存→LLM→关口→落库（verdict 仅在自动策略命中时写）"""
    e = db.query_one("SELECT * FROM events WHERE id=?", (eid,))
    if not e:
        raise HTTPException(404, "事件不存在。下一步：刷新事件列表")
    cfg = llm.get_cfg()
    if not cfg.get("enabled"):
        raise HTTPException(400, "LLM 未启用。下一步：运营中心保存 llm_config 并开启 enabled")
    if llm.breaker_open():
        # v1.5：抛 LLMBroken（而非 HTTPException）——批量执行器的限流等待循环靠它识别；
        # 单条接口的 except llm.LLMBroken 会转成 503 响应，语义不变
        raise llm.LLMBroken("断路器打开（连续失败 5 次），降级纯规则模式。"
                            "下一步：检查 Provider 后重试或等待 60s 半开恢复")
    samples, related, evidence_ids = _event_evidence(e)
    # v1.5：卡片补充方向与区域上下文（内对内研判）
    ents = _asset_entries_cached()
    s_in = _is_internal(e["srcIp"], ents)
    d_in = _is_internal(e["destIp"], ents)
    s_zone = _zone_of_cached(e["srcIp"], ents) if s_in else "外"
    d_zone = _zone_of_cached(e["destIp"], ents) if d_in else "外"
    e = dict(e)
    e["direction"] = "内→内" if (s_in and d_in) else ("外→内" if d_in else ("内→外" if s_in else "外→外"))
    e["zone_note"] = "%s→%s" % (s_zone or "未登记", d_zone or "未登记")
    # v1.5.7 完整性自检（防同类事故②）：解析失败/关键字段丢失 → 卡片头部警告 + 原文兜底 + 审计留痕
    integrity = _integrity_warnings(e, samples)
    card = prompts.build_card(e, samples, related, integrity=integrity)
    if integrity:
        try:
            logging.getLogger("uvicorn.error").warning(
                "LLM 上下文完整性警告 事件#%s：%s", eid, "; ".join(integrity)[:300])
        except Exception:  # noqa: BLE001 日志不可用不阻断主链
            pass
        try:
            db.audit("llm_integrity_warn", "event:%d" % eid, {"problems": integrity[:10]})
            st = db.get_config("llm_integrity_stats") or {}
            st["count"] = int(st.get("count", 0)) + 1
            st["last_event"] = eid
            st["last_at"] = db.now_iso()
            st["last_problems"] = integrity[:5]
            db.set_config("llm_integrity_stats", st)  # 报告导出可见（_report_data 读取）
        except Exception:  # noqa: BLE001 统计失败不阻断判定主链
            pass
    fewshots = prompts.build_fewshots(e["ruleId"], e["ruleName"])
    ver_no = prompts.current_version_no()
    fp = "|".join(str(e.get(k, "")) for k in
                  ("time", "srcIp", "destIp", "destPort", "ruleId", "ruleName"))
    ckey = llm.cache_key(fp, ver_no, str(cfg.get("model", "")))
    cached_res = llm.cache_get(ckey)
    if cached_res and isinstance(cached_res, dict) and "gate" in cached_res:
        return {**cached_res, "cached": True}
    messages = [{"role": "system", "content": prompts.system_prompt()},
                {"role": "user", "content": (fewshots if fewshots else "") + card}]
    try:
        # v2.1 schema 输出长 JSON（DeepSeek 美化输出实测可达 900+ token），
        # 默认 600 会截断 → 关口「输出不是合法 JSON」；v1.5.2 思考模式 ON 后
        # 思维链先行，4000 保证最终 JSON 有余量；v1.5.5 允许 reasoning 降级解析兜底
        content = llm.chat(messages, max_tokens=4000, allow_reasoning_fallback=True)
        degrade_note = llm.take_call_note()
    except llm.LLMBroken:
        # v1.5：裸透传——单条接口转 503；批量执行器等待循环靠它识别限流
        raise
    except llm.LLMError as ex:
        # v1.5：裸透传——单条接口转 502；批量执行器等待循环靠它识别空响应潮
        raise
    parsed = llm_gate.parse_llm_output(content)
    code_pool = set()
    for s in prompts.suggest_codes(e["ruleId"], e["ruleName"]):
        code_pool.add(s)
        code_pool.add(s[:6])
    code_pool.add("000000")
    ok, cleaned, problems = llm_gate.validate(parsed, evidence_ids, code_pool)
    if degrade_note:
        problems = problems + [degrade_note]  # toast/审计标注降级解析
    result = {"verdict": cleaned.get("verdict") if ok else None,
              "confidence": cleaned.get("confidence") if ok else None,
              "reason": cleaned.get("reason") if ok else None,
              "evidence_refs": cleaned.get("evidence_refs") if ok else [],
              "category_suggest": cleaned.get("category_suggest") if ok else None,
              "ioc": cleaned.get("ioc") if ok else {},
              "kill_chain_stage": cleaned.get("kill_chain_stage") if ok else None,
              "exercise_suspected": cleaned.get("exercise_suspected") if ok else None,
              "gate": "pass" if ok else "fail",
              "human_queue": True, "cached": False, "problems": problems}
    if not ok:
        result["human_queue"] = True
        llm.cache_set(ckey, result)  # 失败结果也缓存，避免重复计费
        db.audit("llm_judge_gate_fail", "event:%d" % eid, {"problems": problems})
        return result
    now = db.now_iso()
    refs_json = json.dumps(cleaned["evidence_refs"], ensure_ascii=False)
    conn = db.connect()
    # v1.4 B1：LLM 原始建议落 llm_suggestion（不写 verdict，auto_fp 策略不变）
    conn.execute("UPDATE events SET llm_confidence=?, llm_reason=?, llm_evidence_refs=?, "
                 "llm_prompt_version=?, llm_judged_at=?, verdict_source=?, "
                 "llm_suggestion=?, llm_kill_chain=?, llm_exercise=? WHERE id=?",
                 (cleaned["confidence"], cleaned["reason"], refs_json, ver_no, now,
                  "llm", cleaned["verdict"], cleaned.get("kill_chain_stage", "观察"),
                  1 if cleaned.get("exercise_suspected") else 0, eid))
    if cleaned["verdict"] == "false_positive" and cleaned["confidence"] >= 95:
        # 自动误报策略：confidence≥95 判 false_positive → 自动写 verdict（用户决策 2026-11-26）
        conn.execute("UPDATE events SET verdict='false_positive', verdict_note=?, verdict_at=?, "
                     "verdict_source='llm_auto' WHERE id=?",
                     ("LLM 自动误报(%d): %s" % (cleaned["confidence"], cleaned["reason"][:80]),
                      now, eid))
        result["auto_verdict"] = "false_positive"
    elif cleaned["verdict"] == "uncertain":
        result["human_queue"] = True  # verdict 留空，verdict_source='llm'
    conn.commit()
    conn.close()
    iocs.merge_llm_ioc(e["batch_id"], eid, cleaned["ioc"])
    result["verdict"] = cleaned["verdict"] if cleaned["verdict"] != "uncertain" else None
    result["human_queue"] = cleaned["human_queue"]
    llm.cache_set(ckey, result)
    db.audit("llm_judge", "event:%d" % eid,
             {"gate": result["gate"], "verdict": cleaned["verdict"],
              "confidence": cleaned["confidence"],
              "auto": result.get("auto_verdict") is not None})
    return result


@app.post("/api/llm/judge/{eid}")
def llm_judge(eid: int):
    return _judge_core(eid)


@app.post("/api/llm/judge_batch")
def llm_judge_batch(payload: dict):
    batch_id = payload.get("batch_id")
    scope = payload.get("scope", "lowconf")
    if scope not in ("lowconf", "p0p1", "all"):
        raise HTTPException(400, "scope 必须为 lowconf / p0p1 / all。下一步：lowconf=低置信事件，"
                                 "p0p1=P0/P1 未研判事件，all=全队列未 AI 判定事件")
    if not db.query_one("SELECT id FROM batches WHERE id=?", (batch_id,)):
        raise HTTPException(404, "批次不存在。下一步：GET /api/batches 查看已有批次")
    if not llm.get_cfg().get("enabled"):
        raise HTTPException(400, "LLM 未启用。下一步：运营中心保存 llm_config 并开启 enabled")
    if scope == "lowconf":
        # 低置信：011600 兜底类 + 关键词映射不到攻击阶段（观察）的事件
        # v1.4 B1 微调：仅取 llm_suggestion IS NULL（尚未 AI 判过）的未判定事件
        rows = db.query("SELECT id,ruleName,ruleId FROM events WHERE batch_id=? "
                        "AND verdict='' AND llm_suggestion IS NULL", (batch_id,))
        ids = [r["id"] for r in rows if r["ruleId"] == "011600" or _stage(r["ruleName"], r["ruleId"]) == "观察"]
    elif scope == "all":
        # v1.5.1 全队列：所有未处置且 AI 尚未判定的事件（覆盖 P2 中间地带盲区）
        rows = db.query("SELECT id FROM events WHERE batch_id=? "
                        "AND verdict='' AND llm_suggestion IS NULL", (batch_id,))
        ids = [r["id"] for r in rows]
    else:
        rows = db.query("SELECT id FROM events WHERE batch_id=? AND priority IN ('P0','P1') "
                        "AND verdict=''", (batch_id,))
        ids = [r["id"] for r in rows]
    job_id = db.execute("INSERT INTO jobs(kind,status,progress,message,created_at,batch_id) "
                        "VALUES('llm_batch','pending',0,'排队 %d 条',?,?)" % len(ids),
                        (db.now_iso(), batch_id))
    db.audit("llm_batch_start", "batch:%s" % batch_id,
             {"scope": scope, "total": len(ids), "job_id": job_id})
    threading.Thread(target=_run_llm_batch, daemon=True,
                     args=(batch_id, job_id, ids, scope)).start()
    return {"job_id": job_id, "total": len(ids), "scope": scope}


@app.post("/api/llm/judge_events")
def llm_judge_events(payload: dict):
    """v1.5.2 事件看板勾选研判：对任意 1~N 条事件（可跨批次）启动 LLM 判定后台任务"""
    ids = payload.get("ids")
    if not isinstance(ids, list) or not ids:
        raise HTTPException(400, "ids 不能为空。下一步：POST /api/events/list 查看事件，"
                                 "勾选后以 {\"ids\":[事件ID,...]} 提交")
    # 去重 + 仅保留正整数（兼容前端传来的浮点整数值）
    cleaned = []
    seen = set()
    for x in ids:
        if isinstance(x, bool) or not isinstance(x, (int, float)) or \
                (isinstance(x, float) and not x.is_integer()) or int(x) <= 0:
            continue
        xi = int(x)
        if xi not in seen:
            seen.add(xi)
            cleaned.append(xi)
    if not cleaned:
        raise HTTPException(400, "ids 必须全为正整数。下一步：检查勾选项，"
                                 "以 {\"ids\":[事件ID,...]} 格式重新提交")
    if not llm.get_cfg().get("enabled"):
        raise HTTPException(400, "LLM 未启用。下一步：运营中心保存 llm_config 并开启 enabled")
    ph = ",".join("?" * len(cleaned))
    rows = db.query("SELECT id,batch_id FROM events WHERE id IN (%s)" % ph, tuple(cleaned))
    found = {r["id"]: r["batch_id"] for r in rows}
    valid = [i for i in cleaned if i in found]
    if not valid:
        raise HTTPException(404, "所选事件均不存在。下一步：GET /api/events?batch_id=... 确认事件 ID 后重试")
    batch_id = found[valid[0]]  # 仅作 job 记录用，任务本身可跨批次
    job_id = db.execute("INSERT INTO jobs(kind,status,progress,message,created_at,batch_id) "
                        "VALUES('llm_batch','pending',0,'排队 %d 条',?,?)" % len(valid),
                        (db.now_iso(), batch_id))
    db.audit("llm_batch_start", "batch:%s" % batch_id,
             {"scope": "manual", "total": len(valid), "ids": valid, "job_id": job_id})
    threading.Thread(target=_run_llm_batch, daemon=True,
                     args=(batch_id, job_id, valid, "manual")).start()
    return {"job_id": job_id, "total": len(valid)}


def _run_llm_batch(batch_id, job_id, ids, scope):
    total = len(ids)
    done = auto = gate_fail = 0
    try:
        _update_job(job_id, status="running", progress=0.01,
                    message="LLM 批量判定 %s：%d 条" % (scope, total))
        for i, eid in enumerate(ids, start=1):
            try:
                brk_waits = ev_waits = 0
                while True:
                    try:
                        r = _judge_core(eid)
                        break
                    except llm.LLMBroken:
                        # v1.5：限流触发断路器 → 等 60s（断路器半开窗口）恢复继续，
                        # 不再立即降级终止（累计 30 次等待≈30 分钟仍不通才降级）
                        brk_waits += 1
                        if brk_waits > 30:
                            raise
                        _update_job(job_id, message="限流暂停（断路器开启），60s 后自动恢复（第 %d 次）" % brk_waits)
                        time.sleep(60)
                    except llm.LLMError as ex:
                        # v1.5：空响应潮/瞬时 5xx → 等 20s 重试本条；鉴权/配置类错误立即失败
                        # v1.5.7 防回归（M7）：禁止裸子串匹配（"401" 会误中 "HTTP 1401"、
                        # URL 含 401）；词边界正则 + 补充 Unauthorized/invalid 等变体关键词
                        if _is_auth_error(str(ex)):
                            raise
                        ev_waits += 1
                        if ev_waits > 12:
                            raise
                        _update_job(job_id, message="Provider 限流/空响应，20s 后重试本条（第 %d 次）" % ev_waits)
                        time.sleep(20)
                    except HTTPException as ex:
                        # v1.5 兜底：历史路径转出的 5xx 同样走等待重试
                        if ex.status_code not in (502, 503, 504):
                            raise
                        ev_waits += 1
                        if ev_waits > 12:
                            raise
                        _update_job(job_id, message="Provider HTTP %d，20s 后重试本条（第 %d 次）" % (ex.status_code, ev_waits))
                        time.sleep(20)
                if r.get("gate") == "fail":
                    gate_fail += 1
                elif r.get("auto_verdict"):
                    auto += 1
            except (llm.LLMBroken, HTTPException) as ex:
                # 断路器等待超限/不可用 → 降级纯规则模式，终止本批
                _update_job(job_id, status="done", progress=round(done / max(total, 1), 4),
                            message="LLM 断路器降级纯规则模式（已判 %d/%d，剩余转人工）：%s"
                                    % (done, total, str(ex)[:160]))
                try:
                    db.audit("llm_batch_degraded", "batch:%s" % batch_id,
                             {"scope": scope, "done": done, "total": total})
                except Exception:  # noqa: BLE001
                    pass
                return
            except Exception as ex:  # noqa: BLE001 单条异常不终止整批（B1 加固：兜底内不再抛）
                try:
                    _update_job(job_id, message="条目 %s 异常跳过：%s" % (eid, str(ex)[:160]))
                except Exception:  # noqa: BLE001
                    pass
            done += 1
            time.sleep(0.15)  # 轻节流：降低 TPM 峰值，减少空响应潮
            _update_job(job_id, progress=round(done / max(total, 1), 4),
                        message="LLM 判定 %d/%d（自动误报 %d，关口拦截 %d）"
                                % (done, total, auto, gate_fail))
        _update_job(job_id, status="done", progress=1.0,
                    message="完成：判定 %d，自动误报入库 %d，关口拦截转人工 %d"
                            % (done, auto, gate_fail))
        try:
            db.audit("llm_batch_done", "batch:%s" % batch_id,
                     {"scope": scope, "done": done, "auto_fp": auto, "gate_fail": gate_fail})
        except Exception:  # noqa: BLE001
            pass
    except Exception as ex:  # noqa: BLE001
        _update_job(job_id, status="failed", message="失败：%s" % str(ex)[:500])


# ---------- 三期 M10：IOC 汇总 / 导出 ----------

@app.post("/api/llm/adopt_fp")
def llm_adopt_fp(payload: dict):
    """v1.5.1 主动降噪：把 AI 建议误报（verdict=''且 llm_suggestion='false_positive'）
    且置信 ≥ min_confidence 的事件批量写 verdict。人工授权落地，区别于内置 ≥95 自动移出。
    verdict_source='llm_adopted'，可逐条撤销；全量审计留痕。"""
    batch_id = payload.get("batch_id")
    min_conf = int(payload.get("min_confidence", 60))
    if not db.query_one("SELECT id FROM batches WHERE id=?", (batch_id,)):
        raise HTTPException(404, "批次不存在。下一步：GET /api/batches 查看已有批次")
    if not 0 <= min_conf <= 100:
        raise HTTPException(400, "min_confidence 需在 0-100")
    rows = db.query("SELECT id,llm_confidence,llm_reason FROM events WHERE batch_id=? "
                    "AND verdict='' AND llm_suggestion='false_positive' "
                    "AND llm_confidence>=?", (batch_id, min_conf))
    if not rows:
        return {"adopted": 0, "ids": []}
    now = db.now_iso()
    ids = []
    conn = db.connect()
    for r in rows:
        conn.execute("UPDATE events SET verdict='false_positive', verdict_note=?, verdict_at=?, "
                     "verdict_source='llm_adopted' WHERE id=?",
                     ("AI 误报建议采纳(置信%s): %s" % (r["llm_confidence"],
                                                      str(r["llm_reason"] or "")[:80]),
                      now, r["id"]))
        ids.append(r["id"])
    conn.commit()
    conn.close()
    db.audit("llm_adopt_fp", "batch:%s" % batch_id,
             {"adopted": len(ids), "min_confidence": min_conf, "ids": ids})
    return {"adopted": len(ids), "ids": ids}


@app.get("/api/iocs")
def iocs_list(batch_id: int):
    if not db.query_one("SELECT id FROM batches WHERE id=?", (batch_id,)):
        raise HTTPException(404, "批次不存在。下一步：GET /api/batches 查看已有批次")
    rows = iocs.aggregate(batch_id)
    return {"total": len(rows), "rows": rows}


@app.get("/api/iocs/export")
def iocs_export(batch_id: int):
    if not db.query_one("SELECT id FROM batches WHERE id=?", (batch_id,)):
        raise HTTPException(404, "批次不存在。下一步：GET /api/batches 查看已有批次")
    text = iocs.export_csv(batch_id)
    db.audit("iocs_export", "batch:%d" % batch_id, {})
    return Response("\ufeff" + text, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition":
                             "attachment; filename=iocs_batch_%d.csv" % batch_id})


# ---------- 三期：提示词版本化与回归 ----------

@app.get("/api/prompt")
def prompt_get():
    cur = prompts.current_version()
    hist = db.query("SELECT id,version,created_at,note,regress_pass FROM prompt_versions "
                    "ORDER BY id DESC LIMIT 20")
    last = db.get_config("prompt_regress_last")
    return {"version": cur["version"], "template": cur["template"],
            "created_at": cur["created_at"], "note": cur["note"],
            "regress_pass": cur["regress_pass"], "history": hist, "regress_last": last}


@app.put("/api/prompt")
def prompt_put(payload: dict):
    template = str(payload.get("template") or "").strip()
    if not template:
        raise HTTPException(400, "template 不能为空。下一步：提示词编辑器填写模板全文")
    last = db.get_config("prompt_regress_last")
    if not isinstance(last, dict) or not last.get("ts"):
        raise HTTPException(409, "改提示词=改判定逻辑：必须先跑 POST /api/prompt/regress 回归。"
                                 "下一步：先执行回归测试")
    if last.get("template_sha") != hashlib.sha256(template.encode("utf-8")).hexdigest():
        raise HTTPException(409, "回归结果与当前模板不一致（模板已改动）。"
                                 "下一步：重新对该模板跑 POST /api/prompt/regress")
    if not last.get("pass"):
        raise HTTPException(409, "回归未达标（rate=%.1f%% < 90%% 或有关键样例反转）。"
                                 "下一步：修改模板后重新回归" % last.get("rate", 0.0))
    vid = prompts.put_prompt(template, str(payload.get("note") or ""), regress_pass=1)
    db.set_config("prompt_template", {"template": template})
    db.audit("prompt_update", "prompt_versions:%d" % vid,
             {"version": prompts.current_version_no(), "rate": last.get("rate")})
    return {"ok": True, "id": vid, "version": prompts.current_version_no()}


@app.post("/api/prompt/regress")
def prompt_regress(payload: dict = None):
    """golden_set 全量回归（LLM 可用才可跑）：对比新旧判定一致率"""
    payload = payload or {}
    cfg = llm.get_cfg()
    if not cfg.get("enabled"):
        raise HTTPException(400, "LLM 未启用，回归不可跑。下一步：先在运营中心配置并启用 LLM")
    if llm.breaker_open():
        raise HTTPException(503, "LLM 断路器打开，降级纯规则模式。下一步：等待 60s 后重试")
    template = str(payload.get("template") or "").strip() or prompts.system_prompt().strip()
    goldens = db.query("SELECT id,source,payload FROM golden_set ORDER BY id")
    if not goldens:
        raise HTTPException(400, "golden_set 为空，回归无意义。"
                                 "下一步：先在研判模式人工判定积累种子样例")
    total = consistent = 0
    diffs = []
    vmap = {"confirmed": "threat", "escalate": "threat",
            "false_positive": "false_positive"}
    for g in goldens:
        try:
            p = json.loads(g["payload"] or "{}")
        except (TypeError, ValueError):
            continue
        f = p.get("features") or p.get("input_features") or {}
        act = p.get("verdict") or (p.get("expect") or {}).get("action") or ""
        expect = vmap.get(act, "uncertain")
        if expect == "uncertain" and str(act).upper().startswith(("P0", "P1")):
            expect = "threat"  # GS-20261116 系列 P0/P1 处置级 = threat 期望
        pseudo = {"id": p.get("eid") or g["id"], "time": "", "srcIp": f.get("srcIp", ""),
                  "destIp": f.get("destIp", ""), "destPort": "", "ruleId": f.get("ruleId", ""),
                  "ruleName": f.get("ruleName", ""), "severity": "", "score": 0,
                  "priority": f.get("priority", ""), "assetClass": "edge"}
        pseudo_samples = [{"payload": json.dumps(f, ensure_ascii=False),
                           "raw": json.dumps(f, ensure_ascii=False)}]
        card = prompts.build_card(pseudo, pseudo_samples, [])
        try:
            content = llm.chat([{"role": "system", "content": template},
                                {"role": "user", "content": card}])
        except (llm.LLMBroken, llm.LLMError) as ex:
            raise HTTPException(502, "回归中断（LLM 调用失败）：%s" % str(ex)[:300])
        parsed = llm_gate.parse_llm_output(content)
        evidence_ids = {"E1"}
        code_pool = {"000000"}
        for s in prompts.suggest_codes(f.get("ruleId", ""), f.get("ruleName", "")):
            code_pool.add(s); code_pool.add(s[:6])
        ok, cleaned, _ = llm_gate.validate(parsed, evidence_ids, code_pool)
        total += 1
        new_v = cleaned.get("verdict") if ok else "gate_fail"
        if new_v == expect:
            consistent += 1
        else:
            diffs.append({"id": g["id"], "old": expect, "new": new_v})
    rate = round(consistent / total * 100, 1) if total else 0.0
    passed = rate >= 90 and not diffs  # ≥90% 且无 GS 关键样例反转
    res = {"total": total, "consistent": consistent, "rate": rate, "diffs": diffs,
           "pass": passed, "ts": db.now_iso(),
           "template_sha": hashlib.sha256(template.encode("utf-8")).hexdigest()}
    db.set_config("prompt_regress_last", res)
    db.audit("prompt_regress", "prompt", {"total": total, "rate": rate, "pass": passed})
    return res


# ---------- 三期：批次删除（破坏性，audit 留痕） ----------

@app.delete("/api/batches/{batch_id}")
def batch_delete(batch_id: int):
    b = db.query_one("SELECT id,name FROM batches WHERE id=?", (batch_id,))
    if not b:
        raise HTTPException(404, "批次不存在。下一步：GET /api/batches 查看已有批次")
    if db.query_one("SELECT id FROM jobs WHERE batch_id=? AND status IN ('pending','running')",
                    (batch_id,)):
        raise HTTPException(409, "批次有正在执行的任务。下一步：等待任务完成后再删除")
    counts = {}
    conn = db.connect()
    ev_ids = [r["id"] for r in conn.execute("SELECT id FROM events WHERE batch_id=?",
                                            (batch_id,)).fetchall()]
    wf_ph = ",".join("?" * len(ev_ids)) or "-1"
    counts["workflow_log"] = conn.execute(
        "SELECT COUNT(*) AS c FROM workflow_log WHERE eid IN (%s)" % wf_ph,
        ev_ids).fetchone()["c"]
    conn.execute("DELETE FROM workflow_log WHERE eid IN (%s)" % wf_ph, ev_ids)
    for t in ("alerts", "events", "iocs", "metrics"):
        cur = conn.execute("SELECT COUNT(*) AS c FROM %s WHERE batch_id=?" % t, (batch_id,))
        counts[t] = cur.fetchone()["c"]
        conn.execute("DELETE FROM %s WHERE batch_id=?" % t, (batch_id,))
    cur = conn.execute("SELECT COUNT(*) AS c FROM jobs WHERE batch_id=?", (batch_id,))
    counts["jobs"] = cur.fetchone()["c"]
    conn.execute("DELETE FROM jobs WHERE batch_id=?", (batch_id,))
    conn.execute("DELETE FROM batches WHERE id=?", (batch_id,))
    conn.commit()
    conn.close()
    bdir = os.path.join(BATCH_DIR, str(batch_id))
    if os.path.isdir(bdir):
        shutil.rmtree(bdir, ignore_errors=True)
    db.audit("batch_delete", "batch:%d" % batch_id,
             {"name": b["name"], "rows_deleted": counts})
    return {"ok": True, "deleted": b["name"], "rows_deleted": counts}


# ---------- 三期 M11：报告导出 ----------

def _report_data(batch_id: int):
    b = db.query_one("SELECT * FROM batches WHERE id=?", (batch_id,))
    if not b:
        raise HTTPException(404, "批次不存在。下一步：GET /api/batches 查看已有批次")
    n_alerts = db.query_one("SELECT COUNT(*) AS c FROM alerts WHERE batch_id=?", (batch_id,))["c"]
    n_events = db.query_one("SELECT COUNT(*) AS c FROM events WHERE batch_id=?", (batch_id,))["c"]
    p0 = db.query_one("SELECT COUNT(*) AS c FROM events WHERE batch_id=? AND priority='P0'",
                      (batch_id,))["c"]
    p1 = db.query_one("SELECT COUNT(*) AS c FROM events WHERE batch_id=? AND priority='P1'",
                      (batch_id,))["c"]
    silent = 0
    m = db.query_one("SELECT data FROM metrics WHERE batch_id=? ORDER BY id DESC LIMIT 1",
                     (batch_id,))
    if m:
        try:
            silent = int(json.loads(m["data"]).get("silent", 0))
        except (TypeError, ValueError):
            pass
    verdict_rows = db.query("SELECT verdict, COUNT(*) AS n FROM events WHERE batch_id=? "
                            "GROUP BY verdict", (batch_id,))
    by_class = db.query("SELECT ruleId, ruleName, severity, COUNT(*) AS n FROM events "
                        "WHERE batch_id=? GROUP BY ruleId, severity", (batch_id,))
    matrix = {}
    for r in by_class:
        d = matrix.setdefault(r["ruleId"], {"ruleId": r["ruleId"], "ruleName": r["ruleName"],
                                            "1": 0, "2": 0, "3": 0})
        if str(r["severity"]) in d:
            d[str(r["severity"])] = r["n"]
    top20 = db.query("SELECT id,time,srcIp,destIp,destPort,ruleId,ruleName,severity,score,"
                     "priority,verdict,verdict_source,llm_confidence,llm_reason "
                     "FROM events WHERE batch_id=? ORDER BY CASE priority WHEN 'P0' THEN 0 "
                     "WHEN 'P1' THEN 1 ELSE 2 END, score DESC LIMIT 20", (batch_id,))
    llm_rows = db.query("SELECT COUNT(*) AS c FROM events WHERE batch_id=? AND llm_judged_at!=''",
                        (batch_id,))
    llm_auto = db.query("SELECT COUNT(*) AS c FROM events WHERE batch_id=? "
                        "AND verdict_source='llm_auto'", (batch_id,))
    # v1.5.7（M10）：完整性警告统计（全局累计）——报告导出可见，配套审计 action=llm_integrity_warn
    try:
        _ist = db.get_config("llm_integrity_stats") or {}
    except Exception:  # noqa: BLE001
        _ist = {}
    integrity_warn = int(_ist.get("count", 0) or 0)
    return {"b": b, "n_alerts": n_alerts,
            "n_raw": b["n_raw"] or 0, "n_events": b["n_events"] or 0,
            "p0": b["p0"] or 0, "p1": b["p1"] or 0,
            "silent": silent, "verdict_rows": verdict_rows,
            "matrix": sorted(matrix.values(), key=lambda d: -(d["1"] + d["2"] + d["3"]))[:10],
            "top20": top20, "wf": _wf_stats(batch_id),
            "iocs": iocs.aggregate(batch_id)[:20],
            "llm_judged": llm_rows[0]["c"], "llm_auto": llm_auto[0]["c"],
            "integrity_warn": integrity_warn}


def _report_md(d: dict) -> str:
    b = d["b"]
    lines = ["# 告警研判报告 · 批次 %d「%s」" % (b["id"], b["name"]),
             "",
             "生成时间：%s · 数据来源：triage.db 复算（不手打）" % db.now_iso(),
             "",
             "## 一、批次概况",
             "",
             "| 指标 | 数值 |",
             "|---|---|",
             "| 原始告警 n_raw | %d |" % d["n_raw"],
             "| 告警明细行数(alerts) | %d |" % d["n_alerts"],
             "| 保留事件 n_events | %d |" % d["n_events"],
             "| P0 | %d |" % d["p0"],
             "| P1 | %d |" % d["p1"],
             "| LLM 上下文完整性警告(累计) | %d |" % d["integrity_warn"],
             "",
             "## 二、降噪漏斗",
             "",
             "原始告警 %d → 聚合事件 %d → 保留事件 %d → P0 %d → P1 %d"
             % (d["n_raw"], d["n_events"] + d["silent"], d["n_events"], d["p0"], d["p1"]),
             "",
             "## 三、分类×分级（Top10）",
             "",
             "| ruleId | 规则名 | 高(sev1) | 中(sev2) | 低(sev3) | 合计 |",
             "|---|---|---|---|---|---|"]
    for r in d["matrix"]:
        lines.append("| %s | %s | %d | %d | %d | %d |"
                     % (r["ruleId"], r["ruleName"], r["1"], r["2"], r["3"],
                        r["1"] + r["2"] + r["3"]))
    lines += ["", "## 四、Top20 重点事件（含证据与 LLM 判定标注）", ""]
    for e in d["top20"]:
        llm_tag = ""
        if e.get("verdict_source") == "llm_auto":
            llm_tag = " · LLM自动误报(置信%d)" % (e.get("llm_confidence") or 0)
        elif e.get("llm_judged_at"):
            llm_tag = " · LLM建议见详情(置信%s)" % (e.get("llm_confidence") or "-")
        lines.append("- **#%s** %s · %s → %s:%s · %s · 引擎分 %s · %s · verdict=%s%s"
                     % (e["id"], e["time"], e["srcIp"], e["destIp"], e["destPort"],
                        e["ruleName"], e["score"], e["priority"],
                        e.get("verdict") or "待研判", llm_tag))
        if e.get("llm_reason"):
            lines.append("  - LLM 依据：%s" % e["llm_reason"])
    lines += ["", "## 五、处置统计", "",
              "| verdict | 条数 |", "|---|---|"]
    for r in d["verdict_rows"]:
        lines.append("| %s | %d |" % (r["verdict"] or "待研判", r["n"]))
    lines.append("| LLM 已判定 | %d |" % d["llm_judged"])
    lines.append("| LLM 自动误报入库 | %d |" % d["llm_auto"])
    lines += ["", "工单状态：%s" % json.dumps(d["wf"], ensure_ascii=False),
              "",
              "## 六、IOC 附表（Top20）",
              "",
              "| 类型 | IOC | 出现次数 | 关联事件数 |", "|---|---|---|---|"]
    for r in d["iocs"]:
        lines.append("| %s | %s | %d | %d |"
                     % (r["type"], r["value"], r["count"], len(r["events"])))
    lines += ["", "## 七、方法论",
              "",
              "本报告数字全部由 SQLite（triage.db）按批次实时复算；规则引擎确定性优先，"
              "LLM 仅做语义增强且输出经审计关口校验，高置信误报自动入库、真威胁一律人工复核。",
              ""]
    return "\n".join(lines)


@app.get("/api/report/{batch_id}")
def report_md(batch_id: int):
    d = _report_data(batch_id)
    return {"md": _report_md(d), "generated_at": db.now_iso()}


@app.get("/api/report/{batch_id}/docx")
def report_docx(batch_id: int):
    import io as _io
    from docx import Document
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Pt, RGBColor

    d = _report_data(batch_id)
    doc = Document()
    style = doc.styles["Normal"]
    style.font.name = "SimSun"
    style.font.color.rgb = RGBColor(0, 0, 0)  # 正文黑色（交付规范）
    style.element.rPr.rFonts.set(qn("w:eastAsia"), "宋体")

    def heading(text, level=1):
        h = doc.add_heading("", level=level)
        run = h.add_run(text)
        run.font.name = "SimHei"
        run.font.color.rgb = RGBColor(0, 0, 0)  # 标题黑体且黑色
        run.element.rPr.rFonts.set(qn("w:eastAsia"), "黑体")
        return h

    def shade(cell, color="D9E2F3"):
        tcPr = cell._tc.get_or_add_tcPr()
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear")
        shd.set(qn("w:fill"), color)
        tcPr.append(shd)

    def table(headers, rows):
        t = doc.add_table(rows=1, cols=len(headers))
        t.style = "Table Grid"
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        for i, h in enumerate(headers):
            c = t.rows[0].cells[i]
            c.text = str(h)
            shade(c)
        for row in rows:
            cells = t.add_row().cells
            for i, v in enumerate(row):
                cells[i].text = str(v)
        return t

    b = d["b"]
    heading("告警研判报告 · 批次 %d「%s」" % (b["id"], b["name"]), 0)
    doc.add_paragraph("生成时间：%s · 数字全部由 triage.db 复算" % db.now_iso())
    heading("一、批次概况", 1)
    table(["指标", "数值"], [("原始告警 n_raw", d["n_raw"]),
                            ("告警明细行数(alerts)", d["n_alerts"]),
                            ("保留事件 n_events", d["n_events"]),
                            ("P0", d["p0"]), ("P1", d["p1"]),
                            ("LLM 上下文完整性警告(累计)", d["integrity_warn"])])
    heading("二、降噪漏斗", 1)
    doc.add_paragraph("原始告警 %d → 聚合事件 %d → 保留事件 %d → P0 %d → P1 %d"
                      % (d["n_raw"], d["n_events"] + d["silent"], d["n_events"],
                         d["p0"], d["p1"]))
    heading("三、分类×分级（Top10）", 1)
    table(["ruleId", "规则名", "高", "中", "低", "合计"],
          [(r["ruleId"], r["ruleName"], r["1"], r["2"], r["3"], r["1"] + r["2"] + r["3"])
           for r in d["matrix"]])
    heading("四、Top20 重点事件", 1)
    for e in d["top20"]:
        p = doc.add_paragraph("")
        r1 = p.add_run("#%s %s · %s → %s:%s · %s · %s · verdict=%s"
                       % (e["id"], e["time"], e["srcIp"], e["destIp"], e["destPort"],
                          e["ruleName"], e["priority"], e.get("verdict") or "待研判"))
        r1.bold = True
        if e.get("verdict_source") == "llm_auto":
            p.add_run(" · LLM自动误报(置信%d)" % (e.get("llm_confidence") or 0))
        elif e.get("llm_judged_at"):
            p.add_run(" · LLM建议(置信%s)" % (e.get("llm_confidence") or "-"))
        if e.get("llm_reason"):
            doc.add_paragraph("LLM 依据：%s" % e["llm_reason"])
    heading("五、处置统计", 1)
    table(["verdict", "条数"],
          [(r["verdict"] or "待研判", r["n"]) for r in d["verdict_rows"]]
          + [("LLM 已判定", d["llm_judged"]), ("LLM 自动误报入库", d["llm_auto"])])
    heading("六、IOC 附表（Top20）", 1)
    table(["类型", "IOC", "出现次数", "关联事件数"],
          [(r["type"], r["value"], r["count"], len(r["events"])) for r in d["iocs"]])
    heading("七、方法论", 1)
    doc.add_paragraph("本报告数字全部由 SQLite（triage.db）按批次实时复算；规则引擎确定性优先，"
                      "LLM 仅做语义增强且输出经审计关口校验，高置信误报自动入库、真威胁一律人工复核。")
    buf = _io.BytesIO()
    doc.save(buf)
    buf.seek(0)
    db.audit("report_docx", "batch:%d" % batch_id, {})
    return StreamingResponse(buf, media_type="application/vnd.openxmlformats-officedocument."
                                           "wordprocessingml.document",
                             headers={"Content-Disposition":
                                      "attachment; filename=report_batch_%d.docx" % batch_id})


# ---------- 前端静态托管（API 路由优先于挂载） ----------
app.mount("/", StaticFiles(directory=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web"), html=True), name="web")
