# -*- coding: utf-8 -*-
"""LLM 审计关口（三期，纯确定性代码，逐条校验 LLM 输出）。

validate(parsed, evidence_ids, code_pool) → (ok, cleaned, problems)
证据编号防编造是核心闸：剔除无效引用后仍 ≥1 条有效才通过。
"""
import json
import re

VERDICTS = ("threat", "false_positive", "uncertain")
KILL_CHAIN_STAGES = ("侦察", "利用", "驻留", "C2", "影响", "观察")

RE_IPV4 = re.compile(r"^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$")
RE_IPV6 = re.compile(r"^(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$|^::1$|^::$")
RE_HASH = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
RE_DOMAIN = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
RE_URL = re.compile(r"^https?://[^\s\"'<>]+$")


def _valid_ioc(t, v):
    v = str(v or "").strip()
    if not v:
        return False
    if t == "ip":
        return bool(RE_IPV4.match(v) or RE_IPV6.match(v))
    if t == "hash":
        return bool(RE_HASH.match(v))
    if t == "domain":
        return bool(RE_DOMAIN.match(v)) and len(v) <= 253
    if t == "url":
        return bool(RE_URL.match(v)) and len(v) <= 2048
    return False


def _extract_json(text: str):
    """LLM 输出宽容解析：剥 markdown 代码围栏后取首个 JSON 对象"""
    if not text:
        return None
    t = text.strip()
    t = re.sub(r"^```(?:json)?\s*", "", t)
    t = re.sub(r"\s*```$", "", t).strip()
    try:
        obj = json.loads(t)
        return obj if isinstance(obj, dict) else None
    except ValueError:
        pass
    s, e = t.find("{"), t.rfind("}")
    if 0 <= s < e:
        try:
            obj = json.loads(t[s:e + 1])
            return obj if isinstance(obj, dict) else None
        except ValueError:
            return None
    return None


def parse_llm_output(content: str):
    """第 1 关前半：JSON 可解析（失败返回 None）"""
    return _extract_json(content)


def validate(parsed, evidence_ids, code_pool):
    """六条确定性校验。evidence_ids: {'E1','E2'...}；code_pool: 候选码字符串集合。
    返回 (ok, cleaned, problems)；cleaned 含 human_queue 布尔。"""
    problems = []
    # 1) 基本结构
    if not isinstance(parsed, dict):
        return False, {}, ["输出不是合法 JSON 对象"]
    verdict = parsed.get("verdict")
    if verdict not in VERDICTS:
        return False, {}, ["verdict 非法（必须 threat/false_positive/uncertain）"]
    conf = parsed.get("confidence")
    if not isinstance(conf, int) or isinstance(conf, bool) or not (0 <= conf <= 100):
        return False, {}, ["confidence 必须为 0-100 整数"]
    # 2) evidence_refs 防编造（核心闸）
    refs = parsed.get("evidence_refs")
    if not isinstance(refs, list):
        refs = []
    valid_refs = [r for r in refs if str(r) in evidence_ids]
    dropped = [r for r in refs if str(r) not in evidence_ids]
    if dropped:
        problems.append("剔除伪造/无效证据引用: %s" % dropped)
    if len(valid_refs) < 1:
        return False, {}, problems + ["证据引用全部无效（疑似编造）→ 转人工"]
    # 3) category_suggest 码表校验
    cat = str(parsed.get("category_suggest") or "000000")
    if cat not in code_pool:
        problems.append("category_suggest %s 不在候选码表 → 置 000000" % cat)
        cat = "000000"
    # 4) reason 非空，>200 字截断
    reason = str(parsed.get("reason") or "").strip()
    if not reason:
        return False, {}, problems + ["reason 为空 → 转人工"]
    if len(reason) > 200:
        reason = reason[:200]
        problems.append("reason 超 200 字已截断")
    # 5) ioc 四类数组逐项正则校验，非法剔除
    ioc_raw = parsed.get("ioc") if isinstance(parsed.get("ioc"), dict) else {}
    ioc = {}
    for t, key in (("ips", "ip"), ("domains", "domain"), ("hashes", "hash"), ("urls", "url")):
        arr = ioc_raw.get(t)
        arr = arr if isinstance(arr, list) else []
        good, bad = [], []
        for v in arr:
            (good if _valid_ioc(key, v) else bad).append(str(v))
        if bad:
            problems.append("ioc.%s 剔除非法项: %s" % (t, bad))
        ioc[key] = good
    # 6) V2 新字段：kill_chain_stage 六值枚举（非法→"观察"兜底）、exercise_suspected 布尔
    kcs = parsed.get("kill_chain_stage")
    if kcs is None or kcs == "":
        kcs = "观察"  # v1 提示词输出无此字段 → 静默兜底
    elif kcs not in KILL_CHAIN_STAGES:
        problems.append("kill_chain_stage %r 非法 → 兜底'观察'" % kcs)
        kcs = "观察"
    ex = parsed.get("exercise_suspected")
    if ex is None or ex == "":
        ex = False  # v1 输出无此字段 → 静默兜底
    elif not isinstance(ex, bool):
        problems.append("exercise_suspected %r 非布尔 → 兜底 false" % ex)
        ex = False
    cleaned = {"verdict": verdict, "confidence": conf, "category_suggest": cat,
               "evidence_refs": [str(r) for r in valid_refs], "reason": reason,
               "ioc": ioc, "kill_chain_stage": kcs, "exercise_suspected": ex,
               "human_queue": verdict == "uncertain"}
    return True, cleaned, problems
