# -*- coding: utf-8 -*-
"""提示词体系（三期 M7）：SYSTEM_PROMPT_V1 原文 + 事件卡片 + 动态 Few-shot。

版本化存 prompt_versions 表：当前版本 = 最新行；PUT 插入新行不覆盖旧行。
"""
import json
import re

from . import db

# v1 全文（需求增补 v1.3 第 3.2 节，原文入库，不得改动）
SYSTEM_PROMPT_V1 = """你是资深的网络安全告警研判员，正在辅助分析一条由规则引擎筛出的可疑事件。
你必须严格遵守以下铁律：
1. 只依据【事件卡片】中列出的证据(E1~En)做判断，禁止使用卡片之外的想象知识；
2. 证据不足以做出判断时，verdict 必须填 "uncertain"，这是唯一诚实的答案；
3. reason 中引用证据必须写明编号，如（依据：E2 载荷含 UNION SELECT）；
4. 你只能输出一个 JSON 对象，禁止输出任何其他文字、解释或 markdown 代码块标记。

输出 Schema（严格遵循）：
{
  "verdict": "threat" | "false_positive" | "uncertain",   // 三值必选一
  "confidence": 0-100,                                     // 判定置信度整数
  "category_suggest": "000000" 或 6位事件类型码,            // 参考卡片给出的候选码
  "evidence_refs": ["E1", ...],                            // 引用的证据编号，必须存在于卡片
  "reason": "≤120字，结论+关键证据引用",
  "ioc": {"ips": [], "domains": [], "hashes": [], "urls": []}  // 从载荷中提取，没有则空数组
}

判定参考基线：
- 载荷含真实攻击语义（注入语句/恶意代码/落盘回连证据）→ threat
- 载荷为扫描探测/合法业务参数/演练模拟特征 → false_positive 或 uncertain
- 拿不准 → uncertain，禁止硬猜"""

# v2 全文（v1.4 契约 C1 原文：V1 四条铁律 + 2026-11-25 实战方法论知识段 + Schema 扩展，不得改动）
SYSTEM_PROMPT_V2 = SYSTEM_PROMPT_V1 + """

【判定链（按序执行）】
1. 是否攻击行为？（载荷含攻击语义/利用特征/恶意代码）
2. 是 → 是否为恶意程序本体传播（下载器/投递脚本/样本分发）？→ 03 开头恶意程序类
3. 是否已造成主机被控（回连成功/C2 上线信标/落盘驻留证据）？→ 受控类（0101）
4. 其余攻击行为 → 01 开头安全事件类；无攻击语义 → 白流量
【证据分级（决定 confidence 上限）】
- 确证级（服务端返回落盘路径/上传成功响应/C2 上线信标/回连建立）→ confidence 上限 95
- 行为级（攻击载荷+响应 200，但无成功确认）→ 上限 75
- 探测级（纯扫描/探活/无载荷）→ 上限 60，且倾向 false_positive 或 uncertain
【横向移动加权】内→内目标、多源协同（卡片标注同源关联数）、暴破→命令执行落链序列 = 单条中危但序列高危，应 threat 且 confidence 走该证据级别上限
【已知攻击家族特征】哥斯拉/冰蝎 webshell（加密 POST data=/Base64 特征）、图片马（GIF89a 文件头+一句话木马）、
mirai 系（/bins/ 架构名下载、多架构投递脚本）、Redis 6379 暴破/未授权→命令执行、MS17-010 探测、
无 SNI 高位端口 TLS = 疑似加密 C2。命中家族特征时 reason 中写明家族名。
【网络归属警告】运营商网络下 10/8 之外 ≠ "外部非本单位"——资产归属需台账，卡片未提供归属时不要
基于 IP 地理/归属做强判断，不确定则 uncertain。
【演练疑似识别】UA=curl、Host=localhost/127.0.0.1、样本库命名（含中文标签+版本号）、全类型轮询、
每端口单发 → exercise_suspected=true，但 verdict 仍按载荷事实给出（未确认不降级）。
【内对内研判（v1.5）】卡片「方向」为 内→内 时，reason 必须按 横向源/受害目标/正常互访 三分法给出：
- 跨区（zone 备注 DMZ→内、办公→服务器 等）或命中目标未开放端口 → 强横向信号，倾向 threat；
- 纯扫描互访/单次探测、无利用载荷 → uncertain，横向源/受害目标结论仅在载荷有攻击语义时给出；
- 入口溯源（外→内在前、内→内在后）仅为时间序推断，reason 中不得写成已证实的因果。
evidence_refs 关口不变：没有证据支撑的横向/沦陷结论不允许出现在 reason 中。
【核心任务：载荷语义分析（v2.2）】规则引擎已完成分诊——你看到的分数/等级/阶段是元数据结果，
你的价值是规则看不到的两层信息，按序执行：
1. 载荷优先：第一优先读 E1~E5 的 payload/raw，提取攻击向量（注入语句/路径/UA/编码/回连地址），
   reason 必须引用至少一个载荷中的具体特征片段（如关键参数、路径、字段名），禁止只复述规则名；
2. 聚合上下文：卡片「聚合命中 N 次 · 同源关联 M 条」是确定性引擎的前置结果，按以下方式加权——
   高频命中（N>20）=持续性行为而非单发试探；同源关联多=多手法并发攻击者；
   core/important 资产被打加权；内→内+跨区=横向移动信号；暴破→命令执行类阶段落链=序列高危；
3. 输出要求：探测级载荷（纯扫描/探活/无利用语义）即使分数高也按 证据分级 上限给 uncertain，
   不因聚合频次或资产等级拔高；但受控类强信号（C2 回连/webshell 落盘/远程控制/恶意程序本体传播）
   规则本身即高价值证据，载荷出现对应特征即 threat，不因缺少进一步确认而降级。

输出 Schema 在 V1 基础上增加：
  "kill_chain_stage": "侦察"|"利用"|"驻留"|"C2"|"影响"|"观察",
  "exercise_suspected": true|false
"""

PROMPT_VERSION = "v1.0"
PROMPT_VERSION_V2 = "v2.4"

# 候选码码表（按 ruleId/ruleName 关键词匹配，取前 3 个；011600 兜底恒在）
CODE_TABLE = [
    ("010101", "注入攻击", ["注入", "sql", "xss", "跨站", "script"]),
    ("010905", "命令执行", ["命令执行", "rce", "代码执行", "执行"]),
    ("010904", "文件上传", ["上传", "upload"]),
    ("010201", "暴力破解", ["暴破", "暴力破解", "爆破", "brute"]),
    ("010301", "扫描探测", ["扫描", "探测", "scan"]),
    ("010401", "webshell", ["webshell", "木马", "后门", "shell"]),
    ("010501", "拒绝服务", ["ddos", "拒绝服务", "dos"]),
    ("010601", "挖矿行为", ["挖矿", "miner"]),
    ("010701", "勒索软件", ["勒索", "ransom"]),
    ("010801", "漏洞利用", ["利用", "exploit", "遍历", "包含"]),
]

TRUNC = 500
TRUNC_EVIDENCE = 1600          # 普通证据条目上限
TRUNC_EVIDENCE_DIGEST = 2400   # HTTP 摘要证据上限（摘要含 URL/请求行/hex解码等关键字段，预算放宽）
TRUNC_FALLBACK = 2400          # v1.5.7 原文兜底摘录上限（解析失败时保底证据）


def _trunc(s, n=TRUNC):
    s = str(s or "")
    if len(s) <= n:
        return s
    return s[:n] + "…[截断 %d 字]" % (len(s) - n)


def _raw_fallback(s: dict, problems: list, budget=TRUNC_FALLBACK):
    """v1.5.7 保底冗余（防同类事故②）：摘要解析失败时把原始串原文附加进上下文，
    带 [原文兜底·截断 N 字] 显式标记——AI 至少能看到完整原文自己判，绝不静默 '?'。"""
    full = str(s.get("raw") or s.get("payload") or "").strip()
    if not full:
        return None, 0
    shown = full[:budget]
    extra = len(full) - budget
    tail = shown + ("…[原文兜底·截断 %d 字]" % extra if extra > 0 else "[原文兜底·全量]")
    txt = "[解析异常·原文兜底]\n%s\n%s" % ("；".join(problems)[:300], tail)
    return txt, len(txt)


def suggest_codes(rule_id: str, rule_name: str):
    """按 ruleId 关键词匹配码表，给 3 个候选码（不足补 011600 其他）"""
    text = ("%s|%s" % (rule_id or "", rule_name or "")).lower()
    out = []
    for code, name, kws in CODE_TABLE:
        if any(kw in text for kw in kws):
            out.append("%s%s" % (code, name))
        if len(out) >= 3:
            break
    if not out:
        out = ["010301扫描探测", "010801漏洞利用"]
    out.append("011600其他")
    return out[:3] if len(out) > 3 else out


def build_card(event: dict, samples: list, related: list, integrity: list = None) -> str:
    """按需求增补 v1.3 第 3.3 节格式组装事件卡片。
    证据编号 E1..En 来自 samples(≤5) + related(≤3)，每条截断 500 字符。
    samples: [{payload, raw, time, ruleName, ...}]；related: [{id, ruleName, priority, time}]
    v1.5.7 防静默加固：
    - integrity 非空 → 卡片头部 [数据完整性警告：关键字段解析失败，已附原文兜底]；
    - 摘要解析失败（digest_problems）→ 原文兜底摘录进证据，绝不静默丢证据；
    - 样本无载荷原文 → [样本无载荷原文，仅元数据] 显式标注（防 AI 误当载荷硬判）。"""
    sev_name = {"1": "高", "2": "中", "3": "低"}.get(str(event.get("severity", "")), "低")
    lines = []
    if integrity:
        # 完整性警告置顶：确保 AI 第一眼知道证据可能不完整（v1.5.7 防同类事故②）
        lines.append("[数据完整性警告：关键字段解析失败，已附原文]")
        lines.append("[完整性详情] %s" % "；".join(integrity)[:400])
    line1 = "【事件 #%s】%s · %s → %s:%s" % (
        event.get("id", "?"), event.get("time", ""),
        event.get("srcIp", ""), event.get("destIp", ""), event.get("destPort", ""))
    line2 = "规则：%s · severity=%s · 引擎分 %s(%s)" % (
        event.get("ruleName", ""), event.get("severity", ""),
        event.get("score", 0), event.get("priority", ""))
    line3 = "资产：%s · 聚合命中 %s 次 · 同源关联 %d 条" % (
        event.get("assetClass", "edge"), event.get("hitCount", 1), len(related or []))
    if event.get("direction"):
        line3 += " · 方向：%s（zone: %s）" % (event["direction"], event.get("zone_note", "-"))
    lines += [line1, line2, line3, "证据："]
    evidences = []
    ev_limits = []  # v1.5.6：逐证据预算——摘要证据含关键字段（URL/请求行/hex解码）放宽
    for s in (samples or [])[:5]:
        digest = s.get("http_digest")
        problems = s.get("digest_problems") or []
        body = s.get("raw") or s.get("payload") or ""
        if not body:
            # v1.5.7（M6）：无载荷原文时显式标注，防止 AI 把元数据 JSON 误当载荷硬判
            body = "[样本无载荷原文，仅元数据] " + json.dumps(
                {k: s.get(k) for k in ("time", "srcIp", "destIp", "ruleName")},
                ensure_ascii=False)
        if digest:
            # v1.5.6：确定性 HTTP 摘要含全部关键字段证据（保送不截断），载荷原文短截
            # 并显式标注剩余字数；整条证据预算放宽到 2400，防关键字段落入截断尾
            body_show = body[:300] + ("…[截断 %d 字]" % (len(body) - 300) if len(body) > 300 else "")
            ev_text = "[HTTP摘要]\n%s\n[载荷原文·截断] %s" % (digest, body_show)
            ev_limit = TRUNC_EVIDENCE_DIGEST
            if problems:
                # v1.5.7（M9）：摘要部分成功但解析有异常 → 兜底摘录并入同一条证据
                #（不新增 E 编号，保持 evidence_ids 与 _event_evidence 口径一致）
                fb, fb_len = _raw_fallback(s, problems, budget=800)
                if fb:
                    ev_text += "\n" + fb
                    ev_limit += fb_len + 100
            evidences.append(ev_text)
            ev_limits.append(ev_limit)
        elif problems:
            # v1.5.7（H1）：结构化原文解析失败 → 原文兜底摘录（原文即证据，预算 2400）
            fb, fb_len = _raw_fallback(s, problems)
            if fb:
                evidences.append(fb)
                ev_limits.append(fb_len + 100)
            else:
                evidences.append("[解析异常(无原文可兜底)] %s" % "；".join(problems)[:300])
                ev_limits.append(TRUNC_EVIDENCE)
        else:
            ev_limits.append(TRUNC_EVIDENCE)
            evidences.append("[载荷] %s" % body)
    for r in (related or [])[:3]:
        evidences.append("[关联] %s %s → %s (%s)" % (
            r.get("time", ""), r.get("ruleName", ""), r.get("destIp", ""),
            r.get("priority", "")))
        ev_limits.append(TRUNC_EVIDENCE)
    if not evidences:
        evidences.append("[载荷] %s" % json.dumps(
            {k: event.get(k) for k in ("time", "srcIp", "destIp", "ruleId", "ruleName")},
            ensure_ascii=False))
        ev_limits.append(TRUNC_EVIDENCE)
    for i, ev in enumerate(evidences, start=1):
        lines.append("E%d %s" % (i, _trunc(ev, ev_limits[i - 1])))
    lines.append("候选码：%s" % " / ".join(suggest_codes(event.get("ruleId", ""),
                                                        event.get("ruleName", ""))))
    return "\n".join(lines)


def _fewshot_v2_fields(f: dict, p: dict):
    """few-shot 样例的 V2 新字段：显式字段优先，否则按关键词推导（与主工程 STAGE_RULES 口径一致）"""
    kcs = p.get("kill_chain_stage") or f.get("kill_chain_stage")
    ex = p.get("exercise_suspected", f.get("exercise_suspected"))
    text = str(f.get("chain") or f.get("ruleName") or "").lower()
    if kcs not in ("侦察", "利用", "驻留", "C2", "影响", "观察"):
        if any(k in text for k in ("webshell", "木马", "后门", "落盘", "植入", "驻留")):
            kcs = "驻留"
        elif any(k in text for k in ("命令执行", "rce", "利用", "上传", "注入")):
            kcs = "利用"
        elif any(k in text for k in ("暴破", "暴力破解", "扫描", "探测")):
            kcs = "侦察"
        elif any(k in text for k in ("回连", "上线", "c2", "远控")):
            kcs = "C2"
        else:
            kcs = "观察"
    if not isinstance(ex, bool):
        ex = any(k in text for k in ("演练", "拨测", "curl", "localhost", "样本库"))
    return kcs, ex


def build_fewshots(rule_id: str, sub_type: str) -> str:
    """golden_set 动态样例：同 ruleId 优先、同子类型次之，取 2 条；不足跳过 few-shot 段。
    样例行含 V2 新字段 kill_chain_stage/exercise_suspected（GS-20261116 系列已覆盖）"""
    picked, seen = [], set()
    rows = db.query("SELECT id,source,payload FROM golden_set ORDER BY id DESC LIMIT 200")
    parsed = []
    for r in rows:
        try:
            p = json.loads(r["payload"] or "{}")
        except (TypeError, ValueError):
            continue
        parsed.append((r, p))
    for r, p in parsed:  # 同 ruleId 优先
        f = p.get("features") or p.get("input_features") or {}
        if f.get("ruleId") == rule_id and r["id"] not in seen:
            picked.append((r, p)); seen.add(r["id"])
        if len(picked) >= 2:
            break
    if len(picked) < 2:
        for r, p in parsed:  # 同子类型（ruleName/chain 关键词）
            f = p.get("features") or p.get("input_features") or {}
            if sub_type and sub_type in str(f.get("ruleName", "")) + str(f.get("chain", "")) \
                    and r["id"] not in seen:
                picked.append((r, p)); seen.add(r["id"])
            if len(picked) >= 2:
                break
    if not picked:
        return ""
    lines = ["【Few-shot 参考样例（历史人工判定）】"]
    vmap = {"confirmed": "threat", "escalate": "threat", "false_positive": "false_positive"}
    for r, p in picked:
        f = p.get("features") or p.get("input_features") or {}
        act = p.get("verdict") or (p.get("expect") or {}).get("action") or ""
        verdict = vmap.get(act, "uncertain")
        if verdict == "uncertain" and str(act).upper().startswith(("P0", "P1")):
            verdict = "threat"  # P0/P1 处置级样例按威胁判定展示
        kcs, ex = _fewshot_v2_fields(f, p)
        lines.append("样例(id=%s)：%s/%s 源%s→目%s ⇒ 判定=\"%s\" kill_chain_stage=\"%s\" "
                     "exercise_suspected=%s（%s）"
                     % (r["id"], f.get("ruleId", ""), f.get("ruleName", "") or f.get("chain", ""),
                        f.get("srcIp", f.get("srcs", "")), f.get("destIp", f.get("dst", "")),
                        verdict, kcs, ex, str(p.get("note") or p.get("basis") or "")[:60]))
    lines.append("【事件卡片】")
    return "\n".join(lines) + "\n"


# ---------- 版本化 ----------

def seed_v2():
    """v1.4：prompt_versions 插入 v2 行（幂等，不覆盖 v1/v1.1 历史行）。
    插入后 current_version()（ORDER BY id DESC）自动切到 v2"""
    if not db.query_one("SELECT 1 FROM prompt_versions WHERE version=?", (PROMPT_VERSION_V2,)):
        db.execute("INSERT INTO prompt_versions(version,template,created_at,note,regress_pass) "
                   "VALUES(?,?,?,?,0)",
                   (PROMPT_VERSION_V2, SYSTEM_PROMPT_V2, db.now_iso(),
                    "v1.4 实战方法论 V2（判定链/证据分级/横向加权/家族特征/演练识别）"))


def current_version() -> dict:
    """当前提示词：prompt_versions 最新行；空表则播种 v1.0"""
    row = db.query_one("SELECT * FROM prompt_versions ORDER BY id DESC LIMIT 1")
    if not row:
        db.execute("INSERT INTO prompt_versions(version,template,created_at,note,regress_pass) "
                   "VALUES(?,?,?,?,0)",
                   (PROMPT_VERSION, SYSTEM_PROMPT_V1, db.now_iso(), "三期初始版本（v1.3 原文）"))
        row = db.query_one("SELECT * FROM prompt_versions ORDER BY id DESC LIMIT 1")
    return dict(row)


def system_prompt() -> str:
    return current_version()["template"] or SYSTEM_PROMPT_V1


def current_version_no() -> str:
    return str(current_version()["version"])


def put_prompt(template: str, note: str = "", regress_pass: int = 0) -> int:
    """插入新版本行（不覆盖旧行）。整数大版本（如 v2）→ v2.1 递增 minor"""
    cur = current_version_no()
    m = re.match(r"^v(\d+)\.(\d+)$", cur)
    if m:
        major, minor = int(m.group(1)), int(m.group(2))
    else:
        m2 = re.match(r"^v(\d+)$", cur)
        major, minor = (int(m2.group(1)), 0) if m2 else (1, 0)
    new_ver = "v%d.%d" % (major, minor + 1)
    return db.execute("INSERT INTO prompt_versions(version,template,created_at,note,regress_pass) "
                      "VALUES(?,?,?,?,?)", (new_ver, template, db.now_iso(), note, regress_pass))
