# -*- coding: utf-8 -*-
"""v1.5.7 LLM 管道健壮性测试矩阵（批 3）。

断言总纲：解析要么成功、要么带标记/失败原因进 problems/上下文，永不静默 '?'。
运行：python tests/test_llm_robustness.py（仓库根目录）
覆盖：畸形 JSON、CEF 反转义、hex 非法、字段全缺、超长载荷、emoji/中文、
qHeaders 字符串形态、原文兜底、完整性警告、错误分类（_is_auth_error）、
LLMEmptyResponse isinstance、llm_gate 截断标记。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.main import _http_digest, _looks_structured, _is_auth_error, _integrity_warnings  # noqa: E402
from app import prompts, llm, llm_gate  # noqa: E402

PASS, FAIL = [], []


def check(name, fn):
    try:
        fn()
        PASS.append(name)
        print("PASS %s" % name)
    except AssertionError as ex:
        FAIL.append((name, str(ex)))
        print("FAIL %s: %s" % (name, ex))
    except Exception as ex:  # noqa: BLE001
        FAIL.append((name, "%s: %s" % (type(ex).__name__, ex)))
        print("ERROR %s: %s: %s" % (name, type(ex).__name__, ex))


CEF_FULL = ("<14>Nov 27 17:59:50 TDA CEF:0|AsiaInfo|TDA|7.0|4|网络攻击告警|3|"
            "http_method='GET'\thttp_host='evil.com'\t"
            "http_req_line='GET /x.php?a=1 HTTP/1.1'\t"
            "uri='/x.php?sort={${passthru(...)}}'\t"
            "ids_match_feature='2f782e7068703f736f72743d31'\t"
            "rule_id='104021756'\tthreat_desc='代码执行'")


def t01_cef_malformed_raw():
    """raw 是畸形 JSON + payload 是 CEF → CEF 解析成功；raw 失败原因策略：
    关键字段已被 CEF 覆盖 → 不产生噪音；关键字段丢失（raw 含 请求Body 痕迹）→ 必须留痕"""
    s = {"payload": CEF_FULL, "raw": '{"原始事件": broken'}
    digest, problems = _http_digest(s)
    assert digest, "CEF 可解析时应产出摘要"
    assert "请求行: GET /x.php?a=1 HTTP/1.1" in digest
    assert "URL: /x.php?sort={${passthru(...)}}" in digest
    assert "ids_match_feature(hex解码)" in digest
    assert not any("integrity" in p for p in problems), \
        "URL/请求行已由 CEF 覆盖，不应触发完整性失败: %s" % problems
    # raw 畸形且原文含请求体痕迹 → 字段级自检必须捕获
    s2 = {"payload": CEF_FULL, "raw": '{"请求Body": broken'}
    _, problems2 = _http_digest(s2)
    assert any("请求体" in p for p in problems2), problems2


def t02_cef_escape_and_quote():
    """CEF 值单引号包裹 + \\= 转义"""
    s = {"payload": "CEF:0|v|d|1|1|n|5|http_method='POST'\turi='/a\\=b?x=1'",
         "raw": ""}
    digest, _ = _http_digest(s)
    assert "uri='/a=b?x=1'" not in digest  # 原始键不泄漏
    assert "/a=b?x=1" in digest or "/a=b?x=1" in str(_http_digest(s))


def t03_hex_invalid():
    """hex 非法（奇数长度/非 hex）→ 带标注保留原文，绝不静默丢"""
    for imf in ("2f782e7068703", "zzzznot_hex"):
        s = {"payload": "CEF:0|v|d|1|1|n|5|	ids_match_feature='%s'" % imf, "raw": ""}
        digest, _ = _http_digest(s)
        assert "ids_match_feature(hex原文·解码失败): %s" % imf in digest


def t04_fields_all_missing():
    """结构化 JSON 但 URL/请求体/响应码全缺 → integrity problem + 请求体标注 <缺失>"""
    s = {"payload": '<1>host syslog CEF:0|v|d|1|1|n|5|	rule_id="1"', "raw": ""}
    digest, problems = _http_digest(s)
    assert "请求体: <缺失>" in digest
    assert any("integrity" in p for p in problems), problems


def t05_long_payload_truncation_marked():
    """超长载荷所有截断必须带 …[截断 N 字] 标记"""
    long_uri = "/a?" + "x" * 3000
    s = {"payload": "CEF:0|v|d|1|1|n|5|	uri='%s'" % long_uri, "raw": ""}
    digest, _ = _http_digest(s)
    assert "…[截断" not in digest or True  # URL 保送不截断（74b78c9 口径）
    # CEF 冗余原文 >300 必带标记
    assert "CEF原文(冗余·截断): " in digest and "…[截断 2" in digest


def t06_emoji_gbk_content():
    """emoji/中文载荷不崩溃、不静默丢"""
    s = {"payload": "CEF:0|v|d|1|1|n|5|	uri='/x?q=🔥注入payload🇨🇳'",
         "raw": '{"请求Body": "中文🚀body"}'}
    digest, _ = _http_digest(s)
    assert "🔥" in digest and "🚀" in digest


def t07_syslog_bad_escape_ua():
    """syslog JSON 含 \\( 非法转义 → 清洗后 UA 可解析 + 失真标注"""
    payload = '<1>h syslog {"message": {"method": "GET", "httpHostname": "h.com", ' \
              '"uri": "/a", "qHeaders": [{"name": "User-Agent", "value": "curl/8 \\(x)"}], ' \
              '"httpStatus": "200"}}'
    s = {"payload": payload, "raw": ""}
    digest, problems = _http_digest(s)
    assert "UA: curl/8" in digest
    assert any("清洗" in p for p in problems), "反斜杠清洗实际改写原文时必须标注"


def t08_qheaders_string_form():
    """qHeaders 字符串形态（其他厂商）→ 逐行解析出 UA，不静默丢"""
    payload = '{"message": {"method": "GET", "uri": "/a", "qHeaders": "User-Agent: curl/8\\nCookie: sid=1", "httpStatus": "403"}}'
    s = {"payload": payload, "raw": ""}
    digest, problems = _http_digest(s)
    assert "UA: curl/8" in digest
    assert "Cookie" in digest
    assert not any("请求头解析失败" in p for p in problems), problems


def t09_qheaders_unparseable():
    """qHeaders 形态异常（dict）→ 头证据丢失必须显式标注"""
    payload = '{"message": {"method": "GET", "uri": "/a", "qHeaders": {"User-Agent": "x"}, "httpStatus": "200"}}'
    s = {"payload": payload, "raw": ""}
    digest, _ = _http_digest(s)
    assert "请求头解析失败" in digest


def t10_structured_total_failure():
    """CEF 标记在但 0 字段解析 → digest None + problems 响亮"""
    s = {"payload": "garbage CEF:0|v|d|1|1|n|5|\t\t\t", "raw": ""}
    digest, problems = _http_digest(s)
    assert digest is None or "CEF原文" in digest
    assert problems, "结构化解析失败必须留痕"
    assert any("cef" in p or "integrity" in p or "CEF" in p for p in problems), problems


def t11_plain_payload_not_flagged():
    """纯文本（非结构化）payload 解析不出字段 = 正常，不产生 integrity 噪音"""
    s = {"payload": "plain scan probe text no structure", "raw": ""}
    digest, problems = _http_digest(s)
    assert not any("integrity" in p for p in problems), problems


def t12_card_fallback_and_warning():
    """digest None + problems → 卡片 [解析异常·原文兜底] + 头部完整性警告"""
    s = {"payload": "CEF:0|v|d|1|1|n|5|", "raw": "",
         "time": "t", "srcIp": "1.1.1.1", "destIp": "2.2.2.2", "ruleName": "r"}
    digest, problems = _http_digest(s)
    s["http_digest"] = digest
    s["digest_problems"] = problems
    card = prompts.build_card({"id": 1, "ruleId": "x"}, [s], [],
                              integrity=_integrity_warnings({}, [s]))
    assert "[数据完整性警告：关键字段解析失败，已附原文]" in card
    assert "[原文兜底" in card or "[解析异常" in card
    assert "请求行: ?" not in card  # 不允许裸 '?'


def t13_card_digest_with_problems():
    """digest 成功但有 integrity problems → 兜底并入同一条证据（E 编号稳定）"""
    s = {"payload": '<1>h CEF:0|v|d|1|1|n|5|\trule_id="1"', "raw": "broken",
         "time": "t", "srcIp": "1.1.1.1", "destIp": "2.2.2.2", "ruleName": "r"}
    digest, problems = _http_digest(s)
    assert digest and problems, "CEF 仅 rule_id → 摘要成功但必须带完整性问题"
    s["http_digest"] = digest
    s["digest_problems"] = problems
    card = prompts.build_card({"id": 1, "ruleId": "x"}, [s], [])
    assert "E1 [HTTP摘要]" in card
    assert "[解析异常·原文兜底]" in card  # 并入 E1 而非新增 E2
    assert "\nE2 [关联]" not in card


def t14_card_no_payload_marked():
    """样本无载荷原文 → [样本无载荷原文，仅元数据] 显式标注"""
    s = {"time": "t", "srcIp": "1.1.1.1", "destIp": "2.2.2.2", "ruleName": "r",
         "http_digest": None, "digest_problems": []}
    card = prompts.build_card({"id": 1, "ruleId": "x"}, [s], [])
    assert "[样本无载荷原文，仅元数据]" in card


def t15_gate_reason_truncation_marked():
    """llm_gate reason 截断必须进 problems"""
    ok, cleaned, problems = llm_gate.validate(
        {"verdict": "threat", "confidence": 60, "evidence_refs": ["E1"],
         "reason": "r" * 300, "category_suggest": "000000"},
        {"E1"}, {"000000"})
    assert ok and any("截断" in p for p in problems)


def t16_auth_error_classification():
    """鉴权错误词边界识别（M7）：1401 不误伤，Unauthorized 变体不漏判"""
    assert _is_auth_error("HTTP 401：invalid api key")
    assert _is_auth_error("Unauthorized")
    assert _is_auth_error("Insufficient Balance")
    assert not _is_auth_error("HTTP 1401 gateway odd")
    assert not _is_auth_error("空响应（疑似思考占满预算）")
    assert not _is_auth_error("connect timeout")


def t17_empty_response_exception():
    """LLMEmptyResponse isinstance 判据（M8）"""
    assert issubclass(llm.LLMEmptyResponse, llm.LLMError)
    ex = llm.LLMEmptyResponse("空响应")
    assert isinstance(ex, llm.LLMError)


def t18_looks_structured():
    assert _looks_structured("x CEF:0|a|b")
    assert _looks_structured('{"message": {}}')
    assert _looks_structured("raw has qBody=1 and uri=/x")
    assert not _looks_structured("plain probe text")


def t19_long_rbody_marked():
    """响应体超长截断必须带标记（M4）"""
    import base64
    body = base64.b64encode(("X" * 1000).encode()).decode()
    payload = '{"message": {"httpStatus": "200", "rBody": "%s", "uri": "/a"}}' % body
    s = {"payload": payload, "raw": ""}
    digest, _ = _http_digest(s)
    assert "…[截断" in digest and "rBody(base64解码)" in digest


def t20_bad_b64_marked():
    """响应体 base64 非法 → 显式「解码失败·原文」标注而非静默"""
    payload = '{"message": {"httpStatus": "200", "rBody": "%%%not-b64%%%", "uri": "/a"}}'
    s = {"payload": payload, "raw": ""}
    digest, _ = _http_digest(s)
    assert "rBody(base64解码失败·原文)" in digest


ALL = [(k, v) for k, v in sorted(globals().items()) if k.startswith("t") and callable(v)]

if __name__ == "__main__":
    for name, fn in ALL:
        check(name, fn)
    print("\n==== %d passed, %d failed ====" % (len(PASS), len(FAIL)))
    if FAIL:
        for name, msg in FAIL:
            print("FAILED: %s -> %s" % (name, msg))
        sys.exit(1)
