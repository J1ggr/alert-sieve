# -*- coding: utf-8 -*-
"""山西移动 IDC 导出格式（25 列 GBK）适配层回归测试。

覆盖：格式探测签名 / 编码自适应 / 时间规范化 / 威胁等级值字典 / IP端口清洗 /
规则ID并入ruleName / 纯逗号空行过滤 / 载荷与证据字段进 _srcLine / 评分出现非 P2。
运行：python tests/test_idc_profile.py（仓库根目录）
fixture：work/adapt_idc/fixture_idc_200.csv（生产批次 8 前 200 条有效行 + 3 条注入空行）
"""
import argparse
import csv
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core import triage  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "work", "adapt_idc", "fixture_idc_200.csv")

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


def t01_detect_header():
    """签名探测：IDC/TDA/不识别三分，绝不静默猜"""
    assert triage.detect_header(["生成时间", "结束时间", "威胁等级", "源IP"]) == "idc"
    assert triage.detect_header(["来源IP", "目的IP", "原始事件", "起始时间"]) == "tda"
    assert triage.detect_header(["col_a", "col_b"]) is None


def t02_peek_header_gbk():
    """编码自适应：GBK 字节流表头可解析"""
    data = "生成时间,威胁等级,源IP\r\n".encode("gbk")
    assert triage.peek_header_bytes(data) == ["生成时间", "威胁等级", "源IP"]


def t03_detect_profile_file():
    """整文件探测：fixture 必须识别为 idc"""
    assert triage.detect_profile(FIXTURE) == "idc"


def t04_time_normalize():
    """斜杠时间补秒规范化：2026/7/31 18:59 → 2026-07-31 18:59:00；兼容横杠带秒"""
    assert triage._idc_norm_time("2026/7/31 18:59") == "2026-07-31 18:59:00"
    assert triage._idc_norm_time("2026/12/31 23:08:31") == "2026-12-31 23:08:31"
    assert triage._idc_norm_time("2026-11-27 00:18:47") == "2026-11-27 00:18:47"
    assert triage._idc_norm_time("垃圾") == ""
    ev, flags = triage.convert_idc_row({"生成时间": "bad", "威胁等级": "较大"})
    assert ev["time"] == "" and "time_parse_failed" in flags


def t05_severity_map():
    """威胁等级值字典：重大1/较大2/一般2/轻微3；未命中 → 默认2+标记，绝不透传"""
    assert triage.IDC_SEV_MAP == {"重大": "1", "较大": "2", "一般": "2", "轻微": "3"}
    ev, _ = triage.convert_idc_row({"生成时间": "2026/7/31 18:59", "威胁等级": "重大"})
    assert ev["severity"] == "1"
    ev, flags = triage.convert_idc_row({"生成时间": "2026/7/31 18:59", "威胁等级": "超危"})
    assert ev["severity"] == "2" and any(f.startswith("severity_unmapped") for f in flags)
    ev, flags = triage.convert_idc_row({"生成时间": "2026/7/31 18:59", "威胁等级": ""})
    assert ev["severity"] == "2" and "severity_unmapped:空值" in flags


def t06_ip_port_clean():
    """IP 剥括号标注与地域后缀；端口剥前导引号"""
    assert triage._idc_clean_ip("10.188.85.9(未知_viz)") == "10.188.85.9"
    assert triage._idc_clean_ip("36.136.121.60(高新IDC(腾讯)_fck)") == "36.136.121.60"
    assert triage._idc_clean_ip("240e:0424:d980:0fca:8002:1fff:fe58:82f6 China") == \
        "240e:0424:d980:0fca:8002:1fff:fe58:82f6"
    assert triage._idc_clean_ip("UTS:10.188.210.113(10.188.210.113)") == "UTS:10.188.210.113"
    assert triage._idc_clean_port("'15357") == "15357"
    assert triage._idc_clean_port("") == ""


def t07_rule_id_into_name():
    """规则ID 并入 ruleName 尾部；事件类型→ruleId"""
    ev, _ = triage.convert_idc_row({"生成时间": "2026/7/31 18:59", "威胁等级": "较大",
                                    "事件名称": "Apache Dubbo远程执行漏洞(CVE-2020-1948)",
                                    "事件类型": "web漏洞攻击", "规则ID": "23240"})
    assert ev["ruleName"] == "Apache Dubbo远程执行漏洞(CVE-2020-1948) [ID:23240]"
    assert ev["ruleId"] == "web漏洞攻击"


def t08_hitcount():
    """发生次数→hitCount；非法值默认 1 + 标记"""
    ev, _ = triage.convert_idc_row({"发生次数": "17"})
    assert ev["hitCount"] == 17
    ev, flags = triage.convert_idc_row({"发生次数": "abc"})
    assert ev["hitCount"] == 1 and "hitcount_invalid" in flags


def t09_payload_evidence_in_srcline():
    """载荷→payload；请求体兜底（18列变体）；证据列原文进 _srcLine"""
    row = {"载荷": "OPTIONS sip:nm SIP/2.0", "请求体": "POST /x HTTP/1.1",
           "响应码": "200", "攻击结果": "企图", "设备来源": "UTS:10.188.210.113(x)",
           "置信度": "中", "响应体": "OK", "设备动作": "允许"}
    ev, _ = triage.convert_idc_row(row)
    assert ev["payload"] == "OPTIONS sip:nm SIP/2.0"
    src = json.loads(ev["_srcLine"])
    for k in triage.IDC_EVIDENCE_COLS:
        assert k in src, "证据列 %s 丢失" % k
    assert src["请求体"] == "POST /x HTTP/1.1" and src["响应码"] == "200"
    ev2, _ = triage.convert_idc_row({"载荷": "", "请求体": "GET / HTTP/1.1"})
    assert ev2["payload"] == "GET / HTTP/1.1"


def _run_normalize(src, tmp):
    out = os.path.join(tmp, "normalized.ndjson")
    cfg = {"schema_map": {"fields": {}}}
    n = triage.cmd_normalize(argparse.Namespace(input=src, output=out), cfg)
    with open(out, encoding="utf-8") as f:
        return n, [json.loads(l) for l in f if l.strip()]


def t10_normalize_empty_row_filter():
    """空行过滤：203 物理行（含 3 注入空行）→ 200 有效行；n_raw 口径=有效行数"""
    tmp = tempfile.mkdtemp()
    try:
        n, evs = _run_normalize(FIXTURE, tmp)
        assert n == 200, "有效行应为 200，实得 %d" % n
        assert len(evs) == 200
        assert all(e["time"] for e in evs), "存在 time 为空的记录"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def t11_normalize_fixture_fields():
    """fixture 全量断言：severity 映射分布 / IP端口清洗 / ruleName 带ID / 证据进 _srcLine"""
    tmp = tempfile.mkdtemp()
    try:
        _, evs = _run_normalize(FIXTURE, tmp)
        dist = {}
        for e in evs:
            dist[e["severity"]] = dist.get(e["severity"], 0) + 1
        # fixture 实测分布：一般146/较大34/轻微20 → 2:180, 3:20
        assert dist == {"2": 180, "3": 20}, "severity 分布异常: %s" % dist
        assert all(e["srcPort"].startswith("'") is False for e in evs)
        assert all("(" not in e["srcIp"] and " " not in e["srcIp"] for e in evs), \
            "srcIp 未清洗干净"
        assert all(e["ruleName"] for e in evs), "ruleName 存在空值"
        for e in evs:  # 不变量：源行有规则ID ⇔ ruleName 带 [ID:...]
            rid = json.loads(e["_srcLine"]).get("规则ID", "")
            assert bool(rid.strip()) == ("[ID:" in e["ruleName"]), \
                "规则ID 并入 ruleName 不一致: %s" % e["ruleName"]
        has_payload = sum(1 for e in evs if e["payload"])
        assert has_payload > 100, "payload 覆盖率过低: %d" % has_payload
        src = json.loads(evs[0]["_srcLine"])
        assert "请求体" in src or "载荷" in src
        assert src.get("威胁等级") in ("一般", "较大", "轻微", "重大")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def t12_score_produces_p0p1():
    """IDC severity(1/2/3) 进评分引擎：重大+core 可达 P1/P0，不再全 P2"""
    tmp = tempfile.mkdtemp()
    try:
        cfg_dir = os.path.join(tmp, "cfg")
        os.makedirs(cfg_dir)
        shutil.copyfile(os.path.join(ROOT, "data", "config", "weights.json"),
                        os.path.join(cfg_dir, "weights.json"))
        rows = [
            {"time": "2026-07-31 18:59:00", "srcIp": "1.2.3.4", "srcPort": "1",
             "destIp": "10.0.0.1", "destPort": "80", "protocol": "tcp", "appProtocol": "",
             "ruleId": "web漏洞攻击", "ruleName": "x [ID:1]", "severity": "1",
             "assetClass": "core", "payload": "", "hitCount": 30, "action": "keep"},
            {"time": "2026-07-31 18:59:00", "srcIp": "1.2.3.5", "srcPort": "1",
             "destIp": "10.0.0.2", "destPort": "80", "protocol": "tcp", "appProtocol": "",
             "ruleId": "web漏洞攻击", "ruleName": "y [ID:2]", "severity": "2",
             "assetClass": "core", "payload": "", "hitCount": 30, "action": "keep"},
        ]
        inp = os.path.join(tmp, "in.ndjson")
        with open(inp, "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        out = os.path.join(tmp, "scored.ndjson")
        weights = json.load(open(os.path.join(cfg_dir, "weights.json"), encoding="utf-8"))
        triage.cmd_score(argparse.Namespace(input=inp, output=out), {"weights": weights})
        scored = [json.loads(l) for l in open(out, encoding="utf-8") if l.strip()]
        prios = {r["ruleName"]: r["priority"] for r in scored}
        assert prios["x [ID:1]"] in ("P0", "P1"), "severity=1 未进高优先级: %s" % prios
        assert prios["y [ID:2]"] in ("P0", "P1"), "severity=2 未进高优先级: %s" % prios
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def t13_tda_path_unregressed():
    """既有 TDA 路径不回归：schema_map 归一化仍透传原词（词表映射），空行同样过滤"""
    tmp = tempfile.mkdtemp()
    try:
        src = os.path.join(tmp, "tda.csv")
        with open(src, "w", encoding="gbk") as f:
            f.write("起始时间,来源IP,目的IP,告警子类型,事件名称,,\r\n")
            f.write("2026-11-28 19:00:00,10.234.245.207,10.221.176.56,文件上传,发现文件上传利用,,\r\n")
            f.write(",,,,,,,,\r\n")  # 纯逗号空行
        smap = {"schema_map": {"fields": {
            "time": {"source": "起始时间"},
            "srcIp": {"source": "来源IP"},
            "destIp": {"source": "目的IP"},
            "ruleId": {"source": "告警子类型"},
            "ruleName": {"source": "事件名称"},
            "severity": {"source": "告警子类型",
                         "map": {"文件上传": "1", "暴力破解": "2"}, "default": "3"},
        }}}
        out = os.path.join(tmp, "normalized.ndjson")
        n = triage.cmd_normalize(argparse.Namespace(input=src, output=out), smap)
        evs = [json.loads(l) for l in open(out, encoding="utf-8") if l.strip()]
        assert n == 1 and len(evs) == 1, "空行应被过滤"
        assert evs[0]["severity"] == "1"
        assert evs[0]["srcIp"] == "10.234.245.207"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def t14_cfg_drift_guard():
    """配置漂移防线：_read_csv_dicts 支持引号内换行（载荷多行 SIP 不裂行）"""
    tmp = tempfile.mkdtemp()
    try:
        src = os.path.join(tmp, "multi.csv")
        with open(src, "wb") as f:
            f.write("生成时间,威胁等级,载荷\r\n".encode("gbk"))
            f.write("2026/7/31 18:59,较大,\"OPTIONS sip:nm SIP/2.0\r\nVia: SIP/2.0/UDP 1.2.3.4\"\r\n".encode("gbk"))
        _, rows = triage._read_csv_dicts(src)
        assert len(rows) == 1, "引号内换行被裂行: %d" % len(rows)
        assert "Via: SIP/2.0/UDP" in rows[0]["载荷"]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    import re
    fns = [(n, f) for n, f in sorted(globals().items())
           if re.match(r"^t\d+_", n) and callable(f)]
    for name, fn in fns:
        check(name, fn)
    print("\n%d passed, %d failed" % (len(PASS), len(FAIL)))
    if FAIL:
        for n, msg in FAIL:
            print("  FAILED:", n, "-", msg[:200])
        sys.exit(1)
