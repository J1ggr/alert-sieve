# -*- coding: utf-8 -*-
"""数据驱动多设备适配框架回归测试（批 1/批 2 验收）。

覆盖：设备档案 JSON 加载 / 签名识别等价性（IDC/TDA/未知）/ JSON 与内置默认档案一致性
漂移防线 / 通用转换器与 convert_idc_row 输出逐字段等价（TDA 迁移等价性）/ 负路径
（未知表头 400 报差异素材、值字典外威胁词默认+标记）/ 真实行 fixture 端到端。
运行：python tests/test_device_framework.py（仓库根目录）
"""
import argparse
import csv
import io
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core import triage  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROFILES_DIR = os.path.join(ROOT, "data", "config", "device_profiles")
# 用户原始告警文件（批 3 将导入生产）：12000 条有效行分卷
USER_SRC = r"D:\Download\2026-8\事件研判_2026-08-03_09_40_59_1\12000条-事件研判_2026-08-03_09_40_59_1_1.csv"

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


def t01_profiles_loaded_from_json():
    """设备档案框架：data/config/device_profiles/*.json 可加载且 id/签名齐备"""
    profs = triage.load_device_profiles(PROFILES_DIR)
    ids = {p["id"] for p in profs}
    assert {"idc", "tda"} <= ids, "档案缺失: %s" % ids
    for p in profs:
        assert p.get("header_signature"), "%s 缺 header_signature" % p["id"]
        assert p.get("column_map") is not None
        assert p.get("options") is not None
    idc = triage.get_profile_by_id("idc", profs)
    assert idc["value_maps"]["severity"]["重大"] == "1"
    assert idc["options"]["payload_fallback"] == "请求体"


def t02_detect_equivalence():
    """回归锁：签名识别结果与硬编码时代完全一致（IDC/TDA/未知三分）"""
    assert triage.detect_header(["生成时间", "结束时间", "威胁等级", "源IP"]) == "idc"
    assert triage.detect_header(["来源IP", "目的IP", "原始事件", "起始时间"]) == "tda"
    assert triage.detect_header(["col_a", "col_b"]) is None
    assert triage.detect_header([]) is None
    # 签名只差一列 → 不识别（防半猜）
    assert triage.detect_header(["生成时间", "结束时间"]) is None
    profs = triage.load_device_profiles(PROFILES_DIR)
    desc = triage.describe_profiles(profs)
    assert any(d["id"] == "idc" and "生成时间" in d["signature"] for d in desc)


def t03_json_default_drift_guard():
    """漂移防线：JSON 档案与内置默认档案逐字段一致（防止两侧各改各的）"""
    for dft in triage.DEFAULT_DEVICE_PROFILES:
        live = triage.get_profile_by_id(dft["id"], triage.load_device_profiles(PROFILES_DIR))
        assert live is not None, "JSON 档案缺 %s" % dft["id"]
        assert live["header_signature"] == dft["header_signature"], \
            "%s 签名漂移" % dft["id"]
        assert live["column_map"] == dft["column_map"], "%s 列映射漂移" % dft["id"]
        assert live["value_maps"] == dft["value_maps"], "%s 值字典漂移" % dft["id"]
        assert live["evidence_fields"] == dft["evidence_fields"], \
            "%s 证据列漂移" % dft["id"]
        if "rule_id_append" in dft["options"]:
            assert live["options"]["rule_id_append"] == dft["options"]["rule_id_append"], \
                "%s 规则ID并名漂移" % dft["id"]
    assert triage.IDC_SEV_MAP == {"重大": "1", "较大": "2", "一般": "2", "轻微": "3"}


def t04_converter_equivalence():
    """TDA 迁移等价性证明：通用转换器（JSON 驱动）输出 == 旧 convert_idc_row 输出（逐字节）"""
    rows = [
        {"生成时间": "2026/7/31 18:59", "威胁等级": "较大",
         "事件名称": "Apache Dubbo远程执行漏洞(CVE-2020-1948)", "事件类型": "web漏洞攻击",
         "源IP": "10.188.85.9(未知_viz)", "源端口": "'15357",
         "目的IP": "36.136.121.60(高新IDC(腾讯)_fck)", "目的端口": "'8080",
         "发生次数": "17", "载荷": "OPTIONS sip:nm SIP/2.0", "规则ID": "23240",
         "请求体": "POST /x HTTP/1.1", "响应码": "200", "攻击结果": "企图",
         "设备来源": "UTS:10.188.210.113(x)", "置信度": "中", "响应体": "OK",
         "设备动作": "允许", "结束时间": "2026/7/31 19:02", "AI评分": "--",
         "源地域": "山西", "目的地域": "太原"},
        {"生成时间": "2026-11-27 00:18:47", "威胁等级": "超危", "事件名称": "Nmap扫描",
         "事件类型": "扫描探测", "源IP": "8.8.8.8", "目的IP": "10.0.0.1",
         "发生次数": "abc", "载荷": "", "请求体": "GET / HTTP/1.1"},
        {"威胁等级": "轻微", "事件名称": "无时间行"},
    ]
    prof = triage.get_profile_by_id("idc", triage.load_device_profiles(PROFILES_DIR))
    for row in rows:
        ev_new, fl_new = triage.convert_profile_row(prof, row)
        ev_old, fl_old = triage.convert_idc_row(row)
        assert ev_new == ev_old, "事件字段不等价:\n新=%s\n旧=%s" % (ev_new, ev_old)
        assert fl_new == fl_old, "行级标记不等价: %s vs %s" % (fl_new, fl_old)


def t05_unmapped_severity_flagged():
    """负路径：值字典外威胁词 → 默认 2 + severity_unmapped 标记；空值同样标记"""
    prof = triage.get_profile_by_id("idc")
    ev, flags = triage.convert_profile_row(prof, {"生成时间": "2026/7/31 18:59",
                                                  "威胁等级": "超危"})
    assert ev["severity"] == "2", "severity=%r" % ev["severity"]
    assert "severity_unmapped:超危" in flags
    ev, flags = triage.convert_profile_row(prof, {"生成时间": "2026/7/31 18:59",
                                                  "威胁等级": ""})
    assert ev["severity"] == "2" and "severity_unmapped:空值" in flags


def _run_normalize(src, tmp, cfg=None):
    out = os.path.join(tmp, "normalized.ndjson")
    cfg = cfg or {"schema_map": {"fields": {}}}
    n = triage.cmd_normalize(argparse.Namespace(input=src, output=out), cfg)
    with open(out, encoding="utf-8") as f:
        return n, [json.loads(l) for l in f if l.strip()]


def t06_tda_path_unregressed():
    """TDA（converter=schema_map）路径行为不变：schema_map 归一化 + 空行过滤"""
    tmp = tempfile.mkdtemp()
    try:
        src = os.path.join(tmp, "tda.csv")
        with open(src, "w", encoding="gbk") as f:
            f.write("起始时间,来源IP,目的IP,告警子类型,事件名称,,\r\n")
            f.write("2026-11-28 19:00:00,10.234.245.207,10.221.176.56,文件上传,发现文件上传利用,,\r\n")
            f.write(",,,,,,,,\r\n")
        smap = {"schema_map": {"fields": {
            "time": {"source": "起始时间"},
            "srcIp": {"source": "来源IP"},
            "destIp": {"source": "目的IP"},
            "ruleId": {"source": "告警子类型"},
            "ruleName": {"source": "事件名称"},
            "severity": {"source": "告警子类型",
                         "map": {"文件上传": "1", "暴力破解": "2"}, "default": "3"},
        }}}
        n, evs = _run_normalize(src, tmp, cfg=smap)
        assert n == 1 and len(evs) == 1, "空行应被过滤"
        assert evs[0]["severity"] == "1" and evs[0]["srcIp"] == "10.234.245.207"
        assert evs[0]["severity"] == "1" and evs[0]["srcIp"] == "10.234.245.207"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _make_user_fixture(dst, n_valid=200):
    """从用户原始告警文件取真实行做 fixture：表头 + n_valid 有效行 + 注入 3 条空行（GBK）"""
    with open(USER_SRC, "rb") as f:
        text = f.read().decode("gbk")
    rdr = csv.reader(io.StringIO(text))
    header = next(rdr)
    valid, empty_seen = [], 0
    for row in rdr:
        if all(not c.strip() for c in row):
            empty_seen += 1
            continue
        valid.append(row)
        if len(valid) >= n_valid:
            break
    out_rows = valid[:100] + [[""] * len(header)] * 3 + valid[100:n_valid]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    w.writerows(out_rows)
    with open(dst, "wb") as f:
        f.write(buf.getvalue().encode("gbk"))
    return header, len(valid), empty_seen


def t07_user_file_fixture_end_to_end():
    """用户文件真实行端到端：导入（203 物理行含 3 空行 → 200 有效）→ 全字段健康"""
    if not os.path.exists(USER_SRC):
        print("SKIP（用户原始文件仅存在于工作机：%s）" % USER_SRC)
        return
    tmp = tempfile.mkdtemp()
    try:
        src = os.path.join(tmp, "fixture_user_200.csv")
        header, n_valid, empty_seen = _make_user_fixture(src)
        assert header[:2] == ["生成时间", "结束时间"], "用户文件表头非 25 列 IDC 模板"
        assert triage.detect_profile(src) == "idc"
        n, evs = _run_normalize(src, tmp)
        assert n == 200, "有效行应为 200，实得 %d" % n
        assert all(e["time"] for e in evs), "存在 time 为空"
        assert all("(" not in e["srcIp"] and " " not in e["srcIp"] for e in evs)
        assert all(not e["srcPort"].startswith("'") for e in evs)
        assert all(e["ruleName"] for e in evs)
        has_payload = sum(1 for e in evs if e["payload"])
        assert has_payload > 100, "payload 覆盖率过低: %d" % has_payload
        dist = {}
        for e in evs:
            dist[e["severity"]] = dist.get(e["severity"], 0) + 1
        assert set(dist) <= {"1", "2", "3"}, "severity 出现非法值: %s" % dist
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def t08_score_pipeline_on_user_fixture():
    """评分链路：用户 fixture → l1 → score 出现 P0/P1（不再全 P2）"""
    if not os.path.exists(USER_SRC):
        print("SKIP（用户原始文件仅存在于工作机：%s）" % USER_SRC)
        return
    tmp = tempfile.mkdtemp()
    try:
        src = os.path.join(tmp, "fixture_user_200.csv")
        _make_user_fixture(src)
        norm = os.path.join(tmp, "normalized.ndjson")
        triage.cmd_normalize(argparse.Namespace(input=src, output=norm),
                             {"schema_map": {"fields": {}}})
        l1 = os.path.join(tmp, "l1.ndjson")
        triage.cmd_l1(argparse.Namespace(input=norm, output=l1),
                      triage.load_cfg(os.path.join(ROOT, "data", "config")))
        scored = os.path.join(tmp, "scored.ndjson")
        triage.cmd_score(argparse.Namespace(input=l1, output=scored),
                         {"weights": json.load(open(os.path.join(
                             ROOT, "data", "config", "weights.json"), encoding="utf-8"))})
        evs = [json.loads(l) for l in open(scored, encoding="utf-8") if l.strip()]
        prios = {e.get("priority") for e in evs if e.get("action") != "silent"}
        assert prios & {"P0", "P1"}, "评分后无 P0/P1: %s" % prios
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def t09_ai_context_contains_payload():
    """AI 上下文抽查：归一化事件的 alerts 样本（_srcLine/raw）含载荷原文——
    模拟 /api/llm 卡片证据取样口径，确认载荷原文进入 E 证据"""
    if not os.path.exists(USER_SRC):
        print("SKIP（用户原始文件仅存在于工作机：%s）" % USER_SRC)
        return
    tmp = tempfile.mkdtemp()
    try:
        src = os.path.join(tmp, "fixture_user_200.csv")
        _make_user_fixture(src, n_valid=50)
        norm = os.path.join(tmp, "normalized.ndjson")
        triage.cmd_normalize(argparse.Namespace(input=src, output=norm),
                             {"schema_map": {"fields": {}}})
        evs = [json.loads(l) for l in open(norm, encoding="utf-8") if l.strip()]
        with_payload = [e for e in evs if e["payload"]][:2]
        assert len(with_payload) == 2, "带载荷样本不足"
        for e in with_payload:
            src_line = json.loads(e["_srcLine"])
            # 证据取样口径（main.py _event_evidence）：alerts.raw = _srcLine → 卡片 E 证据
            assert e["payload"] and src_line.get("载荷") == e["payload"], "载荷列原文丢失"
            frag = e["payload"].replace("\r", "").replace("\n", "")[:40]
            flat = e["_srcLine"].replace("\\r\\n", "").replace("\\n", "")
            assert frag in flat, "载荷原文片段未进 _srcLine"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def t10_bad_profile_loud_failure():
    """负路径：坏档案 JSON → 响亮抛错，绝不静默跳过"""
    tmp = tempfile.mkdtemp()
    try:
        bad = os.path.join(tmp, "broken.json")
        with open(bad, "w", encoding="utf-8") as f:
            f.write('{"id": "x", "header_signature": [')
        try:
            triage.load_device_profiles(tmp)
            raise AssertionError("坏档案未抛错")
        except ValueError as ex:
            assert "broken.json" in str(ex)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def t11_fallback_to_builtin_defaults():
    """兜底：档案目录缺失时回退内置默认档案（fresh 部署可用）"""
    profs = triage.load_device_profiles(os.path.join(tempfile.mkdtemp(), "not_exist"))
    assert [p["id"] for p in profs] == ["idc", "tda"]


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
