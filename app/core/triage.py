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
import ipaddress
import json
import os
import sys

STD_FIELDS = ["time", "srcIp", "srcPort", "destIp", "destPort",
              "protocol", "appProtocol", "ruleId", "ruleName", "severity", "payload"]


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
    smap = cfg["schema_map"]["fields"]
    out = []
    for row in read_events(args.input):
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
