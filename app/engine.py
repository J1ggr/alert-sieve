# -*- coding: utf-8 -*-
"""确定性引擎封装：以子进程复用 core/triage.py（内核零改动）。

提供 normalize / l1 / score / regress 的子进程调用，以及
配置快照（config_hash / load_configs）。禁止在本模块内实现任何研判逻辑。
"""
import hashlib
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORE = os.path.join(ROOT, "app", "core", "triage.py")
CFG = os.path.join(ROOT, "data", "config")

CONFIG_FILES = ["schema_map", "rules", "weights", "whitelist"]


def _run(args):
    p = subprocess.run([sys.executable, CORE] + args, capture_output=True, text=True,
                       cwd=ROOT, encoding="utf-8", errors="replace")
    if p.returncode != 0:
        raise RuntimeError("engine failed: %s" % (p.stderr or p.stdout)[-800:])
    return p.stdout


def run_normalize(input_path, output_path, cfg_dir=CFG):
    return _run(["--config", cfg_dir, "normalize", "--input", input_path, "--output", output_path])


def run_l1(input_path, output_path, cfg_dir=CFG):
    return _run(["--config", cfg_dir, "l1", "--input", input_path, "--output", output_path])


def run_score(input_path, output_path, cfg_dir=CFG):
    return _run(["--config", cfg_dir, "score", "--input", input_path, "--output", output_path])


def run_regress(tmp_dir):
    os.makedirs(tmp_dir, exist_ok=True)
    out = _run(["--config", CFG, "regress", "--tmp", tmp_dir])
    ok = "REGRESS PASS" in out
    return {"ok": ok, "output": out.strip()[-600:]}


def read_ndjson(path):
    items = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                items.append(json.loads(line))
    return items


def load_configs(cfg_dir=CFG):
    cfg = {}
    for name in CONFIG_FILES:
        p = os.path.join(cfg_dir, name + ".json")
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                cfg[name] = json.load(f)
    return cfg


def config_hash(cfg_dir=CFG):
    """sha256 of data/config 4 个文件内容拼接（批次可重放口径）"""
    h = hashlib.sha256()
    for name in CONFIG_FILES:
        p = os.path.join(cfg_dir, name + ".json")
        if os.path.exists(p):
            with open(p, "rb") as f:
                h.update(f.read())
    return h.hexdigest()
