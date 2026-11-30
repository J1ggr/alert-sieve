# -*- coding: utf-8 -*-
"""SQLite 持久层：WAL + schema_version 顺序迁移。

表结构以 docs/一期实现契约.md 为准，字段名不得擅改。
迁移规则：MIGRATIONS 按 version 顺序执行；检测到旧骨架库（batches 无 config_hash 列）
时整体重建（一期开发库，无生产数据）。
"""
import datetime
import json
import os
import sqlite3

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(ROOT, "data", "triage.db")

SCHEMA_VERSION = 5

# 二期 v2 迁移在 _migrate_v2() 中执行（ALTER TABLE 需按列存在性判断，保证幂等）
MIGRATIONS = {
    1: """
CREATE TABLE IF NOT EXISTS batches(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT DEFAULT '', created_at TEXT,
  status TEXT DEFAULT 'running',
  n_raw INTEGER DEFAULT 0, n_events INTEGER DEFAULT 0,
  p0 INTEGER DEFAULT 0, p1 INTEGER DEFAULT 0,
  files_json TEXT DEFAULT '[]',
  config_json TEXT DEFAULT '', config_hash TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS jobs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT DEFAULT '', status TEXT DEFAULT 'pending',
  progress REAL DEFAULT 0, message TEXT DEFAULT '', created_at TEXT);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  batch_id INTEGER, file TEXT DEFAULT '', line_no INTEGER DEFAULT 0,
  time TEXT DEFAULT '', srcIp TEXT DEFAULT '', srcPort TEXT DEFAULT '',
  destIp TEXT DEFAULT '', destPort TEXT DEFAULT '',
  ruleId TEXT DEFAULT '', ruleName TEXT DEFAULT '', severity TEXT DEFAULT '',
  appProtocol TEXT DEFAULT '', payload TEXT DEFAULT '',
  fingerprint TEXT DEFAULT '', raw TEXT DEFAULT '');
CREATE UNIQUE INDEX IF NOT EXISTS uq_alert_fp ON alerts(batch_id, fingerprint);
CREATE INDEX IF NOT EXISTS idx_alert_batch_time ON alerts(batch_id, time);
CREATE INDEX IF NOT EXISTS idx_alert_batch_rule ON alerts(batch_id, ruleId);
CREATE INDEX IF NOT EXISTS idx_alert_batch_sev ON alerts(batch_id, severity);
CREATE INDEX IF NOT EXISTS idx_alert_batch_src ON alerts(batch_id, srcIp);
CREATE INDEX IF NOT EXISTS idx_alert_batch_dst ON alerts(batch_id, destIp);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  batch_id INTEGER, time TEXT DEFAULT '',
  srcIp TEXT DEFAULT '', srcPort TEXT DEFAULT '',
  destIp TEXT DEFAULT '', destPort TEXT DEFAULT '',
  ruleId TEXT DEFAULT '', ruleName TEXT DEFAULT '', severity TEXT DEFAULT '',
  score REAL DEFAULT 0, priority TEXT DEFAULT '', action TEXT DEFAULT 'keep',
  hitCount INTEGER DEFAULT 1, assetClass TEXT DEFAULT 'edge',
  score_explain TEXT DEFAULT '', raw TEXT DEFAULT '',
  verdict TEXT DEFAULT '', verdict_note TEXT DEFAULT '', verdict_at TEXT DEFAULT '',
  related_json TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_ev_batch_prio ON events(batch_id, priority, score);
CREATE INDEX IF NOT EXISTS idx_ev_batch_src ON events(batch_id, srcIp);
CREATE INDEX IF NOT EXISTS idx_ev_batch_verdict ON events(batch_id, verdict);
CREATE TABLE IF NOT EXISTS assets(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT, value TEXT, name TEXT DEFAULT '', level TEXT DEFAULT '',
  owner TEXT DEFAULT '', roles_json TEXT DEFAULT '["asset"]',
  assetClass TEXT DEFAULT 'important', expires_at TEXT DEFAULT '',
  reason TEXT DEFAULT '', created_at TEXT);
CREATE TABLE IF NOT EXISTS configs(key TEXT PRIMARY KEY, value TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS golden_set(
  id INTEGER PRIMARY KEY AUTOINCREMENT, added TEXT, source TEXT, payload TEXT);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, action TEXT, target TEXT, detail TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS metrics(
  id INTEGER PRIMARY KEY AUTOINCREMENT, batch_id INTEGER, ts TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE,
  password_hash TEXT, role TEXT DEFAULT 'analyst', enabled INTEGER DEFAULT 1);
""",
}

ALL_TABLES = ["batches", "jobs", "alerts", "events", "assets", "configs",
              "golden_set", "audit_log", "metrics", "users", "schema_version"]


def now_iso():
    return datetime.datetime.now().isoformat(timespec="seconds")


def connect():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def _migrate_v2(conn):
    """二期迁移：模板库 + 工单流列 + 工作流日志 + 索引（幂等，数据无损）"""
    cur = conn.cursor()
    cur.executescript("""
CREATE TABLE IF NOT EXISTS schema_templates(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT UNIQUE, platform TEXT, grain TEXT DEFAULT 'alert',
  mapping_json TEXT,
  created_at TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS workflow_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT, eid INTEGER,
  from_state TEXT, to_state TEXT, actor TEXT DEFAULT 'local', note TEXT, ts TEXT);
""")
    cols = {r[1] for r in cur.execute("PRAGMA table_info(events)")}
    for col, ddl in (
        ("workflow", "ALTER TABLE events ADD COLUMN workflow TEXT DEFAULT '待研判'"),
        ("workflow_at", "ALTER TABLE events ADD COLUMN workflow_at TEXT"),
        ("severity_source", "ALTER TABLE events ADD COLUMN severity_source TEXT DEFAULT 'platform'"),
    ):
        if col not in cols:
            cur.execute(ddl)
    cur.execute("CREATE INDEX IF NOT EXISTS idx_ev_wf ON events(batch_id, workflow)")


def _migrate_v3(conn):
    """三期迁移：events llm_* 列 + iocs 表 + prompt_versions 表（幂等，数据无损）"""
    cur = conn.cursor()
    cols = {r[1] for r in cur.execute("PRAGMA table_info(events)")}
    for col, ddl in (
        ("verdict_source", "ALTER TABLE events ADD COLUMN verdict_source TEXT DEFAULT ''"),
        ("llm_confidence", "ALTER TABLE events ADD COLUMN llm_confidence INTEGER"),
        ("llm_reason", "ALTER TABLE events ADD COLUMN llm_reason TEXT DEFAULT ''"),
        ("llm_evidence_refs", "ALTER TABLE events ADD COLUMN llm_evidence_refs TEXT DEFAULT ''"),
        ("llm_prompt_version", "ALTER TABLE events ADD COLUMN llm_prompt_version TEXT DEFAULT ''"),
        ("llm_judged_at", "ALTER TABLE events ADD COLUMN llm_judged_at TEXT DEFAULT ''"),
    ):
        if col not in cols:
            cur.execute(ddl)
    jcols = {r[1] for r in cur.execute("PRAGMA table_info(jobs)")}
    if "batch_id" not in jcols:  # 三期：批次级联删除 jobs 用
        cur.execute("ALTER TABLE jobs ADD COLUMN batch_id INTEGER")
    cur.executescript("""
CREATE TABLE IF NOT EXISTS iocs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  batch_id INTEGER, event_id INTEGER,
  type TEXT DEFAULT '', value TEXT DEFAULT '',
  source TEXT DEFAULT 'regex', created_at TEXT);
CREATE INDEX IF NOT EXISTS idx_ioc_batch_type ON iocs(batch_id, type);
CREATE INDEX IF NOT EXISTS idx_ioc_event ON iocs(event_id);
CREATE TABLE IF NOT EXISTS prompt_versions(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  version TEXT, template TEXT, created_at TEXT,
  note TEXT DEFAULT '', regress_pass INTEGER DEFAULT 0);
""")


def _migrate_v4(conn):
    """v1.4 迁移：events AI 建议三列（幂等，数据无损）。
    llm_suggestion: 'threat'/'false_positive'/'uncertain'——无 DEFAULT，
    旧行保持 NULL（契约 B1 lowconf 作用域按 llm_suggestion IS NULL 圈定未 AI 判定事件）
    llm_kill_chain: 杀伤链阶段六值；llm_exercise: 疑似演练 0/1"""
    cur = conn.cursor()
    cols = {r[1] for r in cur.execute("PRAGMA table_info(events)")}
    if "llm_suggestion" not in cols:
        cur.execute("ALTER TABLE events ADD COLUMN llm_suggestion TEXT")
    if "llm_kill_chain" not in cols:
        cur.execute("ALTER TABLE events ADD COLUMN llm_kill_chain TEXT DEFAULT ''")
    if "llm_exercise" not in cols:
        cur.execute("ALTER TABLE events ADD COLUMN llm_exercise INTEGER DEFAULT 0")
    # 幂等修正：早期带 DEFAULT '' 的 v4 存量行空串 → NULL（'' 非合法建议值，judge 恒写三值之一）
    cur.execute("UPDATE events SET llm_suggestion=NULL WHERE llm_suggestion=''")


def _migrate_v5(conn):
    """v1.5 迁移：assets 加 zone/ports 列（幂等，数据无损）。
    zone: office/server/dmz/iot/unknown——内对内跨区横向判定用；
    ports: 资产开放端口画像（如 "22/ssh,443/https"）——横向「未开放端口异常」判定用"""
    cur = conn.cursor()
    cols = {r[1] for r in cur.execute("PRAGMA table_info(assets)")}
    for col, ddl in (
        ("zone", "ALTER TABLE assets ADD COLUMN zone TEXT DEFAULT ''"),
        ("ports", "ALTER TABLE assets ADD COLUMN ports TEXT DEFAULT ''"),
    ):
        if col not in cols:
            cur.execute(ddl)


def migrate():
    conn = connect()
    cur = conn.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS schema_version(version INTEGER PRIMARY KEY)")
    row = cur.execute("SELECT MAX(version) AS v FROM schema_version").fetchone()
    current = row["v"] or 0
    has_batches = cur.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='batches'").fetchone()
    if current == 0 and has_batches:
        # 旧骨架库（无 schema_version、缺新列）→ 整体重建
        for t in ALL_TABLES:
            if t == "schema_version":
                continue
            cur.execute("DROP TABLE IF EXISTS %s" % t)
    for v in range(current + 1, SCHEMA_VERSION + 1):
        if v == 2:
            _migrate_v2(conn)
        elif v == 3:
            _migrate_v3(conn)
        elif v == 4:
            _migrate_v4(conn)
        elif v == 5:
            _migrate_v5(conn)
        else:
            conn.executescript(MIGRATIONS[v])
        cur.execute("INSERT OR REPLACE INTO schema_version(version) VALUES(?)", (v,))
    conn.commit()
    conn.close()


def init():
    migrate()
    conn = connect()
    cur = conn.cursor()
    if not cur.execute("SELECT 1 FROM configs WHERE key='llm_config'").fetchone():
        cur.execute("INSERT INTO configs(key,value,updated_at) VALUES('llm_config',?,?)",
                    (json.dumps({"provider": "openai-compatible",
                                 "base_url": "http://127.0.0.1:11434/v1", "api_key": "",
                                 "model": "qwen2.5:7b", "enabled": False,
                                 "note": "三期开放"}, ensure_ascii=False), now_iso()))
    if not cur.execute("SELECT 1 FROM configs WHERE key='prompt_template'").fetchone():
        cur.execute("INSERT INTO configs(key,value,updated_at) VALUES('prompt_template',?,?)",
                    (json.dumps({"template":
                        "你是安全告警研判员。以下是聚合后的告警事件卡片(JSON)：\n{card}\n"
                        "请输出严格 JSON：{\"classification\":\"...\",\"severity\":\"1|2|3\","
                        "\"confidence\":0-100,\"basis\":\"依据\",\"verdict\":\"escalate|false_positive|needs_human\"}"},
                        ensure_ascii=False), now_iso()))
    conn.commit()
    conn.close()


def query(sql, args=()):
    conn = connect()
    rows = [dict(r) for r in conn.execute(sql, args).fetchall()]
    conn.close()
    return rows


def query_one(sql, args=()):
    rows = query(sql, args)
    return rows[0] if rows else None


def execute(sql, args=()):
    conn = connect()
    cur = conn.execute(sql, args)
    conn.commit()
    rid = cur.lastrowid
    conn.close()
    return rid


def audit(action, target, detail=""):
    """全部处置/配置操作留痕"""
    if not isinstance(detail, str):
        detail = json.dumps(detail, ensure_ascii=False)
    execute("INSERT INTO audit_log(ts,action,target,detail) VALUES(?,?,?,?)",
            (now_iso(), action, str(target), detail))


def get_config(key):
    row = query_one("SELECT value FROM configs WHERE key=?", (key,))
    return json.loads(row["value"]) if row else None


def set_config(key, value):
    execute("INSERT INTO configs(key,value,updated_at) VALUES(?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (key, json.dumps(value, ensure_ascii=False), now_iso()))
