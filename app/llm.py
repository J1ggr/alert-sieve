# -*- coding: utf-8 -*-
"""LLM Provider 抽象（三期 M7）。

OpenAI 兼容 /v1/chat/completions 统一协议（云端 API 优先，Ollama 同协议）。
- 超时（默认 60s）+ 指数退避重试 2 次 + 信号量并发限流
- 断路器：连续 5 次失败 open，期间抛 LLMBroken（降级纯规则模式）；60s 冷却后半开探测
- 缓存：sha256(事件指纹+prompt_version+model) → configs 表 llm_cache:<hash>
- api_key 本机绑定 Fernet 加密（密钥文件 data/.llmkey），兼容明文旧值
"""
import hashlib
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from cryptography.fernet import Fernet, InvalidToken

from . import db

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEY_FILE = os.path.join(ROOT, "data", ".llmkey")

DEFAULT_CFG = {"enabled": False, "provider": "openai_compat",
               "base_url": "http://127.0.0.1:11434/v1", "api_key": "",
               "model": "qwen2.5:7b", "timeout": 60, "max_concurrency": 4,
               "sensitive_only_local": False}


class LLMBroken(Exception):
    """断路器打开：降级纯规则模式"""


class LLMError(Exception):
    """调用失败（已重试耗尽）"""


class LLMEmptyResponse(LLMError):
    """空响应（正文缺失/思考占满预算）——v1.5.7 防回归：探针阶梯与批量重试
    的判据必须用 isinstance，禁止按错误文本 '空响应' 裸子串匹配（同类事故②：
    文案一改阶梯放大逻辑即失效，与 ncc 探针漏判同构）。"""


# ---------- api_key 加密 ----------

def _fernet():
    if not os.path.exists(KEY_FILE):
        os.makedirs(os.path.dirname(KEY_FILE), exist_ok=True)
        with open(KEY_FILE, "wb") as f:
            f.write(Fernet.generate_key())
    with open(KEY_FILE, "rb") as f:
        return Fernet(f.read().strip())


def encrypt_key(plain: str) -> str:
    return _fernet().encrypt(plain.encode("utf-8")).decode("ascii")


def decrypt_key(stored: str) -> str:
    if not stored:
        return ""
    try:
        return _fernet().decrypt(stored.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return stored  # 兼容明文旧值


# ---------- 配置读写 ----------

def get_cfg() -> dict:
    cfg = dict(DEFAULT_CFG)
    saved = db.get_config("llm_config") or {}
    if isinstance(saved, dict):
        cfg.update({k: v for k, v in saved.items() if k != "note"})
    return cfg


def save_cfg(patch: dict):
    cfg = get_cfg()
    for k in ("enabled", "base_url", "model", "timeout", "max_concurrency",
              "sensitive_only_local", "provider", "proxy", "thinking"):
        if k in patch and patch[k] is not None:
            cfg[k] = patch[k]
    if patch.get("api_key"):  # key 传入才更新；传 "" 保持不变
        cfg["api_key"] = encrypt_key(str(patch["api_key"]))
    cfg["provider"] = "openai_compat"  # 契约固定
    db.set_config("llm_config", cfg)
    breaker_reset()  # 配置变更视为人工干预，复位断路器
    return cfg


# ---------- 模型档案（v1.5.3：多模型并存，切换生效） ----------

THINKING_CHOICES = ("auto", "enabled", "disabled")
EFFORT_CHOICES = ("low", "high", "max")


def get_profiles() -> list:
    """模型档案列表；首次访问自动把现有单配置迁移为「默认」档案并置为生效"""
    pls = db.get_config("llm_profiles") or []
    if not pls:
        cfg = get_cfg()
        pls = [{"id": 1, "name": "默认",
                "base_url": cfg.get("base_url", ""), "model": cfg.get("model", ""),
                "api_key": cfg.get("api_key", ""), "timeout": cfg.get("timeout", 60),
                "max_concurrency": cfg.get("max_concurrency", 4),
                "thinking": cfg.get("thinking", "auto"), "reasoning_effort": "",
                "proxy": cfg.get("proxy", ""),
                "sensitive_only_local": bool(cfg.get("sensitive_only_local"))}]
        db.set_config("llm_profiles", pls)
        cfg["active_profile"] = 1
        db.set_config("llm_config", cfg)
    return pls


def active_profile_id() -> int:
    cfg = get_cfg()
    pid = cfg.get("active_profile")
    pls = get_profiles()
    if pid in [p["id"] for p in pls]:
        return int(pid)
    return pls[0]["id"]


def save_profile(patch: dict) -> dict:
    pls = get_profiles()
    name = str(patch.get("name") or "").strip()
    if not name:
        raise LLMError("档案名称不能为空。下一步：填写名称后保存")
    thinking = str(patch.get("thinking") or "auto")
    if thinking not in THINKING_CHOICES:
        raise LLMError("thinking 取值非法（auto/enabled/disabled）")
    effort = str(patch.get("reasoning_effort") or "").strip().lower()
    if effort and effort not in EFFORT_CHOICES:
        raise LLMError("reasoning_effort 取值非法（low/high/max，留空=不指定）")
    pid = patch.get("id")
    if pid:
        pl = next((p for p in pls if p["id"] == pid), None)
        if not pl:
            raise LLMError("档案不存在。下一步：刷新档案列表后重试")
        for k in ("base_url", "model", "timeout", "max_concurrency", "proxy"):
            if patch.get(k) is not None:
                pl[k] = patch[k]
        if patch.get("sensitive_only_local") is not None:
            pl["sensitive_only_local"] = bool(patch["sensitive_only_local"])
        pl["name"] = name
        pl["thinking"] = thinking
        pl["reasoning_effort"] = effort
        if patch.get("api_key"):
            pl["api_key"] = encrypt_key(str(patch["api_key"]))
    else:
        pl = {"id": (max((p["id"] for p in pls), default=0) + 1), "name": name,
              "base_url": str(patch.get("base_url") or ""), "model": str(patch.get("model") or ""),
              "api_key": encrypt_key(str(patch.get("api_key"))) if patch.get("api_key") else "",
              "timeout": patch.get("timeout") or 60,
              "max_concurrency": patch.get("max_concurrency") or 4,
              "thinking": thinking, "reasoning_effort": effort,
              "proxy": str(patch.get("proxy") or ""),
              "sensitive_only_local": bool(patch.get("sensitive_only_local"))}
        pls.append(pl)
    db.set_config("llm_profiles", pls)
    # 编辑的是生效档案 → 写穿到生效配置，立即生效
    if pid and pid == active_profile_id():
        activate_profile(pl["id"])
    return pl


def activate_profile(pid: int) -> dict:
    pls = get_profiles()
    pl = next((p for p in pls if p["id"] == pid), None)
    if not pl:
        raise LLMError("档案不存在")
    cfg = get_cfg()
    for k in ("base_url", "model", "api_key", "timeout", "max_concurrency",
              "proxy", "sensitive_only_local"):
        cfg[k] = pl.get(k, DEFAULT_CFG.get(k))
    cfg["thinking"] = pl.get("thinking", "auto")
    cfg["reasoning_effort"] = pl.get("reasoning_effort", "")
    cfg["active_profile"] = int(pid)
    db.set_config("llm_config", cfg)
    breaker_reset()
    return cfg


def delete_profile(pid: int):
    pls = get_profiles()
    if len(pls) <= 1:
        raise LLMError("至少保留一个档案")
    if pid == active_profile_id():
        raise LLMError("不能删除生效中的档案。下一步：先把其他档案设为生效")
    db.set_config("llm_profiles", [p for p in pls if p["id"] != pid])


def profile_cfg(pid: int) -> dict:
    """取某档案的等效调用配置（不检查全局 enabled，供按档案测试用）"""
    pl = next((p for p in get_profiles() if p["id"] == pid), None)
    if not pl:
        raise LLMError("档案不存在")
    cfg = dict(DEFAULT_CFG)
    for k in ("base_url", "model", "timeout", "max_concurrency", "proxy"):
        cfg[k] = pl.get(k, DEFAULT_CFG.get(k))
    cfg["api_key"] = pl.get("api_key", "")
    cfg["thinking"] = pl.get("thinking", "auto")
    cfg["reasoning_effort"] = pl.get("reasoning_effort", "")
    cfg["enabled"] = True
    return cfg


def is_local_url(base_url: str) -> bool:
    try:
        host = urllib.parse.urlparse(base_url).hostname or ""
    except ValueError:
        return False
    return host in ("127.0.0.1", "localhost", "::1") or host.startswith("10.") \
        or host.startswith("192.168.") or host.startswith("172.16.") \
        or host.startswith("172.17.") or host.startswith("172.18.") \
        or host.startswith("172.19.") or host.startswith("172.2") or host.startswith("172.30.")


def _check_sensitive(cfg):
    if cfg.get("sensitive_only_local") and not is_local_url(str(cfg.get("base_url", ""))):
        raise LLMError("敏感开关已开启：仅允许内网/本机 Provider（base_url=%s）"
                       % cfg.get("base_url"))


# ---------- 断路器 ----------

_brk = {"fails": 0, "open": False, "opened_at": 0.0}
_brk_lock = threading.Lock()
BREAK_THRESHOLD = 5
BREAK_COOLDOWN_S = 60.0


def breaker_open() -> bool:
    with _brk_lock:
        return _brk["open"]


def breaker_reset():
    with _brk_lock:
        _brk.update({"fails": 0, "open": False, "opened_at": 0.0})


def _breaker_before_call():
    with _brk_lock:
        if _brk["open"]:
            if time.time() - _brk["opened_at"] >= BREAK_COOLDOWN_S:
                _brk["open"] = False  # 半开：放行一次探测
                _brk["fails"] = BREAK_THRESHOLD - 1
            else:
                raise LLMBroken("降级纯规则模式")


def _breaker_on_success():
    with _brk_lock:
        _brk.update({"fails": 0, "open": False, "opened_at": 0.0})


def _breaker_on_fail():
    with _brk_lock:
        _brk["fails"] += 1
        if _brk["fails"] >= BREAK_THRESHOLD:
            _brk["open"] = True
            _brk["opened_at"] = time.time()


# ---------- 并发限流 ----------

_sem_lock = threading.Lock()
_sem_cache = {}


def _semaphore(n):
    with _sem_lock:
        if _sem_cache.get("n") != n:
            _sem_cache.update({"n": n, "sem": threading.Semaphore(max(int(n), 1))})
        return _sem_cache["sem"]


# ---------- 调用旁注（降级解析标注，供上层 toast/审计取用） ----------

_call_note_lock = threading.Lock()
_call_note = ""


def _set_call_note(msg: str):
    global _call_note
    with _call_note_lock:
        _call_note = msg


def take_call_note() -> str:
    """取走最近一次调用的旁注（取即清空）；无则返回空串"""
    global _call_note
    with _call_note_lock:
        note, _call_note = _call_note, ""
        return note


# ---------- HTTP（OpenAI 兼容） ----------

def _post_chat(cfg, messages, max_tokens, timeout, allow_reasoning_fallback=False):
    url = str(cfg.get("base_url", "")).rstrip("/") + "/chat/completions"
    body_data = {"model": cfg.get("model", ""),
                 "messages": messages, "max_tokens": max_tokens,
                 "temperature": 0, "stream": False}
    # V4 起思考模式默认开启：思考 token 先耗尽 max_tokens → content=''（finish=length），
    # 应用侧表现为"空响应"。auto 策略对默认思考的模型显式关闭（结构化 JSON 判定 + temperature=0
    # 本就依赖确定性输出）；cfg.thinking = enabled/disabled 可强制覆盖。
    _model = str(cfg.get("model", ""))
    _thinking = str(cfg.get("thinking", "auto") or "auto").strip().lower()
    if _thinking in ("enabled", "disabled"):
        body_data["thinking"] = {"type": _thinking}
    elif _thinking == "auto" and _model.startswith(("deepseek-flash", "deepseek-v4")):
        body_data["thinking"] = {"type": "disabled"}
    # 思考强度（官方参数 reasoning_effort：low/high/max），仅思考开启时有意义
    if body_data.get("thinking", {}).get("type") == "enabled":
        _eff = str(cfg.get("reasoning_effort", "") or "").strip().lower()
        if _eff in EFFORT_CHOICES:
            body_data["reasoning_effort"] = _eff
    body = json.dumps(body_data).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    key = decrypt_key(str(cfg.get("api_key", "")))
    if key:
        headers["Authorization"] = "Bearer " + key
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    # 代理策略：默认全部直连（国内 API 如 DeepSeek 走系统代理会被海外节点/沙箱
    # 透明代理劫持）。cfg.proxy 填自定义代理（如 http://127.0.0.1:7897）用于
    # 海外 Provider；留空 = 直连。
    proxy = str(cfg.get("proxy", "") or "").strip()
    if proxy:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler(
            {"http": proxy, "https": proxy}))
    else:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        resp = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as ex:
        # OpenAI 兼容错误体透出（如 model not found / invalid api key）
        detail = ""
        try:
            detail = ex.read().decode("utf-8", errors="replace")[:300]
            j = json.loads(detail)
            detail = j.get("error", {}).get("message") or detail
        except Exception:  # noqa: BLE001
            pass
        raise LLMError("HTTP %s：%s" % (ex.code, detail or ex.reason)) from None
    data = json.loads(resp.read().decode("utf-8", errors="replace"))
    # v1.5.5 解析容错：message.content 一律 .get（部分网关思维链放 reasoning_content，
    # message 里根本没有 content 键 → KeyError）；所有"没正文"的形态（None/空白/键缺失）
    # 统一归一为"空响应"错误，供探针阶梯与重试判据识别
    msg = {}
    try:
        msg = data["choices"][0].get("message") or {}
    except (KeyError, IndexError, TypeError):
        msg = {}
    content = msg.get("content")
    if content is not None and str(content).strip():
        return str(content)
    reasoning = str(msg.get("reasoning_content") or msg.get("reasoning") or "").strip()
    if allow_reasoning_fallback and reasoning:
        # 判定主链路兜底：正文缺失但有思维链 → 取末尾 2000 字降级，不让整批研判崩掉
        _set_call_note("AI 返回仅含思考无正文，已用思维链降级解析")
        return reasoning[-2000:]
    # v1.5.7 防静默：空响应抛专用 LLMEmptyResponse（探针阶梯 isinstance 判据）；
    # 兼容兜底：错误消息仍含「空响应」字样，旧文本匹配逻辑继续可用
    raise LLMEmptyResponse("空响应（疑似思考占满预算或网关仅返回 reasoning）")


def chat(messages, max_tokens=4000, temperature=0, allow_reasoning_fallback=False):
    """同步调用：断路器 → 信号量 → 重试（指数退避 2 次）→ content
    v1.5.2：默认预算 600→4000——思考模式下思维链先行，小预算会被吃空（finish=length 空响应）
    allow_reasoning_fallback：正文缺失时允许用 reasoning_content 末尾 2000 字降级（判定主链路用）"""
    cfg = get_cfg()
    if not cfg.get("enabled"):
        raise LLMError("LLM 未启用。下一步：运营中心保存 llm_config 并开启 enabled")
    _check_sensitive(cfg)
    _breaker_before_call()
    sem = _semaphore(cfg.get("max_concurrency", 4))
    timeout = float(cfg.get("timeout", 60))
    last_err = None
    for attempt in range(3):  # 首次 + 重试 2 次
        try:
            with sem:
                content = _post_chat(cfg, messages, max_tokens, timeout,
                                     allow_reasoning_fallback=allow_reasoning_fallback)
            _breaker_on_success()
            return content
        except LLMBroken:
            raise
        except Exception as ex:  # noqa: BLE001 网络/协议错误统一重试
            last_err = ex
            _breaker_on_fail()
            if attempt < 2:
                time.sleep(0.5 * (2 ** attempt))
    raise LLMError("LLM 调用失败（重试耗尽）：%s" % str(last_err)[:300])


def test(profile_id=None):
    """连接测试：发 1 条 max_tokens=8 消息；带 profile_id 时按档案测试（不查全局开关）"""
    t0 = time.time()
    if profile_id:
        try:
            cfg = profile_cfg(int(profile_id))
        except (LLMError, ValueError, TypeError) as ex:
            return {"ok": False, "latency_ms": int((time.time() - t0) * 1000),
                    "model": "", "error": str(ex)}
    else:
        cfg = get_cfg()
    try:
        if not profile_id and not cfg.get("enabled"):
            raise LLMError("LLM 未启用")
        _check_sensitive(cfg)
        _breaker_before_call()
        # 探针只验连通性：强制关思考（思考 token 会耗尽小预算导致空响应假阴性）
        # 三级自适应探针阶梯 8 → 512 → 2048：部分 OpenAI 兼容网关（MiniMax 风格，如 ncc）
        # 不认 DeepSeek 的 {"thinking":{"type":"disabled"}} 参数且默认开思考，思维链会把
        # 探针预算吃光（message 无 content 键，仅 reasoning_content）→ 当前级"空响应"时
        # 放大预算对同一 probe_cfg 重探（512 仍空说明思考更长，再探 2048）；
        # 任一级出正文即成功。仅对「空响应」类重试，4xx/401 真错误立即失败。
        probe_cfg = dict(cfg); probe_cfg["thinking"] = "disabled"
        probe_msgs = [{"role": "user", "content": "ping，只回 pong"}]
        probe_timeout = min(float(cfg.get("timeout", 60)), 30)
        note = ""
        content = None
        last_probe_err = None
        used_budget = 0
        for budget in (8, 512, 2048):
            used_budget = budget
            try:
                content = _post_chat(probe_cfg, probe_msgs, budget, probe_timeout)
                break
            except LLMError as ex:
                last_probe_err = ex
                # v1.5.7 防回归：专用异常 isinstance 判据优先（不再依赖错误文本匹配），
                # 「空响应」文本仅作旧消息兼容兜底；真 4xx/网络错误立即失败
                if not isinstance(ex, LLMEmptyResponse) and "空响应" not in str(ex):
                    raise  # 真 4xx/网络错误，放大预算无意义，直接判失败
        if content is None:
            raise last_probe_err  # 三级全空：以最后一次空响应错误判失败
        if used_budget > 8:
            note = "思考型 Provider，探针已自适应放大预算至 %d tokens" % used_budget
        _breaker_on_success()
        result = {"ok": True, "latency_ms": int((time.time() - t0) * 1000),
                  "model": cfg.get("model", ""), "reply": str(content)[:40]}
        if note:
            result["note"] = note
        return result
    except Exception as ex:  # noqa: BLE001
        return {"ok": False, "latency_ms": int((time.time() - t0) * 1000),
                "model": cfg.get("model", ""), "error": str(ex)[:300]}


# ---------- 判定缓存 ----------

def cache_key(fingerprint: str, prompt_version: str, model: str) -> str:
    raw = "|".join([fingerprint, prompt_version, model])
    return "llm_cache:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


def cache_get(key: str):
    row = db.query_one("SELECT value FROM configs WHERE key=?", (key,))
    if not row:
        return None
    try:
        return json.loads(row["value"])
    except (TypeError, ValueError):
        return None


def cache_set(key: str, result: dict):
    db.set_config(key, result)
