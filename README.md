# Alert Sieve · 告警智能研判平台

**Alert Sieve** — An intelligent alert triage platform for security operations: a five-layer noise-reduction sieve + LLM semantic verdict + visualized command screen.

导入多源告警 → 五层降噪筛逐级收敛 → 确定性引擎分级（可重放）→ LLM 语义研判（信任边界闸口）→ 事件看板与处置 → 复盘报告闭环。

## 截图

| 指挥大屏 | 总览工作台 |
| --- | --- |
| ![指挥大屏](docs/images/00_command_screen.png) | ![总览](docs/images/01_overview_dashboard.png) |

| 降噪筛实时流水 | 同源关联视图 |
| --- | --- |
| ![降噪筛](docs/images/02_sieve_funnel.png) | ![同源关联](docs/images/03_correlation_chain.png) |

## 核心特性

- **五层降噪漏斗**：`normalize 平台导出归一` → `L1 聚合去重` → `L2 白名单静默` → `L3 攻击链拼装` → `L4 AI 研判`，出口按 P0/P1/P2 分级。所有判断口径来自 `data/config/*.json`，代码只解释配置，全程确定、可重放（config sha256 快照）。
- **研判智能体信任边界**：LLM 仅在低置信事件上增强，不影响确定性主链；提示词四层体系（SYSTEM 铁律 / 证据编号卡片 / 动态 Few-shot / temp=0）版本化，golden 回归闸 ≥90% 才准上线；审计关口校验 `evidence_refs`，伪造证据编号直接拒写。
- **同源关联六维度**：IP 前缀 / 字符串 / 时间窗口 / 端口聚合 / 身份一致 / 攻击阶段，把散点告警拼成攻击链，人工拼链过程自动化。
- **多设备适配框架 `device_profiles`**：新增设备导出格式只需一份 JSON（表头签名 + 列映射 + 清洗器），无需改代码；内置 IDC 事件研判导出（25 列 GBK）与 TDA 告警导出档案。
- **极光青 UI 与指挥大屏**：浅/深色双主题、降噪筛粒子动效、暗色全屏指挥大屏（漏斗 + 分类×分级矩阵 + P0 滚动播报 + 处置率仪表，30s 轮询），多分辨率自适应缩放零留白。
- **更新记录栏**：批次、配置快照、审计日志（确认威胁 / 标记误报可撤销）全程留痕，复盘可回放。

## 架构与数据流

```
CSV 导入（多平台 device_profiles 适配）
        │
        ▼
normalize ──► L1 聚合去重 ──► L2 白名单 ──► L3 攻击链拼装 ──► score 评分分级
（统一 schema）                                        │
                                                      ▼
                                    L4 AI 研判（LLM，可选插件，证据闸口）
                                                      │
                                                      ▼
                    SQLite（alerts / events / audit_log）──► 事件看板 / 指挥大屏 / 报告
```

示例量级（演练数据）：原始告警 45,689 → 聚合事件 14,399 → P0 高危 230 / P1 中危 383 / P2 13,786。

## 快速开始

依赖：Python 3.13+，`fastapi`、`uvicorn`、`python-multipart`、`cryptography`。

```bash
pip install fastapi uvicorn python-multipart cryptography
python -m uvicorn app.main:app --host 127.0.0.1 --port 8090
# Windows 可直接运行 run.bat（默认 127.0.0.1:8090）
```

1. 浏览器打开 http://127.0.0.1:8090/ （API 文档在 `/api/docs`）
2. 首次启动自动创建 `data/triage.db`（SQLite WAL，含 schema_version 迁移）
3. 导入中心上传告警 CSV → preview 确认列映射 → 入库跑批（后台线程，轮询 `GET /api/jobs/{id}`，2 万条约 1 分钟）
4. 事件看板确认威胁 / 标记误报（5 分钟内可撤销），全部操作入 audit_log
5. LLM Provider 配置入口：运营中心 → LLM 配置（OpenAI 兼容接口，API Key Fernet 加密存储，断路器 + 缓存；不启用则纯规则模式）

## 设备接入

新增告警设备三步：

1. 从 `data/config/device_profiles/` 里挑最接近的一份（如 `idc_export.json`）复制改名
2. 填写表头签名（`header_signature`）与列映射（`column_map`），按需挂清洗器 / 证据列
3. 重启后导入该设备 CSV，preview 命中签名即接入成功

详细步骤与字段说明见 [docs/新设备接入指南.md](docs/新设备接入指南.md)。

## 测试

```bash
python tests/test_device_framework.py   # 设备档案框架 11 例
python tests/test_idc_profile.py        # IDC 适配层回归 14 例
python tests/test_llm_robustness.py     # LLM 管道健壮性 20 例
```

## 目录结构

```
app/
  main.py            FastAPI 入口与全部 API 路由
  engine.py          跑批调度（normalize → l1 → score 流水线）
  core/triage.py     确定性研判流水线 CLI（聚合/白名单/评分/回归自检）
  llm.py / llm_gate.py  LLM Provider（Fernet 加密/断路器/缓存）与审计闸口
  prompts.py         提示词四层体系（版本化）
  db.py / iocs.py    SQLite WAL 存储与 IOC 提取
data/config/device_profiles/  设备档案 JSON（表头签名 + 列映射）
web/                 前端（Vue3 + ECharts，vendor 本地化，断网可跑）
  index.html         主工作台（总览/导入/看板/研判/攻击链/运营中心）
  screen.html        暗色指挥大屏
  sieve-funnel.js    降噪筛粒子动效
docs/                实现契约、验证记录、设备接入指南
tests/               三个离线测试套件
```

## 免责声明

本项目仅用于**已授权**的安全运营、攻防演练与教学实训场景。请勿将其用于任何未授权的探测、渗透或破坏行为；使用者对自身使用行为负责。

## License

[MIT](LICENSE) © alert-sieve contributors
