# 告警研判平台

导入多平台告警 → 确定性引擎降噪分级（core/triage.py）→ 事件看板 + 研判 → 复盘闭环。

## 启动

```
run.bat            # 默认 127.0.0.1:8090
set HOST=0.0.0.0 && set PORT=8091 && run.bat   # 覆盖监听地址
```

或手动：`python -m uvicorn app.main:app --host 127.0.0.1 --port 8090`

浏览器打开 http://127.0.0.1:8090/ ，API 文档 /api/docs。

## 首次初始化

- 首次启动自动创建 `data/triage.db`（SQLite WAL，含 schema_version 迁移机制）
- 引擎配置位于 `data/config/`（schema_map / rules / weights / whitelist），每批次入库时保存配置快照与 sha256（config_hash），可按当时口径重放
- 原始文件与中间产物在 `data/batches/<批次id>/`
- 旧骨架库（无 schema_version 表）会在启动时自动重建

## 使用流程

1. 导入中心：上传 CSV（先 preview 确认列映射，支持多文件合并导入、批次追加导入，指纹自动去重）
2. 跑批在后台线程执行，轮询 `GET /api/jobs/{id}` 看进度（2 万条约 1 分钟）
3. 事件看板：P0/P1/P2 事件，确认威胁 / 标记误报（5 分钟内可撤销），全部操作入 audit_log
4. 运营中心：golden_set 查看、regress 回归（改配置后必跑）、审计日志

## 依赖

Python 3 + fastapi + uvicorn + python-multipart（Windows 本机优先）。

## 验收记录（2026-11-26 一期 v1.0）

- 真实数据双文件合并导入：30073 行 → 指纹去重 12380 → alerts 17693 条，跑批 6.3s，P0 65 / P1 248
- E2E 断言 26/26 通过（分页 38ms、score_explain、related、feedback→golden→undo、audit、regress PASS、config_hash）
- 集成冒烟：真实后端 + Playwright 真浏览器 6 页面全走通，console error = 0，键盘流 J/E/F/? 断言通过
- 引擎回归：REGRESS PASS（config lint + 聚合/白名单自检）

## 二期验收记录（2026-11-26 v2.0）

- 大屏 /screen.html：暗色全屏，漏斗(2万→3216→210)+翻牌+分类×分级矩阵+P0滚动播报+处置率仪表+趋势，30s轮询
- 攻击链视图：批次1 检出475条链，10.239.244.105 哥斯拉webshell链(34事件/阶段侦察→利用→驻留→C2/端口跳变19端口)
  与一期人工拼链结论一致——人工研判过程已自动化
- 处置工单流：状态机+流转历史+非法流转400；批量操作单事务+单审计
- 多平台模板库：CRUD+表头Jaccard匹配(实测0.857)+grain=event双路径(6625聚合导出实测跳过聚合)
- 工程项：DB迁移v2幂等、模板快照、screen聚合单接口
- 集成冒烟：QA子智能体真实联调26+断言；主调度复核发现并修复"静态挂载丢失"(BE2重写main.py遗漏app.mount)

## 用户反馈修复（2026-11-26 20:10 v2.0.1）

1. **事件看板行内折叠展开**：表格新增"详情"列（▸/▾），点击行内展开——分数构成/证据载荷/原始数据行
   （懒加载+缓存，再点折叠）；不点与原视图一致。行点击仍打开底部完整详情卡。
2. **事件详情数据修复（真 bug）**：events.raw 一期流水线未回填（两批次 0 填充，点开详情恒空）→
   /api/events/{id} 改为动态聚合该事件键(batch+src+dst+port+ruleId)下最多 5 条样本告警的 payload/raw
   返回 samples；引擎零改动、历史批次即时生效（实测 626 号事件 raw 0→526 字符）。
3. **大屏右下角空白（根因修复）**：#stage transform-origin:0 0 与 translate(-50%,-50%) 居中冲突，
   缩放≠1 时舞台向右下偏移留白。改为左上角锚定+像素偏移；默认 fill 模式 X/Y 独立缩放铺满（1600×1000
   实测 scale(0.833,0.926) 渲染范围 0~1600×0~1000 零留白），?fit=contain 可切等比居中。
4. 大屏底部趋势图 boundaryGap:false 数据点横贯全宽。
验证：Playwright 真浏览器折叠切换/载荷渲染/console error=0；API 断言 samples 回填。

## 三期验收记录（2026-11-26 v3.0）

- **M7 LLM 判定**：Provider 抽象（OpenAI 兼容+Fernet 加密+断路器+缓存）；提示词四层体系（SYSTEM_V1 铁律/
  证据编号卡片/动态 Few-shot/temp0）版本化+golden 回归闸（≥90% 才准上线）；审计关口 evidence_refs 防编造实测：
  伪造 E99 → gate=fail 零写入；confidence97 误报自动入库（llm_auto）；uncertain 转人工
- **M10 IOC**：跑批时正则提取（批次2 536 组）+ LLM 并入 + CSV 导出公式注入防护
- **M11 报告**：md（Blob 下载带日期文件名）+ docx（黑体黑字/D9E2F3 表头），数字与 stats 一致
- **遗留三项**：研判卡工单流转、批次删除（级联+audit）、vendor 化（外部请求 0，断网可跑）
- **主调度修复 QA 报告的后端 bug**：B1 批量判定线程单条异常死锁（_update_job 加固+循环全兜底）、
  B3 事件列表缺 llm 列（llmtag/过滤失效）→ 已修+清理批次2 测试残留 273 条；golden_set 从流量威胁研判项目导入种子
- 环境注意：sandbox safe-delete 守卫会拦截短时间大量 rmtree（B2），非业务代码问题

## LLM 配置排障（2026-11-27 09:05）

用户配 DeepSeek 不通，三重原因：
1. enabled 未勾选 → "LLM 未启用"（已开）
2. 模型名 deepseek-flash 不存在 → 已改 deepseek-chat（FE 加了常用模型名提示）
3. HTTP 客户端修复：云端 API 原先走系统代理（会被本机 7897 海外节点/沙箱透明代理劫持）→ 改默认直连，
   新增高级项 proxy（海外 Provider 用）；HTTPError 错误体透出（OpenAI 兼容 error.message）
终测：连接已直达 DeepSeek，返回 HTTP 402 Insufficient Balance —— Key 有效，账户需充值；
充值后点"连接测试"即通。

## v1.4 验收记录（2026-11-27 研判体验优化）

- **打包**：backups/告警研判平台_v3.0.1_20261127_0920.zip（28.2MB，代码+前端+DB+文档+脚本，排除 work/与 batches 中间产物）
- **服务脚本**：启动.bat / 重启.bat / 停止.bat + scripts/server.ps1（健康检查+日志落 data/server.log）
  踩坑：沙箱同时注入 HTTPS_PROXY 与 https_proxy 大小写变体 → Start-Process 抛字典重复键；脚本已做环境清理
- **A 攻击链折叠**：批次2 239 链 → 91 组（前缀分组），默认展开 Top1 组、搜索自动展开匹配组（修 UX bug）、展开全部=239
- **B AI 效果可见化**：/api/llm/effect 口径=人工工作量；总览卡/看板摘要条/大屏 AI 面板三处同源；llmtag 三态
  （AI✓确证红/AI✗误报蓝/AI?待复核黄/人工灰优先）；研判模式进卡自动预审+threat 置顶+疑似演练徽标
- **C 提示词 V2**：判定链/证据分级(confidence 上限)/横向移动加权/家族特征/网络归属警告/演练识别 全文入 System；
  输出 schema 增 kill_chain_stage/exercise_suspected；gate 兜底校验；judge 全链实测新字段落库
- **主调度集成**（子智能体 qa 中断后亲自执行）：judge 落库/三态标签 199 渲染/折叠搜索全过/0 console error；
  修 1 处 UX bug（搜索后组不自动展开）；清理测试批次 3~20 与判定残留 275 条；8090 已加载 v1.4
- **注意**：集成测试曾用假 key 覆盖 llm_config —— 用户需在运营中心重新粘贴 DeepSeek Key（模型 deepseek-chat 已配好）
