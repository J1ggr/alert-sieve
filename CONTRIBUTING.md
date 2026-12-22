# 贡献指南（CONTRIBUTING）

感谢关注 Alert Sieve！欢迎通过 Issue 与 Pull Request 参与贡献，沟通使用中文即可。

## 流程

1. **提 Issue**：先描述问题或建议（附复现步骤 / 演练数据样例更佳），确认方向后再动手
2. **Fork 仓库** 并从 `main` 拉出功能分支（如 `feat/correlation-ui`）
3. **开发**：保持确定性主链口径——判断逻辑进 `data/config/*.json`，代码只解释配置
4. **测试**：提交前跑通三个离线测试套件，全部通过：
   ```bash
   python tests/test_device_framework.py
   python tests/test_idc_profile.py
   python tests/test_llm_robustness.py
   ```
5. **提交 PR**：说明改动动机与验证方式，关联对应 Issue

## 约定

- 提交信息用中文一句话，前缀 `feat:` / `fix:` / `refactor:` / `test:` / `docs:`
- 运行时数据（`data/`、`work/`、`output/`、真实告警、API Key）绝不入库，`.gitignore` 已覆盖
- 新增设备适配优先走 `device_profiles` JSON 框架，参考 [docs/新设备接入指南.md](docs/新设备接入指南.md)
- 仅用于已授权的安全运营、攻防演练与教学实训场景
