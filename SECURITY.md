# 安全策略（SECURITY）

## 使用范围声明

Alert Sieve 仅用于**已授权**的安全运营、攻防演练与教学实训场景。请勿将本工具用于任何未授权环境；因未授权使用导致的一切后果由使用者自行承担。

## 漏洞反馈

如在项目中发现安全漏洞，请**不要**直接在公开 Issue 中披露细节：

- 通过 GitHub Private Vulnerability Reporting（仓库 Security 页签）私下报告；或
- 在 Issue 中仅描述影响范围与复现环境（不含可利用细节），等待维护者私信跟进

我们会在收到报告后尽快确认并修复，感谢负责任的披露。

## 部署建议

- 默认监听 `127.0.0.1:8090`，如需局域网访问请自行加反向代理与认证（如 nginx Basic Auth）
- LLM API Key 经 Fernet 加密存储于本地 SQLite，请保护好 `data/` 目录权限
- 生产部署请勿将 `data/`、`work/`、`output/` 暴露到 Web 可访问路径
