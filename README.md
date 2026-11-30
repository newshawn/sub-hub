# Sub Hub

纯静态客户端加密的个人节点订阅控制台（GitHub Pages 友好，仓库零明文）。

## 工作原理

- 本地维护未入库的 `vault.local.json`（已被 `.gitignore` 忽略）。
- 运行 `python3 scripts/seal.py` 使用 **PBKDF2-HMAC-SHA256（600,000 次迭代）+ AES-256-GCM** 将其加密为密文块并注入 `template.html` 生成 `index.html`。
- 浏览器访问页面后，输入账号与强口令，通过原生 `Web Crypto API` 在本地内存中解密并渲染订阅链接与离线二维码。

## 更新配置或更换口令

```bash
# 1. 编辑本地 vault.local.json（不会提交到 Git）
# 2. 重新加密生成 index.html（交互输入新用户名/口令）
python3 scripts/seal.py

# 3. 提交并推送 index.html
git add index.html
git commit -m "chore: update sealed vault"
git push
```
