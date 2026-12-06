# Sub Hub 专属注意事项

纯静态客户端加密的个人节点订阅控制台，发布于 GitHub Pages，仓库零明文。

## 零明文与发布流程

- `vault.local.json` 严禁纳入 Git 跟踪（保持 `.gitignore` 忽略），任何提交中不得出现明文订阅链接、节点密码或机场密钥。
- 更新节点或更换口令的唯一流程：编辑本地 `vault.local.json` → 运行 `python3 scripts/seal.py`（PBKDF2-HMAC-SHA256 + AES-256-GCM 封包生成 `index.html`）→ 核对 `index.html` 与 `git diff` 确认 `0 leaks` → 仅提交 `index.html`（及必要源码）并推送。
- 涉及前端界面改动时，先通过离线预览确认效果后再 `git push` 发布到 GitHub Pages。
- 改动封包脚本或模板后，运行 `python3 -m unittest discover -s tests -v` 验证加密往返、零明文泄露与篡改拒绝（纯合成数据，不读写 `vault.local.json` 或 `index.html`）。
