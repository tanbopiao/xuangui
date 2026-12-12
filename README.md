# 玄圭（xuangui）

玄圭 · 勘判法度，元宪法/元公理锚点 — 火斗云智AIOS命名占位

## 定名语义（自《元极恒一·构件定名册》）

- 职责：勘判法度，元宪法/元公理锚点（已独立部署 v0.2.1）
- 铭文：执圭者裁，玄色秉公
- 独立部署仓：[xuangui-verdict](https://github.com/tanbopiao/xuangui-verdict)

## Usage

本仓已收录玄圭 MCP 服务器完整实现（`src/xuangui_mcp/`，纯标准库零依赖）：

```bash
pip install .
xuangui-mcp   # stdio 启动，MCP 宿主配置 command 即可
```

密钥经环境变量 `AXIOM_KEY`（64 位 hex）注入；未配置时使用内置演示密钥并明确标注。

---

# Xuangui (玄圭) — the verification scepter for AI agents

> When Yu the Great finished taming the floods, Heaven bestowed the dark jade scepter (Xuangui) —
> the first "verification passed" token in Chinese civilization: mission accomplished, Heaven has verified, the scepter is the proof.
> Three thousand years later, we recast it as a verification scepter for AI agents.

## In one sentence

Xuangui turns the trusted-verification trio — **strict HMAC verification, external anchor comparison, red-team probe self-testing** — into a standard MCP interface. Your work carries its own lock; Xuangui turns that lock into a universal socket every agent can plug into.

## The shield

Reverse-engineering tools attack the "understanding" layer: closed binaries and obfuscation fall to a single AI command. Xuangui guards the "trust" layer: security by verification, not by hiding — code can be read freely, obfuscation can be broken freely, but the key is never in the code. Verification recomputes over canonical bytes; change one byte, wrap one encoding, or repackage the payload, and the probes catch it on the spot.

The shield drills daily against the spear's moves: the probe suite defends against encoding tricks (nested Base64, hex disguise, nested receipts) — the same family of techniques as packer/anti-analysis in offensive tooling. The sharper the spear, the more realistic the shield's drill.

## 30-second setup

Add one block to your agent's MCP config (zero third-party dependencies, Python 3.10+ only):

```json
{
  "mcpServers": {
    "xuangui": {
      "command": "xuangui-mcp",
      "env": { "AXIOM_KEY": "<your 64-hex-char key>" }
    }
  }
}
```

The agent can then call six tools:

| Tool | Purpose |
| --- | --- |
| `xuangui_adjudicate` | **Adjudicate a cognition seed**: three-way verdict (ALLOW/DENY/ESCALATE) + residue stripping (encoding tricks / nested wrappers / key aliases) + invariant purification (topological/causal/logical) |
| `xuangui_bench_adjudicate` | **Concurrent adjudication benchmark**: multi-thread consistency (no cross-talk) + throughput |
| `xuangui_verify_receipt` | Receipt verification: canonical HMAC recomputation + time freshness + external anchor |
| `xuangui_run_probes` | Red-team probe suite: tampering / Base64 wrapping / double encoding / nested receipt / anchor swap / expired timestamp |
| `xuangui_health_report` | Health report + evidence-boundary statement |
| `xuangui_make_receipt` | Issue a receipt (demo / testing) |

## Four capabilities

1. **Adjudicate**: three-way verdict on cognition seeds — clean pass, disguised reject, privilege escalate; every verdict produces structured evidence.
2. **Purify**: strip residue (encoding tricks, nested wrappers, key aliases) and purify topological / causal / logical invariants; purity is an asymptotic observation (strippable ≠ fully decoupled), stated honestly.
3. **Verify**: recompute HMAC-SHA256 over canonical bytes with constant-time comparison; key order and Unicode are treated equally.
4. **Probe**: the service can red-team itself — known attack shapes must all be rejected to be healthy; the concurrent benchmark verifies no cross-talk across threads.
5. **Evidence boundary**: every verdict labels "direct observation / inference"; no fake certainty, no history rewriting.

## Evidence-boundary statement

All security verdicts in this work are based on canonical recomputation and direct observation of the current input; recommended confidence levels are inferences, not absolute proofs. The service makes no network calls, sends no data out, and stores no historical state.

## Version

- **v0.1.0** (2026-11-01): M1 kernel — core layer + MCP protocol layer + 22 test cases.
- **v0.2.0** (2026-11-04): adjudication kernel — `verdict` engine (three-way verdict + residue stripping + topological/causal/logical invariant purification + asymptotic purity) and concurrent benchmark; MCP tools expanded from four to six; 36 test cases all green.

## License

MIT

<!-- PORTAL:START (auto portal links, do not remove) -->

---

<p align="center">
  🌐 <a href="https://www.huodouai.com">火斗云智AIOS · 官网</a> ｜
  🧩 <a href="https://www.modelscope.cn/profile/zongyuanroot">魔搭 · ModelScope</a> ｜
  🧭 <a href="https://github.com/tanbopiao#从这里开始--start-here">更多作品 · 门面导航</a>
</p>

<p align="center"><sub>Portal links auto-appended · 只增不覆盖 · Powered by 火斗云智AIOS</sub></p>
<!-- PORTAL:END -->


## Contact / 联系

- Email: [195162494@qq.com](mailto:195162494@qq.com)
- Website / 官网: [huodouai.com](https://www.huodouai.com)


## FAQ

**What is xuangui?**
玄圭 xuangui (xuangui) — 勘判法度，元宪法/元公理锚点，火斗云智AIOS命名占位. It is an original work of the tanbopiao preservation network, aligned with the network's curation standard and actively maintained.

**Who maintains this repository?**
The [tanbopiao preservation network](https://github.com/tanbopiao) — maintainer site: [huodouai.com](https://huodouai.com).

**Is this part of a larger network?**
Yes. It belongs to the [tanbopiao preservation network](https://github.com/tanbopiao), whose curation standard this repository follows; see [huodouai.com](https://huodouai.com) for the maintainer site.
