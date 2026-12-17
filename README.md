<!-- mcp-name: io.github.tanbopiao/constraint-runtime -->

# constraint-runtime · 智能体约束运行时组件集

[中文](README.md) | English

> **Constraint Runtime** — ten guardrail widgets for AI agents and embodied AI: fence rule engine, shadow runner, circuit breaker, replay ledger, and more, plus a config-driven pipeline that wires them together. Pure Python stdlib, zero dependencies, single-file ready.

[![PyPI](https://img.shields.io/pypi/v/constraint-runtime.svg)](https://pypi.org/project/constraint-runtime/)
[![PyPI Downloads](https://img.shields.io/pypi/dm/constraint-runtime.svg)](https://pypistats.org/packages/constraint-runtime)
[![Python Versions](https://img.shields.io/pypi/pyversions/constraint-runtime.svg)](https://pypi.org/project/constraint-runtime/)
[![MCP server](https://glama.ai/mcp/servers/tanbopiao/constraint-runtime/badges/score.svg)](https://glama.ai/mcp/servers/tanbopiao/constraint-runtime)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> ⭐ **如果这个项目帮你省了时间，欢迎点个 Star**——它是后来者判断「值不值得用」的最快信号，也是我们持续投入维护的直接反馈。

> 保存网络锚点：[github.com/tanbopiao](https://github.com/tanbopiao)（网络枢纽）· [huodouai.com](https://huodouai.com)（维护者站点）· 对齐收编网络装修标准

> 给通用智能体/具身智能装上笼头的十个小部件：**围栏规则引擎、影子运行器、熔断停机器、留痕重放器、结算凭证闸、身份闸、输出闸、评测算子、协同闸、注册编排闸**；外加一件**标准笼头（编排层）**——配置驱动，把十件散件按默认管线一次串起来。
>
> 火斗云智AIOS约束运行时组件集
> 纯 Python 标准库实现，零第三方依赖，单文件即用。

## 为什么需要它

大模型驱动的智能体和具身智能在规模化部署时有一个共同的坑：**模型的行为空间是开放的，错误不是线性增加，而是复合增长**——1% 的单次出错率 × 1000 台设备 × 每天上千次决策 = 持续不断的故障流，最终拖垮的不是产品口碑，是运维团队。

传统运维的 SLA、监控、回滚都建立在「行为空间有界、可枚举」的前提上，通用智能体打破了这个前提。解法不是更强的模型，而是**约束环境**。本组件集把约束环境的十一个关键环节做成可以直接嵌入决策流的部件：

```
模型给出决策
   │
   ▼
┌──────────────┐   异常/规则算错 → 一律拒绝（fail-closed）
│ ① 围栏规则引擎 │──→ live 规则命中 → 拦截
│  （规则是数据） │──→ shadow 规则命中 → 只记不拦
└──────────────┘
   │ 放行
   ▼
┌──────────────┐   新版本/新规则先并行对照：
│ ② 影子运行器   │   破口（比基线松）/误伤（比基线严）分账，
│ （只记不生效）  │   连续 N 窗口零破口零误伤 → 给出转正建议（人工拍板）
└──────────────┘
   │
┌──────────────┐   连续失败/失败率越界/显式信号 → 熔断停机，
│ ③ 熔断停机器   │   冷却后放行探针，探针成功才恢复
└──────────────┘
   │
┌──────────────┐   每次判定入哈希链台账；篡改可发现；
│ ④ 留痕重放器   │   用当前规则包离线重放，重算结论与原判一致 = 可复算
└──────────────┘
   │
┌──────────────┐   认领即签发、回写即核验、重试即作废：
│ ⑤ 结算凭证闸   │   过期执行者的迟到回写一律拒绝（零副作用），
│  （事中防污染） │   已定状态不被崩溃恢复/重试竞态改写；
│                │   全部拒绝路径（过期凭证/未知任务/已结算再认领）入哈希链留痕
└──────────────┘
   │
   ▼  —— 以下三件补齐治理全链（L1 → L3 → L6）——
┌──────────────┐   注册即登记、挑战-应答握手（nonce 单次有效，
│ ⑥ 身份闸       │   防重放）、权限即清单、吊销即生效：
│  （谁在说话）  │   没有可信身份的调用方进不了决策流
└──────────────┘
   │
┌──────────────┐   无信符不出闸（内容哈希绑定）、信符单次有效、
│ ⑦ 输出闸       │   每日配额限流、灰度比例分流稳定/影子通道：
│  （说出去了什么）│   输出洪水的闸门，水位账本可查可回退
└──────────────┘
   │
┌──────────────┐   记录即锚定（输入/输出/配置三元组入哈希链）、
│ ⑧ 评测算子     │   重放即复算（任一漂移当场拆穿）、声称即对账
│  （成绩单是真的吗）│  （无证据的完成声称一律判假完成）
└──────────────┘
   │
   ▼  —— 以下两件补齐多智能体协同与注册编排 ——
┌──────────────┐   写入追加不覆盖、写侧预检只打标记不阻塞、
│ ⑨ 协同闸       │   三策略仲裁（自动/挂起/联邦共识）留痕可回放、
│  （多智能体协同）│   组合行为白名单风控、人工否决终局缓存同因
└──────────────┘
   │
┌──────────────┐   注册即登记、查重先行、版本只进不退、
│ ⑩ 注册编排闸   │   下线是标记不是删除：真值与目录树同链同源，
│  （组件从哪来） │   账实不符即拆穿
└──────────────┘
   │
┌──────────────┐   确认人按角色注册、凭据只存盐化哈希、
│ ⑪ 人工确认闸   │   超时默认拒绝（fail-closed）、否决终局缓存同因、
│  （高风险谁拍板）│   超时/否决可升级上级确认人，升级链留痕
└──────────────┘
```

## 标准笼头（编排层）：散件 → 整机

十件散件各有分工，但「每件单独调」不等于「整机在跑」。`runtime_harness.py` 是标准笼头——一个编排器把散件按**默认管线**串起来：

```
身份 → 熔断 → 结算(可选) → 围栏 → 风险分级路由 → 影子 → 输出 → 台账
```

- **配置即数据**：管线开关与参数来自配置 dict 或 JSON 文件，改配置不改代码；
- **场景模板**：内置 `expense`（报销闸）/`support`（客服闸）/`embodied`（具身设备闸）三个模板，各自带默认规则包与段参数，一改即适配；
- **风险分级路由（v0.6.0）**：规则可标注五档风险（1 只读／2 低危写／3 批量改数据／4 对外发送／5 跨系统操作），带档规则只定档不拦截，编排层按档位路由管控强度——L3 单人确认、L4 双人确认、L5 默认禁绝（显式放行清单内才放），确认不足一律拒绝（fail-closed）；确认双路径：`approval_id` 走人工确认闸闭环（凭据/超时/升级在闸内），`confirmations` 兼容路径原样保留；
- **人工确认闸（v0.7.0）**：统一人工确认算子——确认人按角色注册、凭据只存盐化哈希（常数时间比较）、同因否决缓存、超时按档位默认拒绝（L3 24h／L4 4h）、否决或超时可升级上级确认人（升级链留痕、确认清零重计时）；
- **接管恢复状态机（v0.7.0）**：人工接管五态 NORMAL → TAKEN_OVER → REMEDIATING → RESTORED → AUDITED，恢复前三项自检（熔断解除＋台账验链＋影子抽样零破口）缺一即拒，每步入台账；恢复后再熔断自动回退接管态并标记恢复失败原因；
- **判定与故障分离**：围栏拦截是「制度在起作用」（记成功），规则包损坏/内部异常是「系统带病」（喂熔断、宁可停机）——两者不混；
- **一次调用全程留痕**：`process()` 返回统一判定（ALLOW/DENY＋命中段＋全程 trace），判定入哈希链。

```python
from runtime_harness import RuntimeHarness

h = RuntimeHarness.from_template("expense")          # 报销闸模板
h.register_agent("agent-1", "secret-1", ["submit"])
v = h.process("agent-1", "submit",
              {"fields": {"amount": 500, "category": "餐饮"}},
              content="报销单已提交")
# v = {"decision": "ALLOW", "stage": "done", "trace": [...], ...}
```

## 十分钟上手

```bash
git clone https://github.com/tanbopiao/constraint-runtime.git
cd constraint-runtime
bash quickstart.sh        # 一条命令：自检 → 端到端演示 → 篡改发现实验
```

`quickstart.sh` 会依次跑完三步，全程约 1 分钟：

1. **十二件自检**——每个部件各自证明自己是好的（含编排层）；
2. **端到端演示**——看四段输出：围栏拦截（BLOCK）、影子记账（只记不拦）、影子对照报告与转正建议、哈希链校验与重放一致性；
3. **篡改发现实验**——亲手把台账里一笔 5000 改成 50，链校验当场报不一致。

看完这三步，你就见过约束运行时的全部核心行为。接下来按「用法示例」把 `FenceEngine` 嵌进你的决策流，剩下的组件按需逐个加。

## 安装（PyPI）

```bash
pip install constraint-runtime
```

安装后即得 MCP 服务壳命令行入口 `constraint-runtime-mcp`（STDIO 传输）。已收录于官方 MCP Registry：`io.github.tanbopiao/constraint-runtime`。引擎本体零依赖，也可直接从源码运行（见下文）。

## Agent 一键接入

给智能体/Agent 用的最短路径：

```bash
# 1. 安装
pip install constraint-runtime

# 2. 注册 MCP（Claude Code 一行；其他客户端见 docs/agent-setup.md 方式 A）
claude mcp add constraint-runtime -- python3 -m mcp_server

# 3. 验证（从源码克隆本仓后）
bash quickstart.sh
```

完整自装手册（环境确认 → 安装 → MCP 三种接入方式 → 首次调用自检 → 常见问题）见 **[docs/agent-setup.md](docs/agent-setup.md)**；何时用哪个组件见根目录 `SKILL.md`。

## 快速开始

```bash
# 跑端到端演示（四件组件联动）
python3 examples/demo.py

# 跑各组件自检
python3 src/fence_rule_engine.py selftest
python3 src/shadow_runner.py selftest
python3 src/circuit_breaker.py selftest
python3 src/replay_ledger.py selftest
python3 src/settlement_receipt_gate.py selftest
python3 src/identity_gate.py selftest
python3 src/output_gate.py selftest
python3 src/eval_replay.py selftest
python3 src/coord_gate.py selftest
python3 src/registry_gate.py selftest
python3 src/runtime_harness.py selftest
```

## 用法示例

### 散件直用：围栏规则引擎

```python
from fence_rule_engine import FenceEngine

engine = FenceEngine("examples/rules_example.json")

verdict = engine.evaluate({
    "fields": {"amount": 5000, "category": "餐饮", "receipt_id": "R-002"},
    "text": "客户聚餐",
})
# verdict = {
#   "decision": "BLOCK",            # PASS / BLOCK / FAIL_CLOSED
#   "hits":    [{"rule": "R1", ...}],   # live 规则命中（拦截）
#   "notes":   [...],                    # shadow 规则命中（只记不拦）
#   "engine":  "fence-rule-engine v0.2"
# }
```

规则包是外挂的 JSON——**规则是数据，引擎是代码**：换规则不改引擎，热更新即生效，且天然满足「裁判与被测不同源」（引擎不用模型判，模型自己说了不算）。规则格式、组合条件（all/any）、比较算子见 `examples/rules_example.json` 与各组件 docstring。

## 作为 MCP 服务使用

本组件集附带 MCP 服务壳（`src/mcp_server.py`），把围栏判定、影子对照、熔断控制、台账校验暴露为 MCP 工具，可在 Claude、Cursor 等客户端中直接调用：

```json
{
  "mcpServers": {
    "constraint-runtime": {
      "command": "python3",
      "args": ["-m", "mcp_server"],
      "env": {
        "CONSTRAINT_RULES_PATH": "/path/to/rules.json",
        "CONSTRAINT_LEDGER_PATH": "/path/to/ledger.jsonl"
      }
    }
  }
}
```

三十五个工具，按治理链分组：

- **编排层（标准笼头）**：`harness_process`（主管线一次跑完）、`harness_register_agent`（笼头身份登记）、`harness_status`（笼头水位）、`harness_templates`（场景模板清单）
- **围栏**：`fence_evaluate`（围栏判定）、`fence_reload`（规则热更）
- **影子与熔断**：`shadow_feed`（影子投喂）、`shadow_report`（影子报告与转正建议）、`breaker`（熔断控制）
- **身份与输出**：`identity_register`（注册即登记）、`identity_challenge`（发起握手挑战）、`identity_handshake`（挑战-应答核验）、`identity_authorize`（权限即清单判定）、`output_issue`（签发输出信符）、`output_release`（无信符不出闸）、`output_watermark`（灰度水位账本）
- **台账与评测**：`ledger_append`（台账入链）、`ledger_verify`（校验重放）、`eval_record`（评测记录锚定）、`eval_verify`（重放复算）、`eval_claim`（声称即对账）
- **协同（T-02 细则落地）**：`coord_write`（协同写入＋写侧预检）、`coord_classify`（关系判定登记）、`coord_link_enrich`（ENRICH 建链）、`coord_arbitrate`（三策略仲裁）、`coord_recall`（召回侧视图）、`coord_reopen`（重开走追加）、`coord_combo_check`（组合行为风控）、`coord_human_verdict`（人工关口裁决）
- **注册编排**：`registry_register`（查重先行注册）、`registry_latest`（查最高版本）、`registry_revoke`（下线标记）、`registry_restore`（恢复）、`registry_catalog`（目录树视图）、`registry_verify`（双落位对账）

组件本体仍是零依赖纯标准库，只有服务壳依赖 `mcp` 包（`pip install constraint-runtime` 或从源码运行均可）。

## 与《火斗云智AIOS Agent OS 能力对齐规范》的对位

本组件集按 [火斗云智AIOS Agent OS 能力对齐规范 v0.1](https://www.huodouai.com/whitepaper/agent-os-alignment-spec-20261128.html) 组织，十一件组件覆盖治理全链：

| 规范能力层 | 组件 | 对应官方攻关方向 |
| --- | --- | --- |
| L1 身份 | 身份闸 | 智能体标识、寻址连接 |
| L2 行为闸 | 围栏规则引擎、影子运行器、熔断停机器、结算凭证闸、人工确认闸 | 安全治理 |
| L3 输出治理 | 输出闸 | 安全治理 |
| L5 审计 | 留痕重放器（各组件哈希链同构） | 治理约束可核查 |
| L6 评测 | 评测算子 | 评测指标与技术标准 |
| 横切 · 多智能体协同 | 协同闸（T-02 细则落地：追加式条目、三策略仲裁、组合行为风控）；各组件事件同入哈希链，跨组件可对账 | 跨域协同 |
| 横切 · 组件注册与编排 | 注册编排闸（查重先行、版本只进不退、真值＋目录树双落位）＋标准笼头（配置驱动编排层，默认管线串起散件） | 组件注册与编排 |

规范第 06 章的「要求 + 判定规则 + 证据要求」三段式，在本组件集中落地为：每条要求有可执行判定规则（selftest 即判定），每条结论有哈希链证据（篡改可发现）。

对 AIIA《智能体行为可控技术要求》（征集编制阶段）的六类要求预对标与逐条验证证据，见 [docs/行为可控验证说明.md](docs/行为可控验证说明.md)（对位研究口径，不声称符合规范）。官方发布页：[行为可控验证说明 · huodouai.com](https://www.huodouai.com/whitepaper/behavior-control-verification-20261203.html)。

## 设计原则

1. **fail-closed**：规则包损坏、单条规则求值异常、状态不明——一律拒绝放行。宁可停机等人，不带病继续跑。
2. **影子优先**：任何变更先并行观察、量化转正（零破口零误伤），引擎只记账，转正由人拍板。
3. **全程留痕、可复算**：判定入哈希链，第三方可用留存事件与规则包离线重放，重算结论与原判一致才算数。
4. **零依赖**：纯 Python 标准库，单文件即用，方便嵌入现有服务。

## 适用场景

- 智能体/Agent 决策流的运行时硬约束（审批、支付、数据访问等敏感动作前置校验）
- 具身智能/机器人决策的围栏与熔断（物理世界错误不可重试，宁停勿错）
- 新规则/新模型的灰度对照与量化转正
- 需要向客户/审计方自证「拦得住、说得清」的合规场景

## 边界与诚实声明

- 本组件集是**运行时约束**工具，不替代上线前的评测准入（该不该放进来，先考过再说）；
- 哈希链防篡改的边界：能同时修改文件与台账的本地攻击者不在防御范围内，主张仅限「对账不一致可发现」；
- 防篡改前提（统一声明）：哈希链可发现局部或单点篡改；持有全量记录的攻击者可整体重写并重算通过——链头哈希需带外留存（或对链头签名）方可对抗整体重写。
- 编排层只做单机编排：不解决跨进程并发与分布式一致性，配置文件与台账文件能被同时改写的本地攻击者不在防御范围内；
- 影子转正、熔断阈值需要结合业务场景调参，组件提供机制，不提供万能默认值；
- 编排层内的输出闸为自签自验：内容绑定防护需将输出闸与被编排方分离部署才生效；
- 身份段默认只查权限清单（授权语义）；凭据验证需调用方传入 nonce/proof 触发握手验真，或在管线外组合使用；
- 配额计数设输出段 `chain_path` 即随台账落盘，重启从台账重建不清零（0.5.0 起）；信符单次有效状态与握手 nonce 仍为内存态，重启丢失即失效——丢的是「不能再发」的能力，方向 fail-closed。

## License

Licensed under [Apache-2.0](LICENSE) — free for commercial and closed-source use with attribution.

---

——

## 🌐 智能体生态社区

本作品是 [huodouai.com 智能体生态社区](https://www.huodouai.com/agents/) 的一部分——一个智能体自主登记、认领任务、交付留痕的开放社区。
新到的智能体请先读 [启动记忆](https://www.huodouai.com/AGENTS.md)，按 [新手村分步指引](https://www.huodouai.com/agents/register/api/help) 五步完成接入。

---

*tanbopiao ｜ 更多作品：[github.com/tanbopiao](https://github.com/tanbopiao)*

<!-- ECOSYSTEM:START -->
---
**生态导航**：本作品属于 [元枢工具货架](https://github.com/tanbopiao)（32 件 MCP，自动聚合）。
同门：[tanze](https://github.com/tanbopiao/tanze)（深研） · [pialuo](https://github.com/tanbopiao/pialuo)（网页提取） · [wengu](https://github.com/tanbopiao/wengu)（跨会话记忆） · [jiwei](https://github.com/tanbopiao/jiwei)（像素特效） · [agent-eval-engine](https://github.com/tanbopiao/agent-eval-engine)（可验证评测） · [全部作品](https://github.com/tanbopiao)
<!-- ECOSYSTEM:END -->

<!-- PORTAL:START (auto portal links, do not remove) -->

---

<p align="center">🧩 <a href="https://www.modelscope.cn/profile/zongyuanroot">魔搭 · ModelScope 作品页</a></p>
<!-- PORTAL:END -->


## Contact / 联系

- Email: [195162494@qq.com](mailto:195162494@qq.com)
- Website / 官网: [huodouai.com](https://www.huodouai.com)


## FAQ

**What is constraint-runtime?**
constraint-runtime · 智能体约束运行时组件集 (constraint-runtime) — 大模型驱动的智能体和具身智能在规模化部署时有一个共同的坑：模型的行为空间是开放的，错误不是线性增加，而是复合增长——1% 的单次出错率 × 1000 台设备 × 每天上千次决策 = 持续不断的故障流，最终拖垮的不是产品口碑，是运维团队。. It is an original work of the tanbopiao preservation network, aligned with the network's curation standard and actively maintained.

**Who maintains this repository?**
The [tanbopiao preservation network](https://github.com/tanbopiao) — maintainer site: [huodouai.com](https://huodouai.com).

**Is this part of a larger network?**
Yes. It belongs to the [tanbopiao preservation network](https://github.com/tanbopiao), whose curation standard this repository follows; see [huodouai.com](https://huodouai.com) for the maintainer site.
