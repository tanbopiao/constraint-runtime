---
name: constraint-runtime
description: 智能体约束运行时组件集：围栏规则引擎、影子运行器、熔断停机器、留痕重放器、结算凭证闸、身份闸、输出闸、评测算子、协同闸、注册编排闸、人工确认闸＋标准笼头编排层。纯标准库零依赖，fail-closed，判定入哈希链可复算。
---

# 规矩 · 约束运行时组件集

当需要给 AI 智能体/具身智能的决策流加约束护栏时使用：模型给出决策后先过约束环境再执行——身份可信、围栏拦截、风险分级、影子对照、输出限流、全程留痕，异常一律拒绝（fail-closed）。

## 用法

```bash
# 安装（PyPI）
pip install constraint-runtime

# 或从源码：一条命令看全部核心行为（约 1 分钟）
bash quickstart.sh   # 十二件自检 → 端到端演示 → 篡改发现实验
```

安装后即得 MCP 服务壳入口 `constraint-runtime-mcp`（STDIO 传输），已收录于官方 MCP Registry：`io.github.tanbopiao/constraint-runtime`。引擎本体零第三方依赖，可直接从源码运行。

Python 侧把散件嵌进决策流：

```python
from fence_rule_engine import FenceEngine      # 围栏：规则是数据，live 拦截 / shadow 只记
from replay_ledger import ReplayLedger         # 台账：哈希链，篡改可发现，重放可复算
from circuit_breaker import CircuitBreaker     # 熔断：连续失败停机，探针成功才恢复
```

或直接用标准笼头把十件散件按默认管线串起来（身份 → 熔断 → 结算 → 围栏 → 风险分级路由 → 影子 → 输出 → 台账）：

```python
from runtime_harness import RuntimeHarness

h = RuntimeHarness.from_template("expense")          # 报销闸模板（另有 support/embodied）
h.register_agent("agent-1", "secret-1", ["submit"])
v = h.process("agent-1", "submit",
              {"fields": {"amount": 500, "category": "餐饮"}},
              content="报销单已提交")
# v = {"decision": "ALLOW", "stage": "done", "trace": [...], ...}
```

架构逻辑见 ARCHITECTURE.md，路线图见 ROADMAP.md。

## 输出说明

- `quickstart.sh`：三步——每件部件自检证明自己是好的；端到端演示看围栏拦截、影子记账、转正建议、验链与重放一致；篡改实验把账里一笔 5000 改成 50，验链当场报不一致；
- `process()` 判定：统一返回 ALLOW/DENY＋命中段＋全程 trace，判定入哈希链；
- 拦截语义：围栏拦截是「制度在起作用」（记成功）；规则包损坏/内部异常是「系统带病」（喂熔断，宁可停机）——两者不混；
- 拒绝路径全量入链：过期凭证、未知任务、确认不足、越权调用均可回放审计。
