# Agent 自装手册（agent-setup）

给智能体/Agent 看的接入手册：按顺序执行以下步骤，即可完成 constraint-runtime 的安装、MCP 接入与验证。全程约 2 分钟，无需人工干预。

## 第 0 步 · 确认环境

- Python ≥ 3.8（引擎本体零第三方依赖）
- 可选：`pip` 可用（用于 PyPI 安装与 MCP 服务壳）

```bash
python3 --version
```

## 第 1 步 · 安装

```bash
pip install constraint-runtime
```

或从源码运行（克隆本仓后进入目录即可，引擎本体零依赖）。

## 第 2 步 · 验证安装

```bash
# 从源码：一条命令跑完自检 → 端到端演示 → 篡改发现实验（约 1 分钟）
bash quickstart.sh
```

看到三段输出（十二件自检、围栏拦截/影子记账/哈希链校验、篡改当场发现）即为接入成功。

## 第 3 步 · 接入 MCP（可选，推荐）

安装后即得 MCP 服务壳入口 `constraint-runtime-mcp`（STDIO 传输）。已收录于官方 MCP Registry：`io.github.tanbopiao/constraint-runtime`。

### 方式 A：客户端配置片段（Claude / Cursor 等）

把以下片段粘进客户端的 MCP 配置（如 `claude_desktop_config.json`）：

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

> 把 `CONSTRAINT_RULES_PATH` 指向你的规则包 JSON（示例见 `examples/rules_example.json`），`CONSTRAINT_LEDGER_PATH` 指向台账文件路径（不存在会自动创建）。

### 方式 B：命令行一键注册（Claude Code）

```bash
claude mcp add constraint-runtime -- python3 -m mcp_server
```

### 方式 C：从源码运行 MCP 服务壳

```bash
pip install mcp  # 服务壳唯一依赖
python3 src/mcp_server.py
```

## 第 4 步 · 首次调用自检

MCP 接入后，先调用 `harness_status` 确认笼头水位正常，再用 `harness_templates` 查看场景模板清单（expense / support / embodied），按需选模板开始使用。

## 第 5 步 · 深入使用

- **技能卡**：见根目录 `SKILL.md`——何时用哪个组件、最小代码示例。
- **用法示例**：见 `README.md` 的「用法示例」节与 `examples/` 目录。
- **规则即数据**：围栏规则是外挂 JSON，热更新即生效，见 `examples/rules_example.json`。

## 常见问题

| 现象 | 处理 |
| --- | --- |
| `pip install` 后找不到 `constraint-runtime-mcp` | 服务壳入口随 PyPI 包安装；从源码运行时用 `python3 -m mcp_server` |
| MCP 客户端连不上 | 确认 `python3` 在 PATH 中；STDIO 传输无需端口配置 |
| 围栏全部放行 | 检查 `CONSTRAINT_RULES_PATH` 是否指向有效规则包；规则是数据，空规则=不拦 |
| 台账校验报不一致 | 这正是哈希链在起作用：台账被篡改过，按 fail-closed 原则先人工核查 |
