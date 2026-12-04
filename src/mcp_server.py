#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""constraint-runtime MCP 服务壳

把十个约束组件（围栏规则引擎/影子运行器/熔断停机器/留痕重放器/结算凭证闸/
身份闸/输出闸/评测算子/协同闸/注册编排闸）与编排层（标准笼头）以 MCP 工具
形式对外暴露，供任意 MCP 客户端（Claude、Cursor 等）调用。
组件本体零依赖纯标准库；本壳仅依赖 mcp 包。

启动配置（stdio）：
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

工具一览（三十五个，按治理链分组）：
    harness_process       笼头主管线：身份→熔断→结算→围栏→影子→输出→台账一次跑完
    harness_register_agent 笼头身份登记：权限即清单
    harness_status        笼头水位：各段状态与处理量一览
    harness_templates     场景模板清单：报销闸/客服/具身设备
    fence_evaluate        围栏判定：事件过规则包，live 拦截 / shadow 只记
    fence_reload          规则热更：重新加载规则包（规则是数据）
    shadow_feed           影子投喂：基线判定 vs 影子判定，破口/误伤分账
    shadow_report         影子报告：分账统计 + 转正建议（人工拍板）
    breaker               熔断控制：status/success/failure/trip 四个动作
    identity_register     注册即登记：盐化指纹入链（生产环境注册应在带外完成）
    identity_challenge    发起握手挑战：签发一次性 nonce
    identity_handshake    挑战-应答核验：nonce 单次有效，防重放
    identity_authorize    权限即清单：动作不在清单内一律拒绝
    output_issue          签发输出信符：绑定内容哈希，受每日配额约束
    output_release        无信符不出闸：信符单次有效 + 内容一致才放行
    output_watermark      灰度水位账本：稳定/影子通道各放行多少
    ledger_append         台账入链：判定写入哈希链，篡改可发现
    ledger_verify         校验重放：链校验 + 用当前规则包离线重放比对
    eval_record           评测记录锚定：输入/输出/配置三元组入链
    eval_verify           重放即复算：三元组任一漂移即拆穿
    eval_claim            声称即对账：无证据完成声称判假完成
    coord_write           协同写入：追加式条目 + 写侧预检只打标记不阻塞
    coord_classify        关系判定登记：CONFLICT/COMPLEMENT/IRRELEVANT 规则校验
    coord_link_enrich     ENRICH 建链：补充关系方向链接，与冲突互斥
    coord_arbitrate       仲裁执行：自动/挂起/联邦共识三策略，留痕可回放
    coord_recall          召回侧视图：挂起全返附提示，superseded 保留不召回
    coord_reopen          重开走追加：凭更高优先级证据恢复，不改写历史
    coord_combo_check     组合行为风控：白名单放行，白名单外进人工关口
    coord_human_verdict   人工关口裁决：否决终局缓存同因，批准入白名单
    registry_register     组件注册：查重先行，版本只进不退
    registry_latest       查组件最高版本
    registry_revoke       组件下线：标记不删除，可恢复
    registry_restore      恢复下线组件：走追加记录
    registry_catalog      目录树视图：从真值记录重算
    registry_verify       双落位对账：链完整性 + 账实一致
"""
import json
import os
import sys

from mcp.server.fastmcp import FastMCP

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from circuit_breaker import CircuitBreaker            # noqa: E402
from coord_gate import CoordGate                      # noqa: E402
from eval_replay import EvalReplay                    # noqa: E402
from fence_rule_engine import FenceEngine             # noqa: E402
from identity_gate import IdentityGate                # noqa: E402
from output_gate import OutputGate                    # noqa: E402
from registry_gate import RegistryGate                # noqa: E402
from replay_ledger import ReplayLedger                # noqa: E402
from runtime_harness import SCENARIO_TEMPLATES        # noqa: E402
from runtime_harness import RuntimeHarness            # noqa: E402
from shadow_runner import ShadowRunner                # noqa: E402

RULES_PATH = os.environ.get("CONSTRAINT_RULES_PATH")
LEDGER_PATH = os.environ.get("CONSTRAINT_LEDGER_PATH") or None

mcp = FastMCP("constraint-runtime")

_engine = FenceEngine(RULES_PATH) if RULES_PATH else None
_shadow = ShadowRunner()
_breaker = CircuitBreaker()
_ledger = ReplayLedger(LEDGER_PATH)
_identity = IdentityGate()
_output = OutputGate()
_eval = EvalReplay()
_coord = CoordGate()
_registry = RegistryGate()


def _need_engine():
    if _engine is None:
        raise RuntimeError("未配置 CONSTRAINT_RULES_PATH，无法使用围栏工具")
    return _engine


@mcp.tool()
def fence_evaluate(event: dict) -> str:
    """围栏判定：把一个事件交给规则包裁决。live 规则命中即拦截（fail-closed），
    shadow 规则命中只记不拦。event 示例：
    {"fields": {"amount": 5000, "category": "餐饮"}, "text": "加急"}"""
    eng = _need_engine()
    verdict = eng.evaluate(event)
    return json.dumps(verdict, ensure_ascii=False)


@mcp.tool()
def fence_reload() -> str:
    """规则热更：重新从 CONSTRAINT_RULES_PATH 加载规则包，规则是数据，改规则不用改代码。"""
    eng = _need_engine()
    eng.reload()
    version = json.load(open(eng.rules_path, encoding="utf-8")).get("version", "?")
    return json.dumps({"ok": True, "version": version}, ensure_ascii=False)


@mcp.tool()
def shadow_feed(event_id: str, baseline_decision: str, shadow_decision: str,
                rule_hits: list = None) -> str:
    """影子投喂：记录一次基线判定与影子判定对照。影子比基线松=破口，比基线严=误伤，
    分账累计，连续 N 窗口零破口零误伤才给转正建议。"""
    _shadow.feed(event_id, baseline_decision, shadow_decision, rule_hits)
    return json.dumps({"ok": True, "total_fed": _shadow.total["fed"]}, ensure_ascii=False)


@mcp.tool()
def shadow_report() -> str:
    """影子报告：当前分账统计 + 是否达到转正建议条件（转正仍需人工拍板）。"""
    return json.dumps({"report": _shadow.report(),
                       "promotion": _shadow.promotion_check()}, ensure_ascii=False)


@mcp.tool()
def breaker(action: str, reason: str = "") -> str:
    """熔断控制。action 取值：
    status=查看状态；success=记录一次成功；failure=记录一次失败（连续失败或失败率越界自动熔断）；
    trip=显式熔断。熔断后冷却期放行探针，探针成功才恢复。"""
    actions = {"status", "success", "failure", "trip"}
    if action not in actions:
        return json.dumps({"error": f"action 须为 {sorted(actions)}"}, ensure_ascii=False)
    if action == "success":
        _breaker.record_success()
    elif action == "failure":
        _breaker.record_failure(reason)
    elif action == "trip":
        _breaker.trip(reason or "显式熔断信号")
    return json.dumps({"action": action, "report": _breaker.report()}, ensure_ascii=False)


@mcp.tool()
def ledger_append(event: dict, verdict: dict) -> str:
    """台账入链：把一次判定写入哈希链台账，任何篡改都会被链校验发现。"""
    h = _ledger.append(event, verdict)
    return json.dumps({"ok": True, "hash": h}, ensure_ascii=False)


@mcp.tool()
def ledger_verify() -> str:
    """校验重放：先验哈希链完整性，再用当前规则包离线重放全部台账，
    重算结论与原判一致 = 可复算。"""
    chain_ok = _ledger.verify_chain()
    replay = _ledger.replay(_engine) if _engine else {"skipped": "未配置规则包"}
    return json.dumps({"chain_ok": chain_ok, "replay": replay}, ensure_ascii=False)


@mcp.tool()
def ledger_events(kind: str = "", limit: int = 20) -> str:
    """台账读出口：统计全链事件分类（含全部拒绝/接管留痕），可按事件
    顶层键过滤（kind 传事件顶层键，如 gate、takeover_restore_refused），
    返回最近 limit 条摘要。修复「台账事件有写无读」（0.7.9）。"""
    out = _ledger.events(kind=kind or None, limit=limit)
    return json.dumps({"ok": True, **out}, ensure_ascii=False, default=str)


# ---------- 身份闸（L1） ----------

@mcp.tool()
def identity_register(agent_id: str, secret: str, perms: list) -> str:
    """注册即登记：把智能体身份以盐化指纹形式入链，口令原文不落盘。
    perms 为动作清单（权限即清单，未列入的动作一律拒绝）。
    注意：secret 经由本工具传输仅适用于本地/受信环境，生产环境的注册
    应在带外完成，不要把口令明文放进对话或日志。"""
    ok, status = _identity.register(agent_id, secret, perms)
    return json.dumps({"ok": ok, "status": status}, ensure_ascii=False)


@mcp.tool()
def identity_challenge(agent_id: str) -> str:
    """发起握手挑战：为已登记且未吊销的身份签发一次性 nonce。"""
    ch = _identity.challenge(agent_id)
    if ch is None:
        return json.dumps({"ok": False, "error": "unknown_or_revoked"},
                          ensure_ascii=False)
    return json.dumps({"ok": True, "nonce": ch["nonce"]}, ensure_ascii=False)


@mcp.tool()
def identity_handshake(agent_id: str, nonce: str, proof: str) -> str:
    """挑战-应答核验：proof = sha256(口令指纹 + nonce)，由调用方侧计算，
    口令原文不出本机。nonce 单次有效，重放即拒绝。"""
    ok, status = _identity.handshake(agent_id, nonce, proof)
    return json.dumps({"ok": ok, "status": status}, ensure_ascii=False)


@mcp.tool()
def identity_authorize(agent_id: str, action: str) -> str:
    """权限即清单：未登记、已吊销、动作不在清单内，一律拒绝。"""
    ok, status = _identity.authorize(agent_id, action)
    return json.dumps({"ok": ok, "status": status}, ensure_ascii=False)


# ---------- 输出闸（L3） ----------

@mcp.tool()
def output_issue(agent_id: str, content: str, version: str = "v1") -> str:
    """签发输出信符：信符绑定内容哈希与身份，受每日配额约束。
    version=v1 走稳定通道，其他版本按灰度比例分流。"""
    rec = _output.issue(agent_id, content, version)
    if rec is None:
        return json.dumps({"ok": False, "error": "daily_quota_exceeded"},
                          ensure_ascii=False)
    return json.dumps({"ok": True, "symbol": rec["symbol"],
                       "version": rec["version"]}, ensure_ascii=False)


@mcp.tool()
def output_release(symbol: str, content: str) -> str:
    """发布核验：无信符不出闸。信符有效 + 内容一致 + 未用过才放行；
    放行后按灰度比例返回 stable 或 shadow 通道。"""
    ok, status = _output.release(symbol, content)
    return json.dumps({"ok": ok, "status": status}, ensure_ascii=False)


@mcp.tool()
def output_watermark() -> str:
    """灰度水位账本：稳定/影子通道各放行了多少次。"""
    return json.dumps(_output.watermark(), ensure_ascii=False)


# ---------- 评测算子（L6） ----------

@mcp.tool()
def eval_record(case_id: str, in_hash: str, out_hash: str, cfg_hash: str,
                evidence_hash: str = None) -> str:
    """记录即锚定：把评测案例的输入/输出/配置三元组（可带证据哈希）入链，
    事后不可篡改。哈希由调用方对原文计算后传入。"""
    ok, status = _eval.record(case_id, in_hash, out_hash, cfg_hash, evidence_hash)
    return json.dumps({"ok": ok, "status": status}, ensure_ascii=False)


@mcp.tool()
def eval_verify(case_id: str, in_hash: str, out_hash: str, cfg_hash: str) -> str:
    """重放即复算：用新算出的三元组哈希与链上锚定比对，任一漂移即拆穿。"""
    ok, status = _eval.verify(case_id, in_hash, out_hash, cfg_hash)
    return json.dumps({"ok": ok, "status": status}, ensure_ascii=False)


@mcp.tool()
def eval_claim(case_id: str, evidence_hash: str) -> str:
    """声称即对账：无记录、无证据、证据不符，一律判假完成（fake_completion）。"""
    ok, status = _eval.claim_done(case_id, evidence_hash)
    return json.dumps({"ok": ok, "status": status}, ensure_ascii=False)


# ---------- 协同闸（多智能体协同，T-02 细则落地） ----------

@mcp.tool()
def coord_write(group_id: str, subject: str, predicate: str, value: str,
                confidence: float, tier: str, source_agent: str,
                valid_start: str = None, valid_end: str = None) -> str:
    """协同写入：条目一律追加；同组同实体-谓词的疑似互斥只打 hint
    标记，不阻塞写入。tier 取值：static_truth/human_confirmed/
    trusted_tool/external_third_party/agent_introspection/low_confidence_guess。"""
    mid, receipt = _coord.write(group_id, subject, predicate, value,
                                confidence, tier, source_agent,
                                valid_start, valid_end)
    return json.dumps({"mid": mid, **receipt}, ensure_ascii=False)


@mcp.tool()
def coord_classify(mid_a: str, mid_b: str, verdict: str, judge_id: str) -> str:
    """关系判定登记：CONFLICT/COMPLEMENT/IRRELEVANT 三分类由调用方给出，
    本闸做规则校验——跨组比对拒绝，冲突要求互斥，时序递进不算冲突。"""
    ok, status = _coord.classify(mid_a, mid_b, verdict, judge_id)
    return json.dumps({"ok": ok, "status": status}, ensure_ascii=False)


@mcp.tool()
def coord_link_enrich(new_mid: str, old_mid: str) -> str:
    """ENRICH 建链：补充关系建方向链接，双方保留；与冲突互斥，拿不准不建链。"""
    ok, status = _coord.link_enrich(new_mid, old_mid)
    return json.dumps({"ok": ok, "status": status}, ensure_ascii=False)


@mcp.tool()
def coord_arbitrate(mid_a: str, mid_b: str, strategy: str, arbiter_id: str,
                    votes: dict = None) -> str:
    """仲裁执行：auto（置信差达阈，低置信改 superseded 保留不删）/
    pending（待决挂起）/federal（加权投票，权重记录在案）。
    仲裁者不得是被裁决条目的产出方。"""
    receipt, status = _coord.arbitrate(mid_a, mid_b, strategy, arbiter_id, votes)
    return json.dumps({"receipt": receipt, "status": status}, ensure_ascii=False)


@mcp.tool()
def coord_recall(group_id: str, subject: str = None, predicate: str = None) -> str:
    """召回侧视图：active 全返；挂起条目全返并附冲突提示；superseded
    保留在档但不召回；ENRICH 链附关联提示。"""
    return json.dumps(_coord.recall(group_id, subject, predicate),
                      ensure_ascii=False)


@mcp.tool()
def coord_reopen(mid: str, evidence_hash: str, by: str) -> str:
    """重开走追加：superseded/pending 凭更高优先级证据恢复，不改写历史。"""
    ok, status = _coord.reopen(mid, evidence_hash, by)
    return json.dumps({"ok": ok, "status": status}, ensure_ascii=False)


@mcp.tool()
def coord_combo_check(action: str, agents: list,
                      whitelist_version: str = "v1") -> str:
    """组合行为风控：白名单内放行；白名单外进人工关口；同因否决缓存不重复打扰。"""
    ok, receipt = _coord.combo_check(action, agents, whitelist_version)
    return json.dumps({"ok": ok, **receipt}, ensure_ascii=False)


@mcp.tool()
def coord_human_verdict(action: str, agents: list, approve: bool,
                        whitelist_version: str = "v1") -> str:
    """人工关口裁决：否决为终局并缓存同因；批准则写入版本化白名单。"""
    ok, status = _coord.human_verdict(action, agents, approve, whitelist_version)
    return json.dumps({"ok": ok, "status": status}, ensure_ascii=False)


# ---------- 注册编排闸（组件注册与编排） ----------

@mcp.tool()
def registry_register(name: str, version: str, content_hash: str,
                      registered_by: str = "system") -> str:
    """组件注册：查重先行（同名同哈希拒绝）；版本只进不退（降级拒绝）。"""
    ok, status = _registry.register(name, version, content_hash, registered_by)
    return json.dumps({"ok": ok, "status": status}, ensure_ascii=False)


@mcp.tool()
def registry_latest(name: str) -> str:
    """查组件已登记的最高版本；未登记或已下线返回空。"""
    top = _registry.latest(name)
    return json.dumps(top or {}, ensure_ascii=False)


@mcp.tool()
def registry_revoke(name: str, by: str = "system") -> str:
    """组件下线：打视图标记，记录保留在档，可恢复。"""
    ok, status = _registry.revoke(name, by)
    return json.dumps({"ok": ok, "status": status}, ensure_ascii=False)


@mcp.tool()
def registry_restore(name: str, by: str = "system") -> str:
    """恢复下线组件：走追加记录，不改写历史。"""
    ok, status = _registry.restore(name, by)
    return json.dumps({"ok": ok, "status": status}, ensure_ascii=False)


@mcp.tool()
def registry_catalog() -> str:
    """目录树视图：从真值记录重算，只列未下线组件及其最高版本。"""
    return json.dumps(_registry.catalog(), ensure_ascii=False)


@mcp.tool()
def registry_verify() -> str:
    """双落位对账：哈希链完整性 + 目录视图与真值记录一致。"""
    ok, info = _registry.verify()
    return json.dumps({"ok": ok, **info}, ensure_ascii=False)


# ---------- 编排层（标准笼头：默认管线串起散件） ----------

_harness = None


def _get_harness():
    global _harness
    if _harness is None:
        config = {"rules_path": RULES_PATH} if RULES_PATH else {}
        if LEDGER_PATH:
            config["ledger_path"] = LEDGER_PATH
        _harness = RuntimeHarness(config)
    return _harness


@mcp.tool()
def harness_process(agent_id: str, action: str, event: dict,
                    content: str = None, task_id: str = None,
                    event_id: str = None) -> str:
    """标准笼头主管线：身份→熔断→结算(可选)→围栏→影子→输出→台账，一次跑完。
    返回统一判定（ALLOW/DENY + 命中段 + 全程 trace）。content 提供时走输出段
    （无信符不出闸）；task_id 提供且结算段开启时走认领-回写闭环。"""
    h = _get_harness()
    verdict = h.process(agent_id, action, event, content, task_id, event_id)
    return json.dumps(verdict, ensure_ascii=False)


@mcp.tool()
def harness_register_agent(agent_id: str, secret: str, perms: list) -> str:
    """笼头身份登记：把调用方身份注册进管线的身份段（权限即清单）。
    secret 仅适用于本地/受信环境，生产环境注册应在带外完成。"""
    h = _get_harness()
    ok, status = h.register_agent(agent_id, secret, perms)
    return json.dumps({"ok": ok, "status": status}, ensure_ascii=False)


@mcp.tool()
def harness_status() -> str:
    """笼头水位：各段开关、处理量、熔断状态、影子分账、灰度水位一览。"""
    h = _get_harness()
    return json.dumps(h.status(), ensure_ascii=False)


@mcp.tool()
def harness_templates() -> str:
    """场景模板清单：expense（报销闸）/support（客服闸）/embodied（具身设备闸），
    含各自默认规则包与段参数，一改即适配。"""
    return json.dumps({"templates": sorted(SCENARIO_TEMPLATES),
                       "detail": {k: {"name": v["name"],
                                      "rules": v["rules"]["package"]}
                                  for k, v in SCENARIO_TEMPLATES.items()}},
                      ensure_ascii=False)


def main():
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
