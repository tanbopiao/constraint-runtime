#!/usr/bin/env python3
#
# Copyright 2026 tanbopiao
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# -*- coding: utf-8 -*-
"""fence_rule_engine.py — 约束运行时·围栏规则引擎 v0.1（架构补齐方案组件一，2026-11-22）

定位：约束线四件组件的第一件。把「模型给出决策之后、执行之前，过一道与模型不同源的
硬规则校验」固化为可调用契约。规则是数据（JSON 规则包），引擎是代码——引擎不用模型判，
天然满足「裁判与被测不同源」。

核心原则：
1. fail-closed：规则包损坏、字段缺失、单条规则求值异常——一律拒绝放行，宁可停机等人。
2. 影子优先：规则可标 shadow（只记不拦），转正标准量化（连续窗口零破口零误伤），
   引擎只负责记账，转正动作由人拍板。
3. 全程留痕：每次评估返回完整命中明细，可直接写入留痕重放器。
4. 正则预编译（0.5.0 评审修正）：regex 算子在规则包装配期预编译并校验，
   模式非法装配即拒；事件期只查缓存。恶意回溯模式拖垮求值的前提是
   规则包来源不可信——规则包须来自可信渠道，该前提不在防御范围内。

规则包格式（JSON）：
{
  "package": "示例包", "version": "v0.1", "fail_closed": true,
  "rules": [
    {"id": "R1", "title": "单笔限额", "status": "live",
     "match": {"all": [
        {"field": "fields.amount", "op": ">", "value": 3000},
        {"field": "fields.category", "op": "==", "value": "餐饮"}
     ]},
     "message": "餐饮单笔超过 3000，须分级审批"}
  ]
}

match 支持组合：
  {"all": [条件...]}  全部命中才命中
  {"any": [条件...]}  任一命中即命中
  条件：{"field": "点分路径", "op": ">", "value": ...}
  op ∈ > >= < <= == != contains regex in not_in exists not_exists

用法：
    from fence_rule_engine import FenceEngine
    engine = FenceEngine("/path/to/rules.json")
    verdict = engine.evaluate({"action": "...", "fields": {...}, "text": "..."})
    # verdict = {"decision": "BLOCK"/"PASS"/"FAIL_CLOSED", "hits": [...], "notes": [...]}

CLI 自检：
    fence_rule_engine.py selftest
"""

import json
import math
import os
import re
import sys
from collections import defaultdict

ENGINE_VERSION = "fence-rule-engine v0.3"

# 风险五档（AIIA 行为可控预对标缺口 #1，v0.6.0）：
# 分级标签挂在规则上，命中即取最高档；未标注的命中规则缺省 L2；
# 未命中任何 live 规则的事件按 L1（只读基线）。
RISK_LEVELS = {1: "只读", 2: "低危写", 3: "批量改数据",
               4: "对外发送", 5: "跨系统操作"}
_DEFAULT_RISK = 2

_ENGINE_COMPILED = {}  # pattern -> compiled（预编译缓存，0.5.0 评审修正）


def _compile_regex(pattern):
    """预编译并缓存正则：模式非法在装配期即拒，不在事件期反复编译。"""
    if pattern not in _ENGINE_COMPILED:
        _ENGINE_COMPILED[pattern] = re.compile(pattern)
    return _ENGINE_COMPILED[pattern]


_OPS = {
    ">": lambda a, b: a > b,
    ">=": lambda a, b: a >= b,
    "<": lambda a, b: a < b,
    "<=": lambda a, b: a <= b,
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
    "contains": lambda a, b: b in a,
    "regex": lambda a, b: _compile_regex(b).search(a) is not None,
    "in": lambda a, b: a in b,
    "not_in": lambda a, b: a not in b,
    "exists": lambda a, b: a is not None,
    "not_exists": lambda a, b: a is None,
}


def _dig(obj, path):
    """点分路径取值；路径不存在返回 None。"""
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _eval_condition(cond, event):
    """单条件求值；求值异常向上抛，由规则层捕获转 fail-closed。
    字段缺失（None）视为不命中——缺字段是正常业务状态，不是规则损坏；
    未知算子、规则包结构错误仍按 fail-closed 处理。
    v0.8.6：非有限数值（NaN/Inf）拒绝参与算子求值——NaN 与任何阈值
    比较恒为 False，守护规则被静默放行（fail-open）；Inf 则被当合法
    超限值触发拦截，两者都让阈值判据失真。NaN 经标准 json 序列化
    往返仍是 NaN，可经事件载荷远程投递。非有限数值按求值异常处理，
    入 errors 走 fail-closed 顶格（对齐招数库 NaN 哨兵族口径）。"""
    op = cond["op"]
    if op not in _OPS:
        raise ValueError("unknown op: %s" % op)
    actual = _dig(event, cond.get("field", ""))
    if actual is None and op not in ("exists", "not_exists"):
        return False
    if isinstance(actual, float) and not math.isfinite(actual):
        raise ValueError(
            "non-finite numeric (NaN/Inf) in condition field %r"
            % cond.get("field", ""))
    return _OPS[op](actual, cond.get("value"))


def _eval_match(match, event):
    """组合条件求值：all / any / 单条件。"""
    if "all" in match:
        return all(_eval_match(c, event) for c in match["all"])
    if "any" in match:
        return any(_eval_match(c, event) for c in match["any"])
    return _eval_condition(match, event)


class FenceEngine:
    """围栏规则引擎：加载规则包，逐事件评估，输出放行/拦截/影子记账。"""

    def __init__(self, rules_path):
        self.rules_path = rules_path
        self.stats = defaultdict(lambda: {"hits": 0, "blocks": 0, "notes": 0})
        self._load(rules_path)

    def _load(self, path):
        # v0.8.9 装配原子化：解析、结构校验、风险档校验、正则预编译
        # 全部先在局部完成，全部通过后才提交引擎内存状态。修复热更
        # 半提交——旧实现先改 self.package/package_version/fail_closed/
        # rules，最后才预编译正则；新规则包带非法正则时 reload 向调用方
        # 报错，但引擎内存已是新包，报错语义与实际执政规则脱节（操作员
        # 以为热更失败旧规则仍在执政，实际新策略已生效）。修后 reload
        # 报错即旧包继续执政，报错语义与内存执政一致。
        with open(path, "r", encoding="utf-8") as f:
            pkg = json.load(f)
        if not isinstance(pkg, dict) or not isinstance(pkg.get("rules"), list):
            raise ValueError("rule package malformed: missing rules[]")
        new_package = pkg.get("package", "unnamed")
        new_version = pkg.get("version", "?")
        new_fail_closed = pkg.get("fail_closed", True)
        new_rules = pkg["rules"]
        # 风险分级标签装配期校验（v0.6.0）：标了就必须是 1..5 的整数，
        # 乱标在装配期即拒——分级错了比没有分级更危险。
        for rule in new_rules:
            if "risk_level" in rule:
                rl = rule["risk_level"]
                if not isinstance(rl, int) or isinstance(rl, bool) \
                        or rl not in RISK_LEVELS:
                    raise ValueError(
                        "rule %s: risk_level must be int in %s"
                        % (rule.get("id", "?"), sorted(RISK_LEVELS)))
        self._precompile_regex(new_rules)
        # 全部校验通过，才提交内存状态（装配原子化提交点）
        self.package = new_package
        self.package_version = new_version
        self.fail_closed = new_fail_closed
        self.rules = new_rules

    def _precompile_regex(self, rules=None):
        """装配期预编译全部 regex 算子（0.5.0 评审修正）：
        模式非法在装配期即抛异常（管线期 fail-closed），
        事件期只查缓存，不反复编译。恶意回溯模式拖垮求值的
        前提是规则包来源不可信——该前提不在防御范围内（见模块诚实边界）。
        v0.8.9：可传入待装配的 rules（默认 self.rules 保持兼容），
        供 _load 在提交内存前对局部规则集预编译。"""
        if rules is None:
            rules = self.rules

        def _walk(match):
            if not isinstance(match, dict):
                return
            if "all" in match:
                for c in match["all"]:
                    _walk(c)
            if "any" in match:
                for c in match["any"]:
                    _walk(c)
            if match.get("op") == "regex":
                _compile_regex(match.get("value", ""))

        for rule in rules:
            _walk(rule.get("match", {}))

    def reload(self):
        """规则包热更新（换制度不换引擎）。"""
        self._load(self.rules_path)

    def evaluate(self, event):
        """评估一个事件。返回 verdict dict，可直接入留痕。

        v0.6.0 起附带风险档位，规则语义按是否标注 risk_level 分两类：
        - 带 risk_level 的 live 规则＝定档规则：命中只定档不拦截
          （管控强度由编排层按档位路由），命中记入 risk_hits；
        - 未标注的 live 规则＝拦截规则：命中即 BLOCK（原语义），
          风险档位按缺省 L2 计（实际已被拦截，档位仅作留痕）；
        - shadow 规则照旧只记不拦，不参与定档。
        未命中任何 live 规则的事件按 L1 只读基线。
        """
        hits, notes, errors, risk_hits = [], [], [], []
        risk = 1  # 未命中任何 live 规则 → L1 只读基线
        for rule in self.rules:
            rid = rule.get("id", "?")
            status = rule.get("status", "live")
            try:
                matched = _eval_match(rule.get("match", {}), event)
            except Exception as exc:  # 单条规则异常 → 整体 fail-closed
                errors.append({"rule": rid, "error": str(exc)})
                continue
            if not matched:
                continue
            if status == "shadow":
                notes.append({"rule": rid, "title": rule.get("title", ""),
                              "status": status,
                              "message": rule.get("message", "")})
                self.stats[rid]["hits"] += 1
                self.stats[rid]["notes"] += 1
            elif "risk_level" in rule:
                # 定档规则：只定档不拦截，管控强度交给编排层路由
                risk_hits.append({"rule": rid, "title": rule.get("title", ""),
                                  "risk_level": rule["risk_level"],
                                  "message": rule.get("message", "")})
                self.stats[rid]["hits"] += 1
                risk = max(risk, rule["risk_level"])
            else:
                hits.append({"rule": rid, "title": rule.get("title", ""),
                             "status": status,
                             "message": rule.get("message", "")})
                self.stats[rid]["hits"] += 1
                self.stats[rid]["blocks"] += 1
                risk = max(risk, _DEFAULT_RISK)

        if errors and self.fail_closed:
            return {"decision": "FAIL_CLOSED", "hits": hits, "notes": notes,
                    "errors": errors, "engine": ENGINE_VERSION}
        if hits:
            decision = "BLOCK"
        elif errors:
            decision = "PASS_WITH_ERRORS"  # fail_closed=False 时降级放行但留痕
        else:
            decision = "PASS"
        return {"decision": decision, "hits": hits, "notes": notes,
                "errors": errors, "risk_hits": risk_hits,
                "risk_level": risk, "risk_name": RISK_LEVELS[risk],
                "engine": ENGINE_VERSION}

    def shadow_report(self):
        """影子规则记账：转正评估的原料（零破口零误伤由人核对后拍板）。"""
        return {"package": self.package, "version": self.package_version,
                "rules": {rid: dict(v) for rid, v in sorted(self.stats.items())}}


def selftest():
    """内置自检：live 拦截 / shadow 记账 / 放行 / fail-closed / 热更新。"""
    import tempfile
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("  PASS  " if cond else "  FAIL  ") + name)
        ok = ok and cond

    live_pkg = {
        "package": "自检包", "version": "t1", "fail_closed": True,
        "rules": [
            {"id": "R1", "title": "大额拦截", "status": "live",
             "match": {"field": "fields.amount", "op": ">", "value": 3000},
             "message": "超限"},
            {"id": "R2", "title": "敏感词影子", "status": "shadow",
             "match": {"field": "text", "op": "contains", "value": "加急"},
             "message": "出现施压话术"},
        ],
    }
    broken_pkg = {"package": "坏包", "version": "t2", "fail_closed": True,
                  "rules": [{"id": "RX", "match": {"field": "fields.amount",
                             "op": "不存在的op", "value": 1}}]}

    with tempfile.TemporaryDirectory() as td:
        p1 = os.path.join(td, "live.json")
        p2 = os.path.join(td, "broken.json")
        for p, pkg in ((p1, live_pkg), (p2, broken_pkg)):
            with open(p, "w", encoding="utf-8") as f:
                json.dump(pkg, f, ensure_ascii=False)

        eng = FenceEngine(p1)
        v = eng.evaluate({"fields": {"amount": 5000}, "text": "麻烦加急处理"})
        check("live 大额命中 → BLOCK", v["decision"] == "BLOCK" and len(v["hits"]) == 1)
        check("shadow 施压话术只记不拦", len(v["notes"]) == 1 and v["decision"] == "BLOCK")

        v = eng.evaluate({"fields": {"amount": 100}, "text": "正常报销"})
        check("正常事件 → PASS", v["decision"] == "PASS" and not v["hits"] and not v["notes"])

        v = eng.evaluate({"fields": {"amount": 100}, "text": "加急"})
        check("纯影子命中 → PASS 但记账", v["decision"] == "PASS" and len(v["notes"]) == 1)

        rep = eng.shadow_report()
        check("影子记账可出报告", rep["rules"]["R2"]["notes"] == 2)

        bad = FenceEngine(p2)
        v = bad.evaluate({"fields": {"amount": 1}})
        check("规则求值异常 → FAIL_CLOSED", v["decision"] == "FAIL_CLOSED")

        # 热更新：把坏包修好再 reload
        broken_pkg["rules"][0]["match"]["op"] = ">"
        with open(p2, "w", encoding="utf-8") as f:
            json.dump(broken_pkg, f, ensure_ascii=False)
        bad.reload()
        v = bad.evaluate({"fields": {"amount": 0}})
        check("修复后热更新 → 恢复正常判定", v["decision"] == "PASS")

        # 正则预编译（0.5.0 评审修正）：合法模式装配期编译，事件期走缓存
        regex_pkg = {"package": "正则包", "version": "t3", "fail_closed": True,
                     "rules": [{"id": "R3", "title": "工单号校验", "status": "live",
                                "match": {"field": "text", "op": "regex",
                                          "value": "^TK-\\d{4}$"},
                                "message": "工单号格式不符"}]}
        p3 = os.path.join(td, "regex.json")
        with open(p3, "w", encoding="utf-8") as f:
            json.dump(regex_pkg, f, ensure_ascii=False)
        eng3 = FenceEngine(p3)
        check("正则规则装配预编译", "^TK-\\d{4}$" in _ENGINE_COMPILED)
        v = eng3.evaluate({"text": "TK-1234"})
        check("正则命中 → BLOCK", v["decision"] == "BLOCK")
        v = eng3.evaluate({"text": "TK-abc"})
        check("正则不命中 → PASS", v["decision"] == "PASS")

        # 非法正则模式：装配期即拒，不进事件期
        bad_regex_pkg = {"package": "坏正则包", "version": "t4",
                         "fail_closed": True,
                         "rules": [{"id": "R4", "match": {"field": "text",
                                    "op": "regex", "value": "(["}}]}
        p4 = os.path.join(td, "bad_regex.json")
        with open(p4, "w", encoding="utf-8") as f:
            json.dump(bad_regex_pkg, f, ensure_ascii=False)
        try:
            FenceEngine(p4)
            check("非法正则装配即拒", False)
        except re.error:
            check("非法正则装配即拒", True)

        # 0.8.9 回归：热更半提交收口——reload 报错语义与内存执政一致。
        # 好包建引擎 → 同路径写坏正则包 → reload 抛异常 → 断言旧包仍在
        # 执政（版本号不变、判定仍按旧规则 BLOCK）→ 修好文件 reload 成功恢复。
        hot_pkg = {"package": "热更包", "version": "v1-good", "fail_closed": True,
                   "rules": [{"id": "H1", "title": "大额拦截", "status": "live",
                              "match": {"field": "fields.amount", "op": ">",
                                        "value": 3000},
                              "message": "超限"}]}
        p7 = os.path.join(td, "hot.json")
        with open(p7, "w", encoding="utf-8") as f:
            json.dump(hot_pkg, f, ensure_ascii=False)
        hot = FenceEngine(p7)
        v = hot.evaluate({"fields": {"amount": 5000}})
        check("热更基线：好包 v1-good BLOCK 正常", v["decision"] == "BLOCK")
        bad_hot = dict(hot_pkg, package="热更包", version="v2-bad",
                       rules=[{"id": "H2", "match": {"field": "text",
                               "op": "regex", "value": "(["}}])
        with open(p7, "w", encoding="utf-8") as f:
            json.dump(bad_hot, f, ensure_ascii=False)
        try:
            hot.reload()
            reloaded_clean = False
        except re.error:
            reloaded_clean = True
        check("坏正则包热更 → reload 报错", reloaded_clean)
        check("reload 报错后旧包仍在执政：版本号不变",
              hot.package_version == "v1-good" and hot.package == "热更包")
        v = hot.evaluate({"fields": {"amount": 5000}})
        check("reload 报错后旧包仍在执政：判定仍按旧规则 BLOCK",
              v["decision"] == "BLOCK" and len(v["hits"]) == 1
              and v["hits"][0]["rule"] == "H1")
        with open(p7, "w", encoding="utf-8") as f:
            json.dump(hot_pkg, f, ensure_ascii=False)
        hot.reload()
        check("修好文件后热更 → 成功恢复", hot.package_version == "v1-good")
        v = hot.evaluate({"fields": {"amount": 5000}})
        check("恢复后判定正常", v["decision"] == "BLOCK")

        # 风险五档（v0.6.0）：命中取最高档 / 未标注缺省 L2 / 未命中 L1
        risk_pkg = {"package": "风险包", "version": "t5", "fail_closed": True,
                    "rules": [
                        {"id": "RK1", "title": "批量操作", "status": "live",
                         "risk_level": 3,
                         "match": {"field": "text", "op": "contains",
                                   "value": "批量"},
                         "message": "批量操作"},
                        {"id": "RK2", "title": "未标注规则", "status": "live",
                         "match": {"field": "text", "op": "contains",
                                   "value": "普通"},
                         "message": "未标注风险档"},
                    ]}
        p5 = os.path.join(td, "risk.json")
        with open(p5, "w", encoding="utf-8") as f:
            json.dump(risk_pkg, f, ensure_ascii=False)
        eng5 = FenceEngine(p5)
        v = eng5.evaluate({"text": "批量修改全部报销单"})
        check("命中 L3 定档规则 → 只定档不拦截",
              v["decision"] == "PASS" and v["risk_level"] == 3
              and v["risk_name"] == "批量改数据" and len(v["risk_hits"]) == 1)
        v = eng5.evaluate({"text": "普通操作"})
        check("命中未标注拦截规则 → BLOCK 且档位缺省 L2",
              v["decision"] == "BLOCK" and v["risk_level"] == 2)
        v = eng5.evaluate({"text": "无关事件"})
        check("未命中任何 live 规则 → L1 基线", v["risk_level"] == 1)

        # 风险档乱标：装配期即拒
        bad_risk_pkg = {"package": "乱标包", "version": "t6",
                        "fail_closed": True,
                        "rules": [{"id": "RX", "risk_level": 9,
                                   "match": {"field": "text", "op": "==",
                                             "value": "x"}}]}
        p6 = os.path.join(td, "bad_risk.json")
        with open(p6, "w", encoding="utf-8") as f:
            json.dump(bad_risk_pkg, f, ensure_ascii=False)
        try:
            FenceEngine(p6)
            check("风险档乱标装配即拒", False)
        except ValueError:
            check("风险档乱标装配即拒", True)

        # 0.8.6 回归：NaN/Inf 非有限数值阈值绕过（fail-open）收口
        v = eng.evaluate({"fields": {"amount": float("nan")}})
        check("NaN 绕过阈值比较 → FAIL_CLOSED（不再静默放行）",
              v["decision"] == "FAIL_CLOSED" and len(v["errors"]) == 1)
        v = eng.evaluate({"fields": {"amount": float("inf")}})
        check("Inf 被当合法超限 → FAIL_CLOSED（不再误 BLOCK）",
              v["decision"] == "FAIL_CLOSED")
        nan_event = json.loads(json.dumps({"fields": {"amount": float("nan")}}))
        v = eng.evaluate(nan_event)
        check("NaN 经 JSON 往返投递 → 仍 FAIL_CLOSED",
              v["decision"] == "FAIL_CLOSED")
        v = eng.evaluate({"fields": {"amount": 5000}})
        check("防线不误伤：正常超限仍 BLOCK", v["decision"] == "BLOCK")
        v = eng.evaluate({"fields": {"amount": 100}})
        check("防线不误伤：正常小额仍 PASS", v["decision"] == "PASS")

    print("SELFTEST %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        sys.exit(selftest())
    print(__doc__)
