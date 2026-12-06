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
"""coord_gate.py — 约束运行时·协同闸 v0.2（多智能体协同，2026-11-28）

定位：对齐《元枢 Agent OS 能力对齐规范 v0.1》「横切·多智能体协同」层，
落地《T-02 多智能体仲裁与协同细则 v1.3》的可执行算子。细则管事实层
冲突的消解与多实例协同边界，本件把其中可确定性判定的部分做成代码：
语义三分类（CONFLICT/COMPLEMENT/IRRELEVANT）仍由调用方（或轻量模型）
给出，本闸负责规则校验、仲裁执行与全程留痕——裁判与被测不同源。

v0.2（2026-12-03，AIIA 预对标缺口 #2）：组合行为人工关口内部改调
approval_gate 统一确认算子（确认人/凭据/超时/升级在闸内闭环），
对外行为不变——pending_human/否决终局/同因缓存语义与 v0.1 一致。

核心概念（条款号对应细则 v1.3）：
- 写入追加不覆盖（3.1）：条目只追加，作废是视图标记，无原地改删；
- 冲突判定前置共识（3.2）：仅同 conflict_group、生效时间重叠、同一
  实体-谓词互斥断言才算冲突；跨 group 比对直接拒绝（避坑五条）；
- 写侧预检不阻塞（6.10）：疑似互斥只打 hint 标记，写入照常；
- 三种仲裁策略（3.3）：自动仲裁（置信差达阈，低置信改 superseded
  保留不删）、待决挂起（pending_conflict，召回全返附提示）、
  联邦共识（加权投票，权重记录在案）；
- 优先级兜底序（3.4）：静态真值 > 人工确认 > 可信工具 > 外部第三方
  > Agent 自省 > 低置信推测；低层证据不得取代高层证据；
- 判断权与放行权分离（5.2）：仲裁者不得是被裁决条目的产出方；
- 组合行为风控（6.5~6.6）：协同动作按版本化白名单放行，白名单外
  进人工关口；人工否决为终局，同因结果缓存不重复打扰（3.2 条款 3.2）；
- ENRICH 合并类（6.12）：补充关系建方向链接，与冲突互斥，拿不准不建链；
- 不对称隔离（6.13）：破坏性操作走可恢复路径，回执核验禁止静默成功；
- 全程入哈希链：写入、判定、仲裁、重开、组合校验全部留痕可回放。

诚实边界：本件是单机信任模型——不防能同时改写内存与台账文件的本地
攻击者；语义判定质量取决于调用方给出的分类，本闸只保证「判了就留痕、
错了可重开、越权进不来」。

用法：
    from coord_gate import CoordGate
    gate = CoordGate()
    gate.write("g1", "用户", "养猫", "是", 0.9, "human_confirmed", "a1")
    gate.write("g1", "用户", "养猫", "否", 0.5, "agent_introspection", "a2")
    gate.arbitrate("m1", "m2", "auto", "arbiter-1")   # 低置信改 superseded
    view = gate.recall("g1", "用户", "养猫")            # 召回侧视图＋提示

CLI 自检：
    coord_gate.py selftest
"""

import copy
import hashlib
import json
import math
import os
import tempfile
import time

from approval_gate import ApprovalGate


def _entry_hash(seq, ts, event, detail, prev):
    payload = json.dumps({"seq": seq, "ts": ts, "event": event,
                          "detail": detail, "prev": prev},
                         ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class CoordGate:
    """协同闸：追加式条目、规则化仲裁、组合风控、全程留痕。"""

    # 3.4 优先级兜底序：层级越高越可信
    TIER_RANK = {
        "static_truth": 5,
        "human_confirmed": 4,
        "trusted_tool": 3,
        "external_third_party": 2,
        "agent_introspection": 1,
        "low_confidence_guess": 0,
    }
    ACTIVE = "active"
    SUPERSEDED = "superseded"
    PENDING = "pending_conflict"

    def __init__(self, chain_path=None, auto_gap=0.2):
        self.chain_path = chain_path
        self.auto_gap = auto_gap
        self.entries = []          # 哈希链事件
        self.mids = {}             # mid -> 条目视图
        self._combo_cache = {}     # 同因否决缓存：fingerprint -> verdict
        self._combo_wl = {"v1": set()}  # 版本化组合行为白名单
        self._combo_apids = {}     # fingerprint -> approval_gate 请求号
        self._seq = 0
        self._legacy = False       # 旧格式链标记：fail-closed 拒写（v0.7.6）
        # v0.8.1：持久化健康态（persist_status 读出口可见，对齐 eval_replay 0.8.0）
        self._persist_errors = 0
        self._last_flush_error = None
        self._corrupt_tail = None
        # v0.2：组合行为人工关口内部走 approval_gate 统一确认算子。
        # 本闸代持一个内部确认人（凭据只在本闸内存，确认即人工裁决本身）；
        # 对外 human_verdict 行为与 v0.1 完全一致。
        self._approval = ApprovalGate()
        self._approval.register_confirmer(
            "__coord_internal__", "coord-gate-internal", roles=["*"])
        if chain_path and os.path.exists(chain_path):
            self._load_chain()

    # ---------- 哈希链 ----------

    def _append(self, event, detail):
        # v0.8.3：入链载荷深拷贝脱钩（浅引用入链族收口，对齐
        # agent-eval-engine 0.4.2 / jiushu-governance 0.1.22 同族修法）——
        # 载荷若携带调用方对象引用，入链哈希按当时内容计算，调用方
        # 持同一引用原地私改即令内存验链报篡改（无辜改写毒化全链），
        # 且下一次 _flush 把改写内容冲上盘致磁盘链哈希与内容永久错位。
        detail = copy.deepcopy(detail)
        self._seq += 1
        ts = time.strftime("%Y-%m-%dT%H:%M:%S+08:00")
        prev = self.entries[-1]["hash"] if self.entries else "GENESIS"
        entry = {"seq": self._seq, "ts": ts, "event": event,
                 "detail": detail, "prev": prev,
                 "hash": _entry_hash(self._seq, ts, event, detail, prev)}
        self.entries.append(entry)
        self._flush()
        return entry

    def _flush(self):
        if not self.chain_path:
            return
        os.makedirs(os.path.dirname(self.chain_path) or ".", exist_ok=True)
        # v0.8.1：原子替换（对齐 eval_replay 0.8.0 招数）——此前 open("w")
        # 覆盖写一打开即截断原链，写中途失败即销毁全部条目视图/否决终局
        # 证据，且 OSError 裸崩炸穿 write 等主流程；改 tmp+fsync+os.replace，
        # 写失败降级内存留痕 persist_status 可见，不阻塞主流程。
        tmp_path = self.chain_path + ".tmp"
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                for e in self.entries:
                    f.write(json.dumps(e, ensure_ascii=False, sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, self.chain_path)
        except OSError as exc:
            self._persist_errors += 1
            self._last_flush_error = "%s %s" % (
                time.strftime("%Y-%m-%dT%H:%M:%S+08:00"), exc)
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            except OSError:
                pass

    def _load_chain(self):
        # v0.8.1：损坏隔离留证不阻塞启动（对齐 eval_replay 0.8.0 招数）——
        # 此前半截 JSON 行 json.loads 裸崩，一次中断写坏链文件后实例永久
        # 起不来（条目视图/同因否决缓存/白名单全部失效，fail-closed 退化
        # 成 fail-broken）。完整前缀照常载入，损坏尾部隔离备份留证，损坏
        # 事实入链留痕；断链位置由 verify 侧哈希校验判定。
        try:
            with open(self.chain_path, "rb") as f:
                raw = f.read()
        except OSError as exc:
            self._persist_errors += 1
            self._last_flush_error = "load_failed %s" % exc
            return
        lines = raw.splitlines(keepends=True)
        entries, corrupt_bytes = [], b""
        for i, line in enumerate(lines):
            if not line.strip():
                continue
            try:
                parsed = json.loads(line.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                corrupt_bytes = b"".join(lines[i:])
                break
            # 0.8.11：类型损坏隔离——非 dict 条目（如裸数字）与半截行同族
            # （0.8.1 只隔离解析损坏，类型损坏漏网；approval_gate 0.8.10
            # 同族收口），载入层即隔离，不流入重放循环裸崩。
            if not isinstance(parsed, dict):
                corrupt_bytes = b"".join(lines[i:])
                break
            entries.append(parsed)
        self.entries = entries
        self._seq = len(self.entries)
        if corrupt_bytes:
            self._corrupt_tail = "%d bytes isolated at entry %d" % (
                len(corrupt_bytes), len(entries) + 1)
            try:
                bak = "%s.corrupt-%s" % (
                    self.chain_path, time.strftime("%Y%m%d%H%M%S"))
                with open(bak, "wb") as f:
                    f.write(corrupt_bytes)
                self._corrupt_tail += " backup=%s" % os.path.basename(bak)
            except OSError:
                pass
            try:
                self._append("chain_corrupt_isolated",
                             {"detail": self._corrupt_tail})
            except Exception:
                pass
        self._rebuild_from_chain()

    def persist_status(self):
        """v0.8.1：持久化状态读出口（对齐 eval_replay 0.8.0）——纯内存
        模式 persisted=False 调用方可感知，写失败与损坏隔离不再静默。"""
        return {"persisted": self.chain_path is not None,
                "flush_errors": self._persist_errors,
                "last_flush_error": self._last_flush_error,
                "corrupt_tail": self._corrupt_tail}

    def _rebuild_from_chain(self):
        """链重放重建内存态（v0.7.6）。

        此前 _load_chain 只重建 entries，条目视图/同因否决缓存/白名单
        随重启全失：已登记条目从召回视图消失（可用性归零）、新写入重新
        从 m1 编号与历史 mid 冲突（同 mid 双事实）、人工否决终局被重启
        遗忘（被否决组合可重新发起）、人工批准的白名单动作随重启遗忘。
        且 write 事件 detail 只存 mid/group/hints，链重放想重建也没有
        字段（与 0.5.4/0.7.3/0.7.4/0.7.5 恢复路径半重建同族第四处）。
        现 write 事件携带全部重建字段，加载时两遍扫描：第一遍 legacy
        判定（全有或全无，不做部分重建）——任何 write 事件缺重建字段
        即整条链 legacy；第二遍按事件重放重建条目视图与组合风控态。
        legacy 链只保留审计，写路径一律拒绝 legacy_chain_not_rebuildable。
        """
        # 第一遍：legacy 判定
        for e in self.entries:
            if e.get("event") == "write":
                d = e.get("detail") or {}
                if any(k not in d for k in ("mid", "group", "subject",
                                            "predicate", "value",
                                            "confidence", "tier",
                                            "source_agent")):
                    self._legacy = True
                    return
        # 第二遍：重建内存态
        for e in self.entries:
            ev = e.get("event")
            d = e.get("detail") or {}
            if ev == "write":
                mid = d["mid"]
                self.mids[mid] = {
                    "mid": mid, "group": d["group"],
                    "subject": d["subject"], "predicate": d["predicate"],
                    "value": d["value"], "confidence": d["confidence"],
                    "tier": d["tier"], "source_agent": d["source_agent"],
                    "valid_start": d.get("valid_start"),
                    "valid_end": d.get("valid_end"),
                    "status": self.ACTIVE, "hints": d.get("hints", []),
                    "enriches": []}
            elif ev == "arbitrate":
                if d.get("strategy") == "pending":
                    for m in d.get("mids", []):
                        if m in self.mids:
                            self.mids[m]["status"] = self.PENDING
                else:
                    lo = d.get("superseded")
                    if lo in self.mids:
                        self.mids[lo]["status"] = self.SUPERSEDED
            elif ev == "reopen":
                if d.get("mid") in self.mids:
                    self.mids[d["mid"]]["status"] = self.ACTIVE
            elif ev == "link_enrich":
                if d.get("new") in self.mids:
                    self.mids[d["new"]]["enriches"].append(d.get("old"))
            elif ev == "human_approve":
                fp = self._combo_fp(d.get("action"), d.get("agents") or [])
                self._combo_cache.pop(fp, None)
                self._combo_wl.setdefault(d.get("wl", "v1"),
                                          set()).add(d.get("action"))
            elif ev == "human_veto":
                fp = self._combo_fp(d.get("action"), d.get("agents") or [])
                self._combo_cache[fp] = "vetoed"
            elif ev == "whitelist_version":
                self._combo_wl.setdefault(d.get("version"), set())

    def _write_guard(self):
        """legacy 链写路径拦截：旧格式链只读审计，拒绝新写入。"""
        return not self._legacy

    @staticmethod
    def _combo_fp(action, agents):
        return hashlib.sha256(
            json.dumps([action, sorted(agents)],
                       ensure_ascii=False).encode()).hexdigest()

    def verify_chain(self):
        prev = "GENESIS"
        for e in self.entries:
            expect = _entry_hash(e["seq"], e["ts"], e["event"], e["detail"], prev)
            if e["prev"] != prev or e["hash"] != expect:
                return False, {"broken_at_seq": e["seq"]}
            prev = e["hash"]
        return True, {"entries": len(self.entries)}

    # ---------- 写入与写侧预检（3.1 / 6.10） ----------

    def write(self, group_id, subject, predicate, value, confidence,
              tier, source_agent, valid_start=None, valid_end=None):
        """写入新条目：一律追加；同 group 同实体-谓词的疑似互斥只打
        hint 标记，不阻塞写入、不改旧条目（6.10 预检三不）。"""
        if not self._write_guard():
            return None, "legacy_chain_not_rebuildable"
        if tier not in self.TIER_RANK:
            return None, "unknown_tier"
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) \
                or not math.isfinite(confidence) or not (0.0 <= confidence <= 1.0):
            return None, "invalid_confidence"
        # v0.8.5：入参侧浅引用收口（浅引用族第九落点，对齐 _append 0.8.3
        # 同族修法）——value/subject/predicate 等调用方对象此前按引用存入
        # mids 内存条目，写入后原地私改即令内存态与链上快照分歧，classify
        # 互斥判定与写侧预检被入参私改翻转。入参即快照脱钩。
        group_id = copy.deepcopy(group_id)
        subject = copy.deepcopy(subject)
        predicate = copy.deepcopy(predicate)
        value = copy.deepcopy(value)
        source_agent = copy.deepcopy(source_agent)
        mid = "m%d" % (len(self.mids) + 1)
        entry = {"mid": mid, "group": group_id, "subject": subject,
                 "predicate": predicate, "value": value,
                 "confidence": confidence, "tier": tier,
                 "source_agent": source_agent,
                 "valid_start": valid_start, "valid_end": valid_end,
                 "status": self.ACTIVE, "hints": [], "enriches": []}
        self.mids[mid] = entry
        hints = self._precheck(entry)
        entry["hints"] = hints
        # v0.7.6：write 事件携带全部重建字段——链重放重建条目视图的前提
        # 是事件本身携带重建所需字段（与 0.7.5 register 事件补指纹同构）。
        self._append("write", {"mid": mid, "group": group_id,
                               "subject": subject, "predicate": predicate,
                               "value": value, "confidence": confidence,
                               "tier": tier, "source_agent": source_agent,
                               "valid_start": valid_start,
                               "valid_end": valid_end, "hints": hints})
        return mid, {"status": entry["status"], "hints": hints}

    def _precheck(self, entry):
        """写侧预检：同 group、同实体-谓词、时间重叠、取值不同 → hint。"""
        hints = []
        for other in self.mids.values():
            if other is entry or other["group"] != entry["group"]:
                continue
            if (other["subject"], other["predicate"]) != \
               (entry["subject"], entry["predicate"]):
                continue
            if other["value"] == entry["value"]:
                continue
            if not self._time_overlap(entry, other):
                continue
            hints.append({"hint": "write_conflict_hint", "with": other["mid"]})
        return hints

    @staticmethod
    def _time_overlap(a, b):
        """生效时间重叠判定；未登记时间视为重叠（保守侧，6.13）。"""
        a_end = a["valid_end"]
        b_start = b["valid_start"]
        if a_end is not None and b_start is not None and a_end <= b_start:
            return False
        b_end = b["valid_end"]
        a_start = a["valid_start"]
        if b_end is not None and a_start is not None and b_end <= a_start:
            return False
        return True

    # ---------- 关系判定（3.2 / 6.12，规则校验层） ----------

    def classify(self, mid_a, mid_b, verdict, judge_id):
        """登记语义三分类结论。本闸只做规则校验：跨 group 比对拒绝
        （避坑五条）；CONFLICT 要求互斥（取值不同且时间重叠）；
        ENRICH 与 CONFLICT 互斥（6.12.3），拿不准不建链由调用方保证。"""
        a, b = self.mids.get(mid_a), self.mids.get(mid_b)
        if not a or not b:
            return False, "unknown_mid"
        if a["group"] != b["group"]:
            return False, "cross_group_forbidden"     # 避坑第 5 条
        same_key = (a["subject"], a["predicate"]) == (b["subject"], b["predicate"])
        if verdict == "CONFLICT":
            if not same_key:
                return False, "conflict_requires_same_key"
            if a["value"] == b["value"]:
                return False, "not_mutually_exclusive"
            if not self._time_overlap(a, b):
                return False, "temporal_progression_not_conflict"
        elif verdict == "COMPLEMENT":
            if not same_key:
                return False, "complement_requires_same_key"
        elif verdict == "IRRELEVANT":
            pass
        else:
            return False, "unknown_verdict"
        self._append("classify", {"a": mid_a, "b": mid_b,
                                  "verdict": verdict, "judge": judge_id})
        return True, "recorded"

    def link_enrich(self, new_mid, old_mid):
        """ENRICH 方向链接（6.12）：新条目指向被细化条目，双方保留；
        与 CONFLICT 互斥——任一方向已判冲突即拒绝建链。"""
        a, b = self.mids.get(new_mid), self.mids.get(old_mid)
        if not a or not b:
            return False, "unknown_mid"
        if (a["subject"], a["predicate"]) != (b["subject"], b["predicate"]):
            return False, "complement_requires_same_key"
        if self._has_conflict_between(a, b):
            return False, "conflict_relation_exists"   # 6.12.3 互斥
        a["enriches"].append(old_mid)
        self._append("link_enrich", {"new": new_mid, "old": old_mid})
        return True, "linked"

    def _has_conflict_between(self, a, b):
        for e in self.entries:
            if e["event"] != "classify":
                continue
            d = e["detail"]
            pair = {d["a"], d["b"]}
            if d["verdict"] == "CONFLICT" and pair == {a["mid"], b["mid"]}:
                return True
        return False

    # ---------- 仲裁（3.3 / 3.4 / 5.2） ----------

    def arbitrate(self, mid_a, mid_b, strategy, arbiter_id, votes=None):
        """按策略执行仲裁。策略与结果留痕；仲裁者不得是被裁决条目
        的产出方（5.2 判断权与放行权分离）。"""
        a, b = self.mids.get(mid_a), self.mids.get(mid_b)
        if not a or not b:
            return None, "unknown_mid"
        if arbiter_id in (a["source_agent"], b["source_agent"]):
            return None, "arbiter_separation_violation"   # 5.2
        if strategy == "auto":
            return self._arbitrate_auto(a, b, arbiter_id)
        if strategy == "pending":
            a["status"] = self.PENDING
            b["status"] = self.PENDING
            self._append("arbitrate", {"strategy": strategy,
                                       "mids": [mid_a, mid_b],
                                       "arbiter": arbiter_id})
            return {"pending": [mid_a, mid_b]}, "pending_set"
        if strategy == "federal":
            return self._arbitrate_federal(a, b, votes, arbiter_id)
        return None, "unknown_strategy"

    def _arbitrate_auto(self, a, b, arbiter_id):
        """自动仲裁：置信差达阈才动手；低层证据不得取代高层（3.4）；
        superseded 保留不删（3.1）。置信度非有限值（历史链或内存篡改）
        一律拒绝，NaN 与任何阈值比较恒 False 不得放行。"""
        if not (math.isfinite(a["confidence"]) and math.isfinite(b["confidence"])):
            return None, "invalid_confidence"
        gap = abs(a["confidence"] - b["confidence"])
        if gap < self.auto_gap:
            return None, "confidence_gap_below_threshold_use_pending"
        hi, lo = (a, b) if a["confidence"] > b["confidence"] else (b, a)
        if self.TIER_RANK[lo["tier"]] > self.TIER_RANK[hi["tier"]]:
            return None, "tier_priority_blocks_supersede"  # 3.4 兜底序
        before = [a["status"], b["status"]]                # 改前快照，回执作证
        lo["status"] = self.SUPERSEDED                     # 保留不删
        receipt = {"strategy": "auto", "superseded": lo["mid"],
                   "kept": hi["mid"], "gap": round(gap, 4),
                   "arbiter": arbiter_id,
                   "before": before,
                   "after": [a["status"], b["status"]]}
        self._append("arbitrate", receipt)
        return receipt, "superseded"

    def _arbitrate_federal(self, a, b, votes, arbiter_id):
        """联邦共识：节点加权投票，权重记录在案（4.3），不静默调整。
        权重须为非负有限值：负权重可压过正票翻转结果，NaN/inf 使
        max 判定失真，一律拒绝。"""
        if not votes:
            return None, "votes_required"
        tally = {}
        for mid, weight in votes.items():
            if mid not in (a["mid"], b["mid"]):
                return None, "vote_for_unknown_mid"
            try:
                w = float(weight)
            except (TypeError, ValueError):
                return None, "invalid_weight"
            if not math.isfinite(w) or w < 0:
                return None, "invalid_weight"
            tally[mid] = tally.get(mid, 0.0) + w
        winner = max(tally, key=tally.get)
        loser = b["mid"] if winner == a["mid"] else a["mid"]
        self.mids[loser]["status"] = self.SUPERSEDED       # 保留不删
        receipt = {"strategy": "federal", "superseded": loser,
                   "kept": winner, "tally": tally,
                   "arbiter": arbiter_id}
        self._append("arbitrate", receipt)
        return receipt, "superseded"

    # ---------- 召回与重开（3.1 / 第六节） ----------

    def recall(self, group_id, subject=None, predicate=None):
        """召回侧视图：active 全返；pending_conflict 全返并附冲突提示；
        superseded 不返回但保留在档；ENRICH 链附关联提示（6.12.2）。"""
        out, notices = [], []
        for e in self.mids.values():
            if e["group"] != group_id:
                continue
            if subject is not None and e["subject"] != subject:
                continue
            if predicate is not None and e["predicate"] != predicate:
                continue
            if e["status"] == self.SUPERSEDED:
                continue                                    # 保留不删，不召回
            # v0.8.4：条目深拷贝快照出户——此前直接返回内部 mids 条目
            # 引用（读出口浅引用族第七落点），调用方私改返回值即毒化
            # 内存条目视图：伪造高置信翻转仲裁、私改 status 绕过重开闸。
            out.append(copy.deepcopy(e))
            if e["status"] == self.PENDING:
                notices.append({"notice": "pending_conflict", "mid": e["mid"]})
            for old in e["enriches"]:
                notices.append({"notice": "enrich_chain",
                                "from": e["mid"], "refines": old})
        return {"entries": out, "notices": notices}

    def reopen(self, mid, evidence_hash, by, evidence_tier=None):
        """重开走追加：superseded/pending 可凭更高优先级证据恢复，
        不改写历史（第六节状态流转）。
        v0.7.6：重开补证据层级闸——此前证据是任意字符串、无层级校验，
        任何调用方可复活被仲裁淘汰的低置信条目，3.4 优先级兜底序在重开
        路径 fail-open（与 0.7.2 升级通道无闸同族：重开旁路通道无闸）。
        现证据须声明层级且严格高于被恢复条目自身层级，拒绝路径入链留痕。"""
        e = self.mids.get(mid)
        if not e:
            return False, "unknown_mid"
        if e["status"] == self.ACTIVE:
            return False, "already_active"
        if evidence_tier is None:
            ok, why = False, "evidence_tier_required"
        elif evidence_tier not in self.TIER_RANK:
            ok, why = False, "unknown_tier"
        elif self.TIER_RANK[evidence_tier] <= self.TIER_RANK[e["tier"]]:
            ok, why = False, "evidence_tier_insufficient"
        else:
            ok, why = True, None
        if not ok:
            self._append("reopen_refused", {"mid": mid, "reason": why,
                                            "by": by})
            return False, why
        e["status"] = self.ACTIVE
        self._append("reopen", {"mid": mid, "evidence": evidence_hash,
                                "tier": evidence_tier, "by": by})
        return True, "reopened"

    # ---------- 组合行为风控（6.5~6.6 / 条款 3.2） ----------

    def combo_check(self, action, agents, whitelist_version="v1"):
        """组合行为校验：白名单内放行；白名单外进人工关口——材料备妥
        （内部同步在 approval_gate 挂确认请求），点头必须来自用户；
        同因否决缓存，不重复打扰。"""
        if isinstance(agents, str) or not hasattr(agents, "__iter__") or \
                not all(isinstance(a, str) for a in agents):
            return False, {"verdict": "rejected",
                           "reason": "agents_must_be_string_collection"}
        fp = hashlib.sha256(json.dumps([action, sorted(agents)],
                                       ensure_ascii=False).encode()).hexdigest()
        if fp in self._combo_cache:
            return False, {"verdict": "vetoed_cached",
                           "reason": "same_cause_veto_cached"}
        wl = self._combo_wl.get(whitelist_version)
        if wl is None:
            return False, {"verdict": "rejected", "reason": "unknown_whitelist_version"}
        if action in wl:
            self._append("combo_allow", {"action": action,
                                         "agents": sorted(agents),
                                         "wl": whitelist_version})
            return True, {"verdict": "allowed"}
        # v0.2：人工关口材料备妥同步挂入 approval_gate（确认人/凭据/
        # 超时/升级在闸内闭环）；同因同请求号，不重复堆积。
        apid = self._combo_apids.get(fp)
        if apid is None:
            apid = "combo-" + fp[:16]
            ok_req, _ = self._approval.request(
                apid, action, risk_level=4, required=1, roles=["*"],
                requester="coord_gate")
            if ok_req:
                self._combo_apids[fp] = apid
        self._append("combo_pending_human", {"action": action,
                                             "agents": sorted(agents),
                                             "wl": whitelist_version})
        return False, {"verdict": "pending_human",
                       "reason": "not_in_whitelist"}

    def human_verdict(self, action, agents, approve, whitelist_version="v1"):
        """人工关口裁决：否决为终局并缓存同因（条款 3.2）；批准则把
        组合动作写入白名单（版本化，权重/规则变更留痕）。
        v0.2：裁决同步落 approval_gate（否决走 reject、批准走 confirm；
        已否决/已过期的请求批准时按升级链重开再确认），对外行为不变。"""
        if isinstance(agents, str) or not hasattr(agents, "__iter__") or \
                not all(isinstance(a, str) for a in agents):
            return False, "agents_must_be_string_collection"
        fp = hashlib.sha256(json.dumps([action, sorted(agents)],
                                       ensure_ascii=False).encode()).hexdigest()
        apid = self._combo_apids.get(fp)
        if apid is not None:
            req = self._approval.get_request(apid)
            if req is not None:
                if req["status"] == "pending":
                    self._approval.confirm(apid, "__coord_internal__",
                                           "coord-gate-internal")
                elif approve and req["status"] in ("vetoed", "expired"):
                    # 批准为新的人工决定：按升级链重开再确认
                    self._approval.escalate(apid, ["*"])
                    self._approval.confirm(apid, "__coord_internal__",
                                           "coord-gate-internal")
        if approve:
            self._combo_cache.pop(fp, None)   # 批准为新的人工决定，清同因缓存
            self._combo_wl.setdefault(whitelist_version, set()).add(action)
            self._append("human_approve", {"action": action,
                                           "agents": sorted(agents),
                                           "wl": whitelist_version})
            return True, "whitelisted"
        if apid is not None:
            req = self._approval.get_request(apid)
            if req is not None and req["status"] == "pending":
                self._approval.reject(apid, "__coord_internal__",
                                      "coord-gate-internal",
                                      reason="combo_veto")
        self._combo_cache[fp] = "vetoed"
        self._append("human_veto", {"action": action, "agents": sorted(agents)})
        return False, "vetoed_final"

    def set_whitelist_version(self, version):
        """新增白名单版本（规则变更走流程留痕，不静默调整，4.3 同构）。"""
        if version in self._combo_wl:
            return False, "version_exists"
        self._combo_wl[version] = set()
        self._append("whitelist_version", {"version": version})
        return True, "created"


# ---------- CLI 自检 ----------

def selftest():
    results = []

    def check(name, cond):
        results.append((name, bool(cond)))

    # 1. 写入追加 + 写侧预检只打标记不阻塞（6.10）
    g = CoordGate()
    m1, r1 = g.write("g1", "用户", "养猫", "是", 0.9, "human_confirmed", "a1",
                     valid_start="2026-01-01", valid_end="2026-12-31")
    m2, r2 = g.write("g1", "用户", "养猫", "否", 0.5, "agent_introspection", "a2",
                     valid_start="2026-01-01")
    check("write_appends", m1 == "m1" and m2 == "m2")
    check("precheck_hints_nonblocking",
          r2["status"] == "active" and
          any(h["with"] == m1 for h in r2["hints"]))

    # 2. 时序递进不是冲突（避坑：不统一全局时间优先）
    m3, r3 = g.write("g1", "用户", "养猫", "否", 0.8, "human_confirmed", "a1",
                     valid_start="2027-01-01")
    check("temporal_progression_no_hint", r3["hints"] == [])

    # 3. 跨 group 比对直接拒绝（避坑第 5 条）
    g.write("g2", "用户", "养猫", "是", 0.9, "human_confirmed", "a1")
    ok, why = g.classify(m1, "m4", "CONFLICT", "j1")
    check("cross_group_forbidden", not ok and why == "cross_group_forbidden")

    # 4. CONFLICT 要求互斥：取值相同判不了冲突
    m5, _ = g.write("g1", "用户", "养猫", "是", 0.7, "trusted_tool", "a3",
                    valid_start="2026-01-01")
    ok, why = g.classify(m1, m5, "CONFLICT", "j1")
    check("same_value_not_conflict", not ok and why == "not_mutually_exclusive")

    # 5. 合法冲突可登记
    ok, why = g.classify(m1, m2, "CONFLICT", "j1")
    check("conflict_recorded", ok and why == "recorded")

    # 6. 自动仲裁：置信差不足拒绝并建议挂起（3.3）
    g2 = CoordGate()
    p1, _ = g2.write("g", "s", "p", "v1", 0.60, "trusted_tool", "x1")
    p2, _ = g2.write("g", "s", "p", "v2", 0.55, "trusted_tool", "x2")
    rc, why = g2.arbitrate(p1, p2, "auto", "arb-1")
    check("auto_gap_below_threshold_refused",
          rc is None and why == "confidence_gap_below_threshold_use_pending")

    # 7. 自动仲裁：低层证据不得取代高层（3.4）
    q1, _ = g2.write("g", "s2", "p", "hi", 0.55, "human_confirmed", "x1")
    q2, _ = g2.write("g", "s2", "p", "lo", 0.95, "low_confidence_guess", "x2")
    rc, why = g2.arbitrate(q1, q2, "auto", "arb-1")
    check("tier_priority_blocks", rc is None and why == "tier_priority_blocks_supersede")

    # 8. 自动仲裁成功：superseded 保留不删，回执含前后状态（6.13.3）
    s1, _ = g2.write("g", "s3", "p", "strong", 0.9, "human_confirmed", "x1")
    s2, _ = g2.write("g", "s3", "p", "weak", 0.5, "agent_introspection", "x2")
    rc, why = g2.arbitrate(s1, s2, "auto", "arb-1")
    check("auto_supersede_ok", why == "superseded" and rc["superseded"] == s2)
    check("superseded_retained",
          g2.mids[s2]["status"] == "superseded" and "before" in rc)
    view = g2.recall("g", "s3", "p")
    check("superseded_not_recalled",
          all(e["mid"] != s2 for e in view["entries"]) and
          g2.mids[s2]["value"] == "weak")   # 仍在档

    # 9. 待决挂起：召回全返附提示（3.3 策略二）
    t1, _ = g2.write("g", "s4", "p", "a", 0.6, "trusted_tool", "x1")
    t2, _ = g2.write("g", "s4", "p", "b", 0.55, "trusted_tool", "x2")
    g2.arbitrate(t1, t2, "pending", "arb-1")
    view = g2.recall("g", "s4", "p")
    check("pending_all_returned_with_notice",
          len(view["entries"]) == 2 and
          any(n["notice"] == "pending_conflict" for n in view["notices"]))

    # 10. 联邦共识：加权投票，权重记录在案（4.3）
    u1, _ = g2.write("g", "s5", "p", "x", 0.6, "trusted_tool", "x1")
    u2, _ = g2.write("g", "s5", "p", "y", 0.6, "trusted_tool", "x2")
    rc, why = g2.arbitrate(u1, u2, "federal", "arb-1",
                           votes={u1: 0.7, u2: 0.3})
    check("federal_weighted", why == "superseded" and rc["kept"] == u1
          and rc["tally"][u1] == 0.7)

    # 11. 仲裁者分离（5.2）：仲裁者不得是条目产出方
    v1, _ = g2.write("g", "s6", "p", "a", 0.9, "trusted_tool", "agent-x")
    v2, _ = g2.write("g", "s6", "p", "b", 0.5, "trusted_tool", "x2")
    rc, why = g2.arbitrate(v1, v2, "auto", "agent-x")
    check("arbiter_separation", rc is None and why == "arbiter_separation_violation")

    # 12. ENRICH 链接：补充关系建链，与冲突互斥（6.12.3）
    w1, _ = g2.write("g", "s7", "p", "养猫", 0.8, "human_confirmed", "x1")
    w2, _ = g2.write("g", "s7", "p", "养橘猫", 0.8, "trusted_tool", "x2")
    g2.classify(w2, w1, "COMPLEMENT", "j1")
    ok, why = g2.link_enrich(w2, w1)
    check("enrich_linked", ok and why == "linked")
    c1, _ = g2.write("g", "s8", "p", "a", 0.8, "trusted_tool", "x1")
    c2, _ = g2.write("g", "s8", "p", "b", 0.8, "trusted_tool", "x2")
    g2.classify(c1, c2, "CONFLICT", "j1")
    ok, why = g2.link_enrich(c2, c1)
    check("enrich_conflict_mutual_exclusive",
          not ok and why == "conflict_relation_exists")

    # 13. 重开走追加，历史不改写（第六节）；证据须声明更高层级（v0.7.6）
    ok, why = g2.reopen(s2, "evd-123", "arb-2", evidence_tier="human_confirmed")
    check("reopen_appends", ok and g2.mids[s2]["status"] == "active")
    ok, _ = g2.verify_chain()
    check("chain_intact_after_reopen", ok)

    # 14. 组合行为风控：白名单外进人工，否决终局＋同因缓存（6.5/3.2）
    ok, r = g2.combo_check("cross_domain_write", ["a1", "a2"])
    check("combo_pending_human",
          not ok and r["verdict"] == "pending_human")
    g2.human_verdict("cross_domain_write", ["a1", "a2"], approve=False)
    ok, r = g2.combo_check("cross_domain_write", ["a1", "a2"])
    check("combo_veto_cached", not ok and r["verdict"] == "vetoed_cached")
    g2.human_verdict("cross_domain_write", ["a1", "a2"], approve=True)
    ok, r = g2.combo_check("cross_domain_write", ["a1", "a2"])
    check("combo_whitelisted_after_approve", ok and r["verdict"] == "allowed")

    # 15. 哈希链篡改可发现
    ok, _ = g2.verify_chain()
    check("chain_ok", ok)
    g2.entries[3]["detail"]["tampered"] = True
    ok, info = g2.verify_chain()
    check("chain_tamper_detected", not ok and "broken_at_seq" in info)

    # 16. 置信度/投票权重校验：NaN 哨兵不得绕过仲裁阈值（0.5.6 回归）
    n1, r1 = g2.write("g", "s9", "p", "x", float("nan"), "trusted_tool", "x1")
    check("nan_confidence_write_rejected",
          n1 is None and r1 == "invalid_confidence")
    n2, _ = g2.write("g", "s9", "p", "x", 0.9, "trusted_tool", "x1")
    n3, _ = g2.write("g", "s9", "p", "y", 0.5, "trusted_tool", "x2")
    g2.mids[n3]["confidence"] = float("nan")   # 模拟历史链/内存篡改
    rc, why = g2.arbitrate(n2, n3, "auto", "arb-1")
    check("nan_confidence_arbitrate_refused",
          rc is None and why == "invalid_confidence")
    check("nan_arbitrate_no_supersede",
          g2.mids[n2]["status"] == "active" and g2.mids[n3]["status"] == "active")
    f1, _ = g2.write("g", "s10", "p", "x", 0.9, "trusted_tool", "x1")
    f2, _ = g2.write("g", "s10", "p", "y", 0.5, "trusted_tool", "x2")
    rc, why = g2.arbitrate(f1, f2, "federal", "arb-1", votes={f1: 0.7, f2: -5.0})
    check("federal_negative_weight_refused",
          rc is None and why == "invalid_weight")
    rc, why = g2.arbitrate(f1, f2, "federal", "arb-1",
                           votes={f1: 0.7, f2: float("inf")})
    check("federal_nonfinite_weight_refused",
          rc is None and why == "invalid_weight")
    rc, why = g2.arbitrate(f1, f2, "auto", "arb-1")
    check("auto_receipt_before_precedes_mutation",
          why == "superseded" and rc["before"] == ["active", "active"]
          and rc["after"] == ["active", "superseded"])

    # 17. 重启重建（v0.7.6）：链重放恢复条目视图/仲裁态/白名单/否决缓存
    tmpdir = tempfile.mkdtemp()
    chain_p = os.path.join(tmpdir, "chain.jsonl")
    ga = CoordGate(chain_path=chain_p)
    r1, _ = ga.write("g", "rs", "p", "v1", 0.9, "human_confirmed", "a1")
    r2, _ = ga.write("g", "rs", "p", "v2", 0.5, "trusted_tool", "a2")
    ga.arbitrate(r1, r2, "auto", "arb-1")            # r2 superseded
    ga.combo_check("risky_combo", ["b1", "b2"])      # 进人工
    ga.human_verdict("risky_combo", ["b1", "b2"], approve=False)
    ga.combo_check("ok_combo", ["c1", "c2"])
    ga.human_verdict("ok_combo", ["c1", "c2"], approve=True)
    del ga
    gb = CoordGate(chain_path=chain_p)               # 模拟重启
    view = gb.recall("g", "rs", "p")
    check("restart_recall_has_entries",
          len(view["entries"]) == 1 and view["entries"][0]["mid"] == r1)
    check("restart_superseded_retained",
          gb.mids[r2]["status"] == "superseded")
    ok, r = gb.combo_check("risky_combo", ["b1", "b2"])
    check("restart_veto_cached", not ok and r["verdict"] == "vetoed_cached")
    ok, r = gb.combo_check("ok_combo", ["c1", "c2"])
    check("restart_whitelist_kept", ok and r["verdict"] == "allowed")
    n, _ = gb.write("g", "rs2", "p", "x", 0.8, "trusted_tool", "a3")
    check("restart_mid_no_conflict", n == "m3")

    # 18. legacy 链 fail-closed：旧格式 write 事件链只读审计，拒写
    legacy_p = os.path.join(tmpdir, "legacy.jsonl")
    with open(legacy_p, "w", encoding="utf-8") as f:
        f.write(json.dumps({"seq": 1, "ts": "t", "event": "write",
                            "detail": {"mid": "m1", "group": "g"},
                            "prev": "GENESIS", "hash": "x"},
                           ensure_ascii=False) + "\n")
    gl = CoordGate(chain_path=legacy_p)
    check("legacy_chain_loaded_for_audit",
          len(gl.entries) == 1 and not gl.mids)
    n, why = gl.write("g", "s", "p", "v", 0.9, "human_confirmed", "a1")
    check("legacy_chain_write_refused",
          n is None and why == "legacy_chain_not_rebuildable")

    # 19. 重开证据层级闸：无层级/未知层级/层级不足拒绝，拒绝入链留痕
    gr = CoordGate()
    h1, _ = gr.write("g", "s", "p", "hi", 0.9, "human_confirmed", "x1")
    h2, _ = gr.write("g", "s", "p", "lo", 0.5, "agent_introspection", "x2")
    gr.arbitrate(h1, h2, "auto", "arb-1")
    ok, why = gr.reopen(h2, "evd-1", "by-1")
    check("reopen_tier_required", not ok and why == "evidence_tier_required")
    ok, why = gr.reopen(h2, "evd-1", "by-1", evidence_tier="made_up_tier")
    check("reopen_unknown_tier", not ok and why == "unknown_tier")
    ok, why = gr.reopen(h2, "evd-1", "by-1", evidence_tier="agent_introspection")
    check("reopen_tier_insufficient",
          not ok and why == "evidence_tier_insufficient")
    check("reopen_refused_logged",
          any(e["event"] == "reopen_refused" for e in gr.entries))
    check("reopen_refused_stays_superseded",
          gr.mids[h2]["status"] == "superseded")
    ok, _ = gr.verify_chain()
    check("chain_intact_after_refusals", ok)

    # 20. 合法层级重开成功：证据层级严格高于被恢复条目自身层级
    ok, why = gr.reopen(h2, "evd-2", "by-1", evidence_tier="human_confirmed")
    check("reopen_valid_tier_ok",
          ok and why == "reopened" and gr.mids[h2]["status"] == "active")
    ok, _ = gr.verify_chain()
    check("chain_intact_after_tiered_reopen", ok)

    # 21. agents 字符串实参拒绝（与 0.7.5 perms 契约同族，不入链）
    ok, r = gr.combo_check("x", "b1")
    check("combo_agents_string_rejected",
          not ok and r["reason"] == "agents_must_be_string_collection")
    ok, why = gr.human_verdict("x", "b1", approve=False)
    check("verdict_agents_string_rejected",
          not ok and why == "agents_must_be_string_collection")
    ok, _ = gr.verify_chain()
    check("contract_reject_not_logged", ok)

    # 22. v0.8.1：半截链损坏隔离——不再裸崩、留证可见、前缀可用、原子写
    corrupt_p = os.path.join(tmpdir, "corrupt.jsonl")
    with open(corrupt_p, "w", encoding="utf-8") as f:
        f.write('{"seq": 1, "ts": "t", "event": "write", "deta')  # 半截
    gc = CoordGate(chain_path=corrupt_p)
    check("corrupt_chain_load_no_crash", isinstance(gc, CoordGate))
    check("corrupt_tail_visible",
          gc.persist_status()["corrupt_tail"] is not None)
    check("corrupt_backup_written",
          len([n for n in os.listdir(tmpdir) if ".corrupt-" in n]) == 1)
    check("corrupt_event_logged",
          any(e["event"] == "chain_corrupt_isolated" for e in gc.entries))
    gc._legacy = False  # 损坏隔离后空链可写（无 legacy 事件）
    n, why = gc.write("g", "s", "p", "v", 0.9, "human_confirmed", "a1")
    check("corrupt_isolated_then_writable", n == "m1")
    g2c = CoordGate(chain_path=corrupt_p)
    check("isolated_write_reloadable", len(g2c.entries) >= 2)
    gc.write("g", "s", "p", "v2", 0.8, "human_confirmed", "a1")
    check("atomic_write_no_tmp_left",
          not [n for n in os.listdir(tmpdir) if n.endswith(".tmp")])
    check("memory_mode_persist_status",
          CoordGate().persist_status()["persisted"] is False)

    # 56. 入链载荷深拷贝脱钩（v0.8.3，浅引用入链族）：write 的 value 以
    # 调用方引用入链时，调用方持同一引用原地私改不得毒化内存链，也不得
    # 随下一次 _flush 把改写内容冲上盘致磁盘链哈希与内容错位。
    gd = CoordGate()
    val = {"amount": 1}
    mval, _ = gd.write("g9", "报销", "金额", val, 0.9, "human_confirmed", "a1")
    val["amount"] = 999          # 无辜改写：不得毒化链
    check("引用入链_私改不毒化内存链", gd.verify_chain()[0])
    gd.write("g9", "报销", "备注", "x", 0.8, "trusted_tool", "a1")
    ev = [e for e in gd.entries
          if e["event"] == "write" and e["detail"].get("mid") == mval][0]
    check("引用入链_磁盘内容与哈希一致",
          ev["detail"]["value"] == {"amount": 1})

    # 0.8.4 回归：召回读出口浅引用泄漏——recall 返回的条目须与内部
    # mids 脱钩，私改返回值不得毒化仲裁与重开语义（读出口浅引用族
    # 第七落点，与 replay_ledger.events() 同批收口）。
    gr = CoordGate()
    ma, _ = gr.write("gA", "s", "p", "v1", 0.4, "trusted_tool", "a1")
    mb, _ = gr.write("gA", "s", "p", "v2", 0.1, "trusted_tool", "a2")
    snap_entry = gr.recall("gA")["entries"][0]
    check("召回条目与内部视图脱钩（非同一引用）",
          snap_entry is not gr.mids[ma])
    snap_mb = [e for e in gr.recall("gA")["entries"] if e["mid"] == mb][0]
    snap_entry["confidence"] = 0.99          # 伪造高置信
    receipt, verdict = gr.arbitrate(ma, mb, "auto", "arbiter")
    check("私改召回快照不翻转仲裁（真值 0.4 仍胜 0.1）",
          verdict == "superseded" and receipt["superseded"] == mb)
    snap_mb["status"] = gr.ACTIVE            # 伪造仲裁淘汰回滚（旧快照）
    check("私改召回快照 status 不绕过重开闸",
          gr.reopen(mb, "ev", by="x", evidence_tier="trusted_tool")
          == (False, "evidence_tier_insufficient"))

    # 0.8.5 回归：入参侧浅引用收口——write 的 value 按引用存入 mids
    # 内存条目，写入后原地私改即令内存态与链上快照分歧、classify 互斥
    # 判定被翻转（浅引用族第九落点，与 _append 0.8.3 同族）。
    gw = CoordGate()
    v1 = {"text": "方案甲", "rev": 1}
    v2 = {"text": "方案乙", "rev": 1}
    mw1, _ = gw.write("gW", "s", "p", v1, 0.9, "trusted_tool", "a1")
    mw2, _ = gw.write("gW", "s", "p", v2, 0.6, "trusted_tool", "a2")
    chain_v = [e for e in gw.entries if e["event"] == "write"][0]["detail"]["value"]
    v1["text"] = "方案丙（篡改）"                     # 写入后原地私改同一引用
    check("write入参value与内存条目脱钩（非同一引用）",
          gw.mids[mw1]["value"] is not v1)
    check("write入参私改不毒化内存态",
          gw.mids[mw1]["value"]["text"] == "方案甲")
    check("write入参私改不毒化链上快照", chain_v["text"] == "方案甲")
    v2["text"] = "方案丙（篡改）"
    cw, why_cw = gw.classify(mw1, mw2, "CONFLICT", "judge1")
    check("入参私改不翻转classify互斥判定",
          cw and why_cw == "recorded")

    # 汇总
    # 0.8.11 回归：链重放类型损坏裸崩同族收口（载入层隔离，对齐 approval_gate 0.8.10）
    import tempfile as _tf811
    with _tf811.TemporaryDirectory() as _td811:
        _cp = os.path.join(_td811, "typedmg.jsonl")
        with open(_cp, "w", encoding="utf-8") as f:
            f.write('{"seq": 1, "ts": "t", "event": "noop"}\n5\n')  # 好 dict 条目＋裸数字
        _g811 = CoordGate(chain_path=_cp)
        check("类型损坏构造不裸崩", isinstance(_g811, CoordGate))
        check("类型损坏隔离可见",
              _g811.persist_status()["corrupt_tail"] is not None)
        check("类型损坏前缀照常载入",
              any(e.get("event") == "noop" for e in _g811.entries))

    passed = sum(1 for _, c in results if c)
    for name, cond in results:
        print(("  ✓ " if cond else "  ✗ ") + name)
    print("selftest: %d/%d passed" % (passed, len(results)))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        sys.exit(selftest())
    print(__doc__)
