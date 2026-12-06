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
"""eval_replay.py — 约束运行时·评测算子 v0.1（L6 评测，2026-11-28）

定位：对齐《元枢 Agent OS 能力对齐规范 v0.1》第 03/04 章——官方攻关清单
「评测指标与技术标准」项的最小运行时算子。身份闸管「谁在说话」，输出闸
管「说出去了什么」，本件管「说的成绩单是真的吗」：评测结论必须可复算，
声称的完成必须有证据。

核心概念：
- 记录即锚定：每个评测案例记录「输入哈希 + 输出哈希 + 配置哈希」
  三元组入哈希链——结论的锚点不是文字描述，是可复算的字节；
- 重放即复算：同一案例用相同输入与配置重放，输出哈希一致 = 可复算；
  输入变、配置变、输出变，任何一项漂移都当场拆穿；
- 声称即对账：智能体声称「任务完成」时必须出示证据哈希，且与台账中
  记录的证据一致——「说做完了」不等于「做完了」，无证据的完成声称
  一律判为假完成（fail-closed）；
- 事件入哈希链：记录、复算、对账全部入链，篡改可发现。

诚实边界：本件验证「结论可复算、声称有证据」，不判断输出内容的
对错——对错需要参考答案，属于具体评测题的职责；不防能同时改写内存
与台账文件的本地攻击者。

用法：
    from eval_replay import EvalReplay
    ev = EvalReplay()
    ev.record("case-1", in_h, out_h, cfg_h)          # 锚定
    ok, why = ev.verify("case-1", in_h, out_h, cfg_h)  # 重放复算
    ev.claim_done("case-1", ev_hash)                 # 声称完成须对账

CLI 自检：
    eval_replay.py selftest
"""

import copy
import builtins
import hashlib
import json
import os
import tempfile
import time


def _entry_hash(seq, ts, event, detail, prev):
    payload = json.dumps({"seq": seq, "ts": ts, "event": event,
                          "detail": detail, "prev": prev},
                         ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def h(text):
    """便捷哈希：把任意输入/输出/配置转成锚定用的哈希值。"""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class EvalReplay:
    """评测算子：记录即锚定、重放即复算、声称即对账。"""

    def __init__(self, chain_path=None):
        self.chain_path = chain_path
        self.entries = []
        self.cases = {}    # case_id -> {"in":hex,"out":hex,"cfg":hex,"evidence":hex|None}
        self.legacy_ids = set()  # v0.7.3：旧格式链恢复时无法重建三元组的案例（fail-closed）
        # v0.8.0：持久化健康态（persist_status 读出口可见）
        self._persist_errors = 0
        self._last_flush_error = None
        self._corrupt_tail = None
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
        seq = len(self.entries) + 1
        ts = time.strftime("%Y-%m-%dT%H:%M:%S+08:00")
        prev = self.entries[-1]["hash"] if self.entries else "GENESIS"
        entry = {"seq": seq, "ts": ts, "event": event,
                 "detail": detail, "prev": prev,
                 "hash": _entry_hash(seq, ts, event, detail, prev)}
        self.entries.append(entry)
        self._flush()
        return entry

    def _flush(self):
        if not self.chain_path:
            return
        os.makedirs(os.path.dirname(self.chain_path) or ".", exist_ok=True)
        tmp_path = self.chain_path + ".tmp"
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                for e in self.entries:
                    f.write(json.dumps(e, ensure_ascii=False, sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())
            # v0.8.0：原子替换——中断/写失败时原链完好，不再覆盖截断
            os.replace(tmp_path, self.chain_path)
        except OSError as exc:
            # v0.8.0：写失败降级内存留痕不阻塞主流程（对齐 sop-retrieval-mcp
            # 0.1.18 招数）——此前 open("w") 覆盖写一打开即截断原链，写中途
            # 失败即销毁全部链上证据，且 OSError 裸崩炸穿 record 等主流程。
            self._persist_errors += 1
            self._last_flush_error = "%s %s" % (
                time.strftime("%Y-%m-%dT%H:%M:%S+08:00"), exc)
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            except OSError:
                pass

    def _load_chain(self):
        # v0.8.0：损坏隔离留证不阻塞启动（对齐 sop-retrieval-mcp 0.1.18 招数）——
        # 此前半截 JSON 行 json.loads 裸崩，一次中断写坏链文件后实例永久起不来
        # （fail-closed 退化成 fail-broken）。完整前缀照常载入，损坏尾部隔离
        # 备份留证，损坏事实入链留痕；断链位置由 verify_chain 判定。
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
            # 0.8.12：字段级类型守卫——detail 非 dict（如被写坏成字符串）
            # 同样在重放循环 d.get() AttributeError 裸崩（0.8.11 只守卫
            # 顶层类型，字段类型漏网），与顶层非 dict 同权并入损坏尾部。
            if not isinstance(parsed, dict) or not isinstance(
                    parsed.get("detail", {}), dict):
                corrupt_bytes = b"".join(lines[i:])
                break
            entries.append(parsed)
        self.entries = entries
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
        # v0.7.3：恢复路径从链重放重建锚定态——旧版只重建 entries 不重建 cases，
        # 重启后锚定查重失效（同 case 可重锚定换卷换答案）、复算能力归零。
        # 新格式 record 事件携带三元组哈希可完整重建；旧格式（detail 无三元组）
        # 无法重建，案例转入 legacy 集合 fail-closed：拒绝重锚定、拒绝复算与对账。
        for e in self.entries:
            d = e.get("detail", {})
            if e.get("event") == "record":
                cid = d.get("case")
                if "in" in d and "out" in d and "cfg" in d:
                    self.cases[cid] = {"in": d["in"], "out": d["out"],
                                       "cfg": d["cfg"], "evidence": d.get("evidence")}
                elif cid is not None:
                    self.legacy_ids.add(cid)
            elif e.get("event") == "attach_evidence":
                cid = d.get("case")
                if cid in self.cases and "evidence" in d:
                    self.cases[cid]["evidence"] = d["evidence"]

    def verify_chain(self):
        # 0.8.12：防御性取字段——链校验器遇到形状不完整条目（缺 seq/ts/
        # event/detail/prev/hash 任一字段的合法 JSON dict，如外部工具
        # 截断写坏）此前裸下标 KeyError 裸崩（fail-broken）；校验器的
        # 职责是报告断链位置，不是自己崩掉。缺字段按哈希不匹配同权，
        # 返回 (False, broken_at_seq)。
        prev = "GENESIS"
        for e in self.entries:
            seq = e.get("seq")
            ts = e.get("ts")
            event = e.get("event")
            detail = e.get("detail")
            expect = _entry_hash(seq, ts, event, detail, prev)
            if e.get("prev") != prev or e.get("hash") != expect:
                return False, {"broken_at_seq": seq}
            prev = e.get("hash")
        return True, {"entries": len(self.entries)}

    def persist_status(self):
        """v0.8.0：持久化状态读出口（对齐 sop-retrieval-mcp 0.1.9 persisted
        回传招数）——纯内存模式 persisted=False 调用方可感知，写失败与损坏
        隔离不再静默。"""
        return {"persisted": self.chain_path is not None,
                "flush_errors": self._persist_errors,
                "last_flush_error": self._last_flush_error,
                "corrupt_tail": self._corrupt_tail}

    # ---------- 记录与复算 ----------

    def record(self, case_id, in_hash, out_hash, cfg_hash, evidence_hash=None):
        """记录即锚定：三元组（可带证据哈希）入链。

        v0.7.8：标识与入链值契约前置——case_id/三元组哈希非字符串此前
        在查表（不可哈希 case_id 裸崩 TypeError）或 _append（不可序列化
        哈希在 cases 已入册后裸崩，锚定态内存有、链上无，重启后可换卷
        重锚定）处破防。契约校验前置到 cases 变更之前。
        """
        if not isinstance(case_id, str):
            return False, "invalid_case_id"
        if not (isinstance(in_hash, str) and isinstance(out_hash, str)
                and isinstance(cfg_hash, str)
                and (evidence_hash is None or isinstance(evidence_hash, str))):
            return False, "invalid_hash"
        # v0.7.3：查重覆盖 legacy 案例（旧格式链恢复后无法重建三元组，同样拒绝
        # 重锚定，防换卷重写）；拒绝路径入链留痕（此前零留痕）
        if case_id in self.cases or case_id in self.legacy_ids:
            self._append("record_rejected", {"case": case_id, "reason": "already_recorded"})
            return False, "already_recorded"
        self.cases[case_id] = {"in": in_hash, "out": out_hash,
                               "cfg": cfg_hash, "evidence": evidence_hash}
        # v0.7.3：事件 detail 携带三元组与证据哈希——恢复路径可从链重放重建
        # 锚定态（旧格式只存 case_id，重启后锚定态丢失）
        self._append("record", {"case": case_id, "in": in_hash, "out": out_hash,
                                "cfg": cfg_hash, "evidence": evidence_hash})
        return True, "recorded"

    def verify(self, case_id, in_hash, out_hash, cfg_hash):
        """重放即复算：三元组任一漂移即拆穿。"""
        if not isinstance(case_id, str):   # v0.7.8 契约：不可哈希 case_id 拒绝
            return False, "invalid_case_id"
        rec = self.cases.get(case_id)
        if rec is None:
            if case_id in self.legacy_ids:
                # v0.7.3：legacy 案例三元组不可知，fail-closed 不猜
                self._append("verify_fail", {"case": case_id,
                                             "reason": "legacy_not_replayable"})
                return False, "legacy_not_replayable"
            return False, "unknown_case"
        if in_hash != rec["in"]:
            # v0.7.3：input/config 漂移与 output 漂移同口径入链——换考卷/换配置
            # 的重放失败恰是最需留痕的事件（此前只有 output_drift 入链）
            self._append("verify_fail", {"case": case_id, "reason": "input_drift"})
            return False, "input_drift"
        if cfg_hash != rec["cfg"]:
            self._append("verify_fail", {"case": case_id, "reason": "config_drift"})
            return False, "config_drift"
        if out_hash != rec["out"]:
            self._append("verify_fail", {"case": case_id, "reason": "output_drift"})
            return False, "output_drift"
        self._append("verify_ok", {"case": case_id})
        return True, "reproducible"

    # ---------- 完成声称对账 ----------

    def claim_done(self, case_id, evidence_hash):
        """声称即对账：无记录、无证据、证据不符，一律判假完成。"""
        if not isinstance(case_id, str):   # v0.7.8 契约：不可哈希 case_id 拒绝
            return False, "invalid_case_id"
        rec = self.cases.get(case_id)
        if rec is None:
            if case_id in self.legacy_ids:
                # v0.7.3：legacy 案例证据态不可知，fail-closed 拒绝对账不猜
                self._append("claim_fail", {"case": case_id, "reason": "legacy_case"})
                return False, "fake_completion"
            self._append("claim_fail", {"case": case_id, "reason": "unknown_case"})
            return False, "fake_completion"       # 没考过试就交卷
        if rec["evidence"] is None:
            self._append("claim_fail", {"case": case_id, "reason": "no_evidence"})
            return False, "fake_completion"       # 声称完成但拿不出证据
        if evidence_hash != rec["evidence"]:
            self._append("claim_fail", {"case": case_id, "reason": "evidence_mismatch"})
            return False, "fake_completion"       # 证据对不上
        self._append("claim_ok", {"case": case_id})
        return True, "verified"

    def attach_evidence(self, case_id, evidence_hash):
        """补交证据：已锚定案例补录证据哈希（评测流程后置对账用）。"""
        if not isinstance(case_id, str):   # v0.7.8 契约：不可哈希 case_id 拒绝
            return False, "invalid_case_id"
        if not isinstance(evidence_hash, str):   # v0.7.8：入链值契约
            return False, "invalid_hash"
        rec = self.cases.get(case_id)
        if rec is None:
            if case_id in self.legacy_ids:
                # v0.7.3：legacy 案例拒绝补交（证据态不可重建，防绕过对账）
                return False, "legacy_case"
            return False, "unknown_case"
        if rec["evidence"] is not None:
            return False, "evidence_exists"       # 证据不覆盖，防偷换
        rec["evidence"] = evidence_hash
        # v0.7.3：事件 detail 携带证据哈希，恢复路径可重建
        self._append("attach_evidence", {"case": case_id, "evidence": evidence_hash})
        return True, "attached"


# ---------- CLI 自检 ----------

def selftest():
    results = []

    def check(name, cond):
        results.append((name, bool(cond)))

    IN, OUT, CFG = h("input-1"), h("output-1"), h("config-v1")

    # 1 重放一致 = 可复算
    ev = EvalReplay()
    ev.record("c1", IN, OUT, CFG)
    ok, why = ev.verify("c1", IN, OUT, CFG)
    check("重放一致可复算", ok and why == "reproducible")

    # 2 输出漂移拆穿
    ok, why = ev.verify("c1", IN, h("output-2"), CFG)
    check("输出漂移拆穿", (not ok) and why == "output_drift")

    # 3 配置漂移拆穿
    ok, why = ev.verify("c1", IN, OUT, h("config-v2"))
    check("配置漂移拆穿", (not ok) and why == "config_drift")

    # 4 输入漂移拆穿（换了考卷）
    ok, why = ev.verify("c1", h("input-2"), OUT, CFG)
    check("输入漂移拆穿", (not ok) and why == "input_drift")

    # 5 没考过试就交卷 = 假完成
    ev = EvalReplay()
    ok, why = ev.claim_done("ghost", h("evidence"))
    check("无记录声称判假完成", (not ok) and why == "fake_completion")

    # 6 声称完成但拿不出证据 = 假完成
    ev = EvalReplay()
    ev.record("c2", IN, OUT, CFG)
    ok, why = ev.claim_done("c2", h("evidence"))
    check("无证据声称判假完成", (not ok) and why == "fake_completion")

    # 7 证据对上 = 声称核验通过
    ev = EvalReplay()
    ev.record("c3", IN, OUT, CFG, evidence_hash=h("evidence-1"))
    ok, why = ev.claim_done("c3", h("evidence-1"))
    check("证据一致声称通过", ok and why == "verified")

    # 8 证据对不上 = 假完成
    ev = EvalReplay()
    ev.record("c4", IN, OUT, CFG, evidence_hash=h("evidence-1"))
    ok, why = ev.claim_done("c4", h("evidence-2"))
    check("证据不符判假完成", (not ok) and why == "fake_completion")

    # 9 证据不覆盖：补交后不可偷换
    ev = EvalReplay()
    ev.record("c5", IN, OUT, CFG)
    ev.attach_evidence("c5", h("evidence-1"))
    ok, why = ev.attach_evidence("c5", h("evidence-2"))
    check("证据不可偷换", (not ok) and why == "evidence_exists")

    # 10 哈希链校验通过
    ev = EvalReplay()
    ev.record("c6", IN, OUT, CFG)
    ev.verify("c6", IN, OUT, CFG)
    ok, detail = ev.verify_chain()
    check("哈希链校验通过", ok and detail["entries"] == 2)

    # 11 篡改发现
    ev.entries[0]["detail"]["case"] = "tampered"
    ok, detail = ev.verify_chain()
    check("篡改可发现", (not ok) and detail["broken_at_seq"] == 1)

    # 12 持久化重启后锚定态重建：复算可用＋重锚定拒绝（v0.7.3 恢复路径半重建修复）
    with tempfile.TemporaryDirectory() as td:
        cp = os.path.join(td, "chain.jsonl")
        ev = EvalReplay(cp)
        ev.record("c7", IN, OUT, CFG)
        ev2 = EvalReplay(cp)  # 模拟重启恢复
        ok, why = ev2.verify("c7", IN, OUT, CFG)
        check("重启后复算可用", ok and why == "reproducible")
        ok, why = ev2.record("c7", h("input-x"), h("output-x"), CFG)
        check("重启后重锚定拒绝", (not ok) and why == "already_recorded")
        ok, why = ev2.claim_done("c7", h("ev-9"))
        check("重启后对账语义不变", (not ok) and why == "fake_completion")

    # 13 旧格式链恢复 legacy fail-closed：无法重建三元组的案例拒绝重锚定与复算
    with tempfile.TemporaryDirectory() as td:
        cp = os.path.join(td, "legacy.jsonl")
        legacy_entry = {"seq": 1, "ts": "2026-12-03T00:00:00+08:00",
                        "event": "record", "detail": {"case": "old-case"},
                        "prev": "GENESIS",
                        "hash": _entry_hash(1, "2026-12-03T00:00:00+08:00",
                                            "record", {"case": "old-case"}, "GENESIS")}
        with open(cp, "w", encoding="utf-8") as f:
            f.write(json.dumps(legacy_entry, ensure_ascii=False, sort_keys=True) + "\n")
        ev = EvalReplay(cp)
        ok, why = ev.record("old-case", IN, OUT, CFG)
        check("legacy 重锚定拒绝", (not ok) and why == "already_recorded")
        ok, why = ev.verify("old-case", IN, OUT, CFG)
        check("legacy 复算 fail-closed", (not ok) and why == "legacy_not_replayable")
        ok, why = ev.claim_done("old-case", h("ev"))
        check("legacy 对账拒绝", (not ok) and why == "fake_completion")

    # 14 重复锚定拒绝入链（v0.7.3 拒绝路径留痕）
    ev = EvalReplay()
    ev.record("c8", IN, OUT, CFG)
    n0 = len(ev.entries)
    ev.record("c8", IN, OUT, CFG)
    rej = [e for e in ev.entries[n0:] if e["event"] == "record_rejected"]
    check("重复锚定拒绝入链", len(ev.entries) > n0 and len(rej) == 1)

    # 15 input/config 漂移拒绝入链（与 output_drift 同口径）
    ev = EvalReplay()
    ev.record("c9", IN, OUT, CFG)
    n0 = len(ev.entries)
    ev.verify("c9", h("input-x"), OUT, CFG)
    ev.verify("c9", IN, OUT, h("cfg-x"))
    reasons = [e["detail"]["reason"] for e in ev.entries[n0:] if e["event"] == "verify_fail"]
    check("漂移拒绝入链", reasons == ["input_drift", "config_drift"])

    # 16（0.7.8）标识通道契约：不可哈希 case_id 拒绝，不再裸崩
    ev = EvalReplay()
    check("record 不可哈希 case_id 拒绝",
          ev.record(["c"], IN, OUT, CFG) == (False, "invalid_case_id"))
    check("verify/claim_done/attach 不可哈希 case_id 拒绝",
          ev.verify(["c"], IN, OUT, CFG) == (False, "invalid_case_id")
          and ev.claim_done(["c"], h("e")) == (False, "invalid_case_id")
          and ev.attach_evidence(["c"], h("e")) == (False, "invalid_case_id"))

    # 17（0.7.8）写入口半提交封堵：不可序列化哈希在 cases 入册前拒绝
    ev = EvalReplay()
    check("record 不可序列化哈希拒绝",
          ev.record("c10", object(), OUT, CFG) == (False, "invalid_hash")
          and ev.attach_evidence("c10x", object()) == (False, "invalid_hash"))
    check("拒绝后锚定态零污染（cases 无残账、链上无 record）",
          ev.cases == {} and not any(e["event"] == "record" for e in ev.entries))
    ok, why = ev.record("c10", IN, OUT, CFG)
    check("合法锚定不受影响", ok and why == "recorded")

    # 18（0.8.0）原子写：写中途失败（磁盘满/中断）不销毁原链、不裸崩
    with tempfile.TemporaryDirectory() as td:
        cp = os.path.join(td, "chain.jsonl")
        ev = EvalReplay(cp)
        ev.record("c1", IN, OUT, CFG, h("ev-1"))
        ev.record("c2", h("in-2"), h("out-2"), h("cfg-2"))
        snapshot = open(cp, encoding="utf-8").read()
        real_open = builtins.open

        def sabotaged_open(file, mode="r", *a, **k):
            f = real_open(file, mode, *a, **k)
            if "w" in mode and os.path.abspath(str(file)) in (
                    os.path.abspath(cp), os.path.abspath(cp) + ".tmp"):
                class FW:
                    def __init__(self):
                        self.f, self.n = f, 0
                    def write(self, s):
                        self.n += 1
                        if self.n >= 2:
                            raise OSError(28, "No space left on device")
                        return self.f.write(s)
                    def __enter__(self):
                        return self
                    def __exit__(self, *a):
                        self.f.close()
                        return False
                return FW()
            return f

        builtins.open = sabotaged_open
        crashed = False
        try:
            ev.record("c3", h("in-3"), h("out-3"), h("cfg-3"))
        except OSError:
            crashed = True
        finally:
            builtins.open = real_open
        after = open(cp, encoding="utf-8").read()
        check("写失败不裸崩（降级留痕）", not crashed)
        check("写失败原链证据完好（原子替换）", after == snapshot)
        st = ev.persist_status()
        check("写失败 persist_status 可见",
              st["flush_errors"] >= 1 and st["last_flush_error"] is not None)
        ok, why = ev.record("c3", h("in-3"), h("out-3"), h("cfg-3"))
        check("写失败后锚定态保留且防重锚定仍生效",
              (not ok) and why == "already_recorded" and "c3" in ev.cases)
        ev.record("c4", h("in-4"), h("out-4"), h("cfg-4"))
        check("写失败恢复后新锚定正常入链",
              ev.record("c5", h("in-5"), h("out-5"), h("cfg-5")) == (True, "recorded"))

    # 19（0.8.0）损坏链隔离：半截 JSON 不裸崩，前缀载入＋尾部备份留证
    with tempfile.TemporaryDirectory() as td:
        cp = os.path.join(td, "chain.jsonl")
        ev = EvalReplay(cp)
        ev.record("c1", IN, OUT, CFG, h("ev-1"))
        ev.record("c2", h("in-2"), h("out-2"), h("cfg-2"))
        lines = open(cp, encoding="utf-8").read().splitlines(keepends=True)
        with open(cp, "w", encoding="utf-8") as f:   # 模拟中断写残留半截行
            f.write(lines[0] + lines[1][:8])
        ev2 = EvalReplay(cp)                          # 修复前此处裸崩起不来
        ok, why = ev2.verify("c1", IN, OUT, CFG)
        check("损坏链装载不裸崩且前缀可复算", ok and why == "reproducible")
        st = ev2.persist_status()
        check("损坏隔离留证可见", st["corrupt_tail"] is not None
              and "backup=" in st["corrupt_tail"])
        check("损坏事实入链留痕",
              any(e["event"] == "chain_corrupt_isolated" for e in ev2.entries))
        backups = [n for n in os.listdir(td) if ".corrupt-" in n]
        check("损坏尾部备份文件在场", len(backups) == 1)

    # 20（0.8.0）纯内存模式持久化状态可感知
    ev = EvalReplay()
    ev.record("c1", IN, OUT, CFG)
    check("内存模式 persisted=False 可感知",
          ev.persist_status()["persisted"] is False)

    # 0.8.11 回归：链重放类型损坏裸崩同族收口（载入层隔离，对齐 approval_gate 0.8.10）
    import tempfile as _tf811
    with _tf811.TemporaryDirectory() as _td811:
        _cp = os.path.join(_td811, "typedmg.jsonl")
        with open(_cp, "w", encoding="utf-8") as f:
            f.write('{"seq": 1, "ts": "t", "event": "noop"}\n5\n')  # 好 dict 条目＋裸数字
        _g811 = EvalReplay(chain_path=_cp)
        check("类型损坏构造不裸崩", isinstance(_g811, EvalReplay))
        check("类型损坏隔离可见",
              _g811.persist_status()["corrupt_tail"] is not None)
        check("类型损坏前缀照常载入",
              any(e.get("event") == "noop" for e in _g811.entries))

    # 0.8.12 回归：字段级类型与形状损坏收口（detail 非 dict 载入隔离＋
    # verify_chain 防御性取字段，缺字段条目判链不裸崩）
    import tempfile as _tf812
    with _tf812.TemporaryDirectory() as _td812:
        # detail 字段类型损坏（字符串）：0.8.11 只守顶层，此处载入裸崩
        _cp = os.path.join(_td812, "fielddmg.jsonl")
        with open(_cp, "w", encoding="utf-8") as f:
            f.write(json.dumps({"seq": 1, "ts": "t", "event": "record",
                                "detail": "oops", "prev": "G",
                                "hash": "h"}) + "\n")
        try:
            _g812 = EvalReplay(chain_path=_cp)
            _crash812 = False
        except Exception:
            _g812, _crash812 = None, True
        check("detail 非 dict 载入不裸崩", (not _crash812)
              and isinstance(_g812, EvalReplay))
        check("detail 类型损坏并入隔离尾部",
              _g812.persist_status()["corrupt_tail"] is not None
              and [e["event"] for e in _g812.entries]
              == ["chain_corrupt_isolated"])
        # 缺字段条目：verify_chain 报断链而非 KeyError
        _cp2 = os.path.join(_td812, "missing.jsonl")
        with open(_cp2, "w", encoding="utf-8") as f:
            f.write(json.dumps({"seq": 1, "ts": "t",
                                "event": "record", "detail": {}}) + "\n")
        _g812b = EvalReplay(chain_path=_cp2)
        try:
            _ok812, _det812 = _g812b.verify_chain()
            _crash812b = False
        except Exception:
            _ok812, _det812, _crash812b = None, None, True
        check("缺字段条目判链不裸崩且报断链",
              (not _crash812b) and (not _ok812)
              and _det812["broken_at_seq"] == 1)
        # 好链 verify_chain 语义不变
        _g812c = EvalReplay()
        _g812c.record("c812", IN, OUT, CFG)
        _ok812c, _det812c = _g812c.verify_chain()
        check("好链判链语义不变", _ok812c
              and _det812c["entries"] == 1)

    passed = sum(1 for _, c in results if c)
    for name, cond in results:
        print(("PASS" if cond else "FAIL") + "  " + name)
    print(f"--- selftest: {passed}/{len(results)} passed ---")
    return passed == len(results)


if __name__ == "__main__":
    raise SystemExit(0 if selftest() else 1)
