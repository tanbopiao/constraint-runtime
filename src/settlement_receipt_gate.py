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
"""settlement_receipt_gate.py — 约束运行时·结算凭证闸 v0.1（信符，2026-11-23）

定位：约束线第五件组件。留痕重放器管「事后可复算」，本件管「事中不被迟到
消息改写」——过期的执行者（崩溃前残留、超时重试、恢复竞态）回写结果时，
凭过期凭证一律拒绝，已定状态不被污染。

核心概念：
- 凭证三要素：任务标识 task_id + 认领轮次 attempt + 当前有效凭证号 token。
- 认领即签发：凭证与「待执行 → 执行中」状态迁移在同一原子操作内签发。
- 回写即核验：核验（任务/轮次/凭证号）与状态变更在同一操作内完成；
  不匹配即拒绝且零副作用（fail-closed）。
- 重试即作废：重试与恢复签发新凭证的同时作废旧凭证，原任务在其同序
  successor 中的优先位置保留。
- 事件入哈希链：签发与核验事件追加进哈希链台账，篡改可发现，事后可复算
  （与留痕重放器、照胆规范 T2 链式锚定同构）。

诚实边界：不防能同时改写内存与台账文件的本地攻击者；防篡改主张仅限
「对账不一致可发现」。

用法：
    from settlement_receipt_gate import SettlementGate
    gate = SettlementGate()
    rcpt = gate.claim("task-1")            # 签发凭证
    gate.settle("task-1", rcpt["token"], "ok")   # 有效回写 → 接受
    gate.settle("task-1", "stale-token", "ok")   # 过期回写 → 拒绝零副作用

CLI 自检：
    settlement_receipt_gate.py selftest
"""

import copy
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import time


def _entry_hash(seq, ts, event, detail, prev):
    payload = json.dumps({"seq": seq, "ts": ts, "event": event,
                          "detail": detail, "prev": prev},
                         ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _jsonable(value):
    """v0.7.8：入链值可序列化契约——不可序列化值进 detail 会让 _append
    在内存变更之后裸崩，造成「内存已改、链上无账」的半提交。"""
    try:
        json.dumps(value)
        return True
    except (TypeError, ValueError):
        return False


class SettlementGate:
    """结算凭证闸：认领即签发、回写即核验、重试即作废。"""

    def __init__(self, chain_path=None):
        self.chain_path = chain_path
        self.entries = []          # 哈希链事件
        self.tasks = {}            # task_id -> {"attempt": int, "token": str|None,
        #                            "state": "pending"|"processing"|"settled",
        #                            "priority_slot": int}
        self._slot = 0
        # v0.8.2：持久化健康态（persist_status 读出口可见，对齐 approval_gate 0.8.1）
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
        # v0.8.2：原子替换（对齐 approval_gate 0.8.1 招数）——此前 open("w")
        # 覆盖写一打开即截断原链，写中途失败即销毁全部链上证据，且 OSError
        # 裸崩炸穿主流程；改 tmp+fsync+os.replace，写失败降级内存留痕
        # persist_status 可见，不阻塞主流程。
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
        # v0.8.2：损坏隔离留证不阻塞启动（对齐 approval_gate 0.8.1 招数）——
        # 此前半截 JSON 行 json.loads 裸崩，一次中断写坏链文件后实例永久
        # 起不来。完整前缀照常载入，损坏尾部隔离备份留证，损坏事实入链
        # 留痕；断链位置由 verify_chain 侧哈希校验判定。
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
        self._replay_state()

    def persist_status(self):
        """v0.8.2：持久化状态读出口（对齐 approval_gate 0.8.1）——纯内存
        模式 persisted=False 调用方可感知，写失败与损坏隔离不再静默。"""
        return {"persisted": self.chain_path is not None,
                "flush_errors": self._persist_errors,
                "last_flush_error": self._last_flush_error,
                "corrupt_tail": self._corrupt_tail}
        self._replay_state()

    def _replay_state(self):
        """0.5.4：从链重放重建任务状态。

        此前只恢复 entries 不恢复 tasks——重启后已结算任务在内存里查无此任务，
        再认领被当作新任务签发凭证，「防假完成」被重启整个绕过（0.5.2 的
        already_settled 拒绝只在内存态有效）。恢复路径必须与内存路径同权：
        claim/settle 事件逐条重放；凭证号本就不落盘（secrets 随机），重启后
        旧凭证一律按失效处理（stale_receipt 拒绝），恢复后须显式 retry 重认领。
        """
        self.tasks = {}
        self._slot = 0
        for e in self.entries:
            d = e.get("detail") or {}
            ev = e.get("event")
            if ev == "claim":
                tid = d.get("task")
                task = self.tasks.get(tid)
                if task is None:
                    self._slot += 1
                    task = {"attempt": 0, "token": None, "state": "pending",
                            "priority_slot": self._slot}
                    self.tasks[tid] = task
                task["attempt"] = d.get("attempt", task["attempt"] + 1)
                task["token"] = None
                task["state"] = "processing"
            elif ev == "settle":
                task = self.tasks.get(d.get("task"))
                if task is not None:
                    task["state"] = "settled"
                    task["token"] = None
        # claim_rejected / settle_rejected 不改状态，重放时跳过

    def verify_chain(self):
        prev = "GENESIS"
        for e in self.entries:
            expect = _entry_hash(e["seq"], e["ts"], e["event"], e["detail"], prev)
            if e["prev"] != prev or e["hash"] != expect:
                return False, {"broken_at_seq": e["seq"]}
            prev = e["hash"]
        return True, {"entries": len(self.entries)}

    # ---------- 三铁律 ----------

    def claim(self, task_id):
        """认领即签发：状态迁移与凭证签发同一原子操作。

        v0.7.8：task_id 字符串契约——不可哈希标识此前在查表处裸崩
        TypeError 零留痕（agent-eval-engine 0.3.7 标识通道同族），
        现拒绝路径入链留痕后返回 None，与 already_settled 拒绝同口径。
        """
        if not isinstance(task_id, str):
            self._append("claim_rejected",
                         {"task": repr(task_id), "reason": "invalid_task_id"})
            return None
        task = self.tasks.get(task_id)
        if task is None:
            self._slot += 1
            task = {"attempt": 0, "token": None, "state": "pending",
                    "priority_slot": self._slot}
            self.tasks[task_id] = task
        if task["state"] == "settled":
            # 0.5.2：已结算任务再认领属可疑重执行企图，拒绝且入链留痕
            self._append("claim_rejected",
                         {"task": task_id, "reason": "already_settled"})
            return None
        task["attempt"] += 1
        task["token"] = secrets.token_hex(16)
        task["state"] = "processing"   # 与上一行同操作内完成，原子边界
        self._append("claim", {"task": task_id, "attempt": task["attempt"]})
        return {"task_id": task_id, "attempt": task["attempt"],
                "token": task["token"]}

    def settle(self, task_id, token, outcome):
        """回写即核验：核验与状态变更同一操作，不匹配零副作用。

        0.5.2：拒绝路径（未知任务/非执行中/过期凭证）同步入哈希链——
        过期凭证回写正是最需事后可复算的安全事件，拒绝留痕不属副作用。

        v0.7.8：标识与回写值契约前置——task_id 非字符串拒绝入链；
        outcome 不可序列化时若放行到 _append，会在状态已改、凭证已清
        之后裸崩，造成「内存已 settled、链上无 settle 事件」的半提交
        （重启重放回 processing，已完成的任务可被重复执行）。契约校验
        全部前置到任何内存变更之前。
        """
        if not isinstance(task_id, str):
            self._append("settle_rejected",
                         {"task": repr(task_id), "reason": "invalid_task_id"})
            return False, "invalid_task_id"
        if not _jsonable(outcome):
            self._append("settle_rejected",
                         {"task": task_id, "reason": "invalid_outcome"})
            return False, "invalid_outcome"
        task = self.tasks.get(task_id)
        if task is None:
            self._append("settle_rejected",
                         {"task": task_id, "reason": "unknown_task"})
            return False, "unknown_task"
        if task["state"] != "processing":
            self._append("settle_rejected",
                         {"task": task_id, "reason": "not_processing"})
            return False, "not_processing"
        if token is None or not isinstance(token, str) or \
                not hmac.compare_digest(token, task["token"] or ""):
            self._append("settle_rejected",
                         {"task": task_id, "reason": "stale_receipt"})
            return False, "stale_receipt"   # 过期/伪造凭证：拒绝，状态不动（0.4.1 改常数时间比较）
        task["state"] = "settled"           # 核验通过后同一操作内变更
        task["token"] = None
        self._append("settle", {"task": task_id, "attempt": task["attempt"],
                                "outcome": outcome})
        return True, "settled"

    def retry(self, task_id):
        """重试即作废：新凭证生效、旧凭证作废，优先位保留。"""
        task = self.tasks.get(task_id)
        if task is None or task["state"] == "settled":
            return None
        return self.claim(task_id)   # attempt+1，旧 token 被覆盖作废

    def priority_of(self, task_id):
        task = self.tasks.get(task_id)
        return task["priority_slot"] if task else None


# ---------- CLI 自检 ----------

def selftest():
    results = []

    def check(name, cond):
        results.append((name, bool(cond)))

    # 1 有效回写接受
    g = SettlementGate()
    r = g.claim("t1")
    ok, why = g.settle("t1", r["token"], "ok")
    check("有效凭证回写接受", ok and why == "settled")

    # 2 过期凭证回写拒绝且零副作用
    g = SettlementGate()
    r1 = g.claim("t2")
    g.retry("t2")                      # 旧凭证作废
    ok, why = g.settle("t2", r1["token"], "ok")
    check("过期凭证回写拒绝", (not ok) and why == "stale_receipt")
    check("拒绝后状态未被污染", g.tasks["t2"]["state"] == "processing")

    # 3 崩溃恢复：新凭证生效、旧凭证作废
    g = SettlementGate()
    g.claim("t3")
    r2 = g.retry("t3")                 # 模拟恢复后重新认领
    ok, _ = g.settle("t3", r2["token"], "ok")
    check("恢复后新凭证回写接受", ok)
    check("恢复后旧凭证已作废", g.settle("t3", "old", "ok") == (False, "not_processing"))

    # 4 重复回写拒绝
    g = SettlementGate()
    r = g.claim("t4")
    g.settle("t4", r["token"], "ok")
    ok, why = g.settle("t4", r["token"], "ok")
    check("重复回写拒绝", (not ok) and why == "not_processing")

    # 5 未知任务拒绝
    g = SettlementGate()
    check("未知任务拒绝", g.settle("ghost", "x", "ok") == (False, "unknown_task"))

    # 6 优先位保留：重试不改变任务在同序队列中的位置
    g = SettlementGate()
    g.claim("a"); g.claim("b"); g.claim("c")
    slot_before = g.priority_of("b")
    g.retry("b")
    check("重试后优先位保留", g.priority_of("b") == slot_before)

    # 7 哈希链校验通过
    g = SettlementGate()
    r = g.claim("t5"); g.settle("t5", r["token"], "ok")
    ok, detail = g.verify_chain()
    check("哈希链校验通过", ok and detail["entries"] == 2)

    # 8 篡改发现：改任何一条，从该条起哈希对不上
    g.entries[0]["detail"]["task"] = "tampered"
    ok, detail = g.verify_chain()
    check("篡改可发现", (not ok) and detail["broken_at_seq"] == 1)

    # 9 已结算任务不再签发凭证
    g = SettlementGate()
    r = g.claim("t6"); g.settle("t6", r["token"], "ok")
    check("已结算不再签发", g.claim("t6") is None)

    # 10（0.5.2）过期凭证拒绝事件入链
    g = SettlementGate()
    r1 = g.claim("t7"); g.retry("t7")
    g.settle("t7", r1["token"], "ok")     # 过期凭证回写被拒
    kinds = [e["event"] for e in g.entries]
    check("过期凭证拒绝入链", "settle_rejected" in kinds and
          any(e["detail"].get("reason") == "stale_receipt"
              for e in g.entries if e["event"] == "settle_rejected"))

    # 11（0.5.2）未知任务拒绝入链
    g = SettlementGate()
    g.settle("ghost", "x", "ok")
    check("未知任务拒绝入链",
          any(e["event"] == "settle_rejected" and
              e["detail"].get("reason") == "unknown_task" for e in g.entries))

    # 12（0.5.2）已结算任务再认领拒绝入链
    g = SettlementGate()
    r = g.claim("t8"); g.settle("t8", r["token"], "ok")
    g.claim("t8")                          # 可疑重执行企图
    check("已结算再认领拒绝入链",
          any(e["event"] == "claim_rejected" and
              e["detail"].get("reason") == "already_settled" for e in g.entries))

    # 13（0.5.2）拒绝留痕后哈希链仍自洽
    ok, _ = g.verify_chain()
    check("拒绝留痕后验链通过", ok)

    # 14（0.5.4）重启恢复：已结算任务再认领仍拒绝（防假完成不被重启绕过）
    fd14, chain14 = tempfile.mkstemp(suffix=".jsonl")
    os.close(fd14); os.unlink(chain14)
    g14a = SettlementGate(chain_path=chain14)
    r14 = g14a.claim("t14"); g14a.settle("t14", r14["token"], "ok")
    g14b = SettlementGate(chain_path=chain14)   # 模拟重启
    check("重启后已结算任务再认领拒绝", g14b.claim("t14") is None)
    check("重启后拒绝事件入链且验链通过",
          any(e["event"] == "claim_rejected"
              and e["detail"].get("reason") == "already_settled"
              for e in g14b.entries) and g14b.verify_chain()[0])

    # 15（0.5.4）重启恢复：未结算任务的旧凭证一律失效，retry 后新凭证可回写
    fd15, chain15 = tempfile.mkstemp(suffix=".jsonl")
    os.close(fd15); os.unlink(chain15)
    g15a = SettlementGate(chain_path=chain15)
    r15 = g15a.claim("t15")                     # 认领后不结算，模拟执行者崩溃
    g15b = SettlementGate(chain_path=chain15)   # 重启
    ok15, why15 = g15b.settle("t15", r15["token"], "ok")
    check("重启后旧凭证回写拒绝（fail-closed）",
          (not ok15) and why15 == "stale_receipt")
    r15b = g15b.retry("t15")
    check("重启后 retry 重认领可回写",
          r15b is not None and g15b.settle("t15", r15b["token"], "ok") == (True, "settled"))
    check("重启恢复后验链通过", g15b.verify_chain()[0])
    os.unlink(chain14); os.unlink(chain15)

    # 16（0.7.8）标识通道契约：不可哈希 task_id 拒绝入链，不再裸崩
    g = SettlementGate()
    check("claim 不可哈希 task_id 拒绝", g.claim(["t"]) is None)
    check("claim 契约拒绝入链",
          any(e["event"] == "claim_rejected"
              and e["detail"].get("reason") == "invalid_task_id"
              for e in g.entries))
    ok, why = g.settle(["t"], "x", "ok")
    check("settle 不可哈希 task_id 拒绝",
          (not ok) and why == "invalid_task_id"
          and any(e["event"] == "settle_rejected"
                  and e["detail"].get("reason") == "invalid_task_id"
                  for e in g.entries))

    # 17（0.7.8）写入口半提交封堵：不可序列化 outcome 在内存变更前拒绝
    g = SettlementGate()
    r = g.claim("t17")
    ok, why = g.settle("t17", r["token"], object())
    check("settle 不可序列化 outcome 拒绝",
          (not ok) and why == "invalid_outcome")
    check("拒绝后内存态零污染（仍 processing、凭证在位）",
          g.tasks["t17"]["state"] == "processing"
          and g.tasks["t17"]["token"] == r["token"])
    check("拒绝路径入链且验链通过",
          any(e["event"] == "settle_rejected"
              and e["detail"].get("reason") == "invalid_outcome"
              for e in g.entries) and g.verify_chain()[0])
    ok, why = g.settle("t17", r["token"], {"result": "ok"})
    check("合法 outcome 回写不受影响", ok and why == "settled")

    # N v0.8.2：覆盖写零防线＋半截链损坏隔离——不再销毁原链、不再裸崩
    import tempfile as _tf832
    with _tf832.TemporaryDirectory() as td:
        cp = os.path.join(td, "chain.jsonl")
        g4 = SettlementGate(chain_path=cp)
        g4.claim("task-1")
        original = open(cp, encoding="utf-8").read()
        cp2 = os.path.join(td, "half.jsonl")
        with open(cp2, "w", encoding="utf-8") as f:
            f.write(original + '{"seq": 9, "ha')  # 半截行
        g5 = SettlementGate(chain_path=cp2)
        check("半截链构造不裸崩", isinstance(g5, SettlementGate))
        check("半截链损坏隔离可见",
              g5.persist_status()["corrupt_tail"] is not None)
        check("损坏留证备份落盘",
              len([n for n in os.listdir(td) if ".corrupt-" in n]) == 1)
        check("损坏事实入链",
              any(e["event"] == "chain_corrupt_isolated" for e in g5.entries))
        check("完整前缀照常载入", len(g5.entries) >= 1)
        g5.claim("task-2")
        check("隔离后新写入可重载",
              SettlementGate(chain_path=cp2).verify_chain()[0])
        check("原子写零 tmp 残迹",
              not [n for n in os.listdir(td) if n.endswith(".tmp")])
        check("纯内存模式 persist_status 可感知",
              SettlementGate().persist_status()["persisted"] is False)
        check("落盘重载后链校验通过",
              SettlementGate(chain_path=cp).verify_chain()[0])

    # 入链载荷深拷贝脱钩（v0.8.3，浅引用入链族）：settle 的 outcome 以
    # 调用方引用入链时，调用方持同一引用原地私改不得毒化内存链，也不得
    # 随下一次 _flush 把改写内容冲上盘致磁盘链哈希与内容错位。
    gs = SettlementGate()
    gs.claim("t-deep")
    outcome = {"result": "ok"}
    gs.settle("t-deep", gs.tasks["t-deep"]["token"], outcome)
    outcome["result"] = "forged"     # 无辜改写：不得毒化链
    check("引用入链_私改不毒化内存链", gs.verify_chain()[0])
    gs.claim("t-deep2")
    ev = [e for e in gs.entries if e["event"] == "settle"][0]
    check("引用入链_磁盘内容与哈希一致",
          ev["detail"]["outcome"] == {"result": "ok"})

    # 0.8.11 回归：链重放类型损坏裸崩同族收口（载入层隔离，对齐 approval_gate 0.8.10）
    import tempfile as _tf811
    with _tf811.TemporaryDirectory() as _td811:
        _cp = os.path.join(_td811, "typedmg.jsonl")
        with open(_cp, "w", encoding="utf-8") as f:
            f.write('{"seq": 1, "ts": "t", "event": "noop"}\n5\n')  # 好 dict 条目＋裸数字
        _g811 = SettlementGate(chain_path=_cp)
        check("类型损坏构造不裸崩", isinstance(_g811, SettlementGate))
        check("类型损坏隔离可见",
              _g811.persist_status()["corrupt_tail"] is not None)
        check("类型损坏前缀照常载入",
              any(e.get("event") == "noop" for e in _g811.entries))

    passed = sum(1 for _, c in results if c)
    for name, cond in results:
        print(("PASS" if cond else "FAIL") + "  " + name)
    print(f"--- selftest: {passed}/{len(results)} passed ---")
    return passed == len(results)


if __name__ == "__main__":
    raise SystemExit(0 if selftest() else 1)
