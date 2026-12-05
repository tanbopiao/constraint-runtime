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
"""replay_ledger.py — 约束运行时·留痕重放器 v0.1（架构补齐方案组件四，2026-11-22）

定位：每一次判定都入哈希链台账；第三方可用留存的事件与规则包离线重放，
重算结论与原判一致才算「可复算」。与评测侧证据链同构，覆盖运行时干预。

核心概念：
- 台账：append-only，每条 = 序号 + 时间戳 + 事件 + 原判 + 前链哈希，条目哈希环环相扣。
- 链校验：任何一条被篡改，从该条起哈希对不上（诚实边界：不防能同时改文件与
  台账的本地攻击者，防篡改主张仅限「对账不一致可发现」）。
- 重放：用当前规则包对留存事件重新求值，比对原判——一致率即「可复算」的直接证据。

用法：
    from replay_ledger import ReplayLedger
    led = ReplayLedger("/path/to/ledger.jsonl")
    led.append(event, verdict)
    ok, detail = led.verify_chain()
    mismatches = led.replay(engine)   # engine = fence_rule_engine.FenceEngine

CLI 自检：
    replay_ledger.py selftest
"""

import copy
import hashlib
import json
import os
import time


def _entry_hash(seq, ts, event, verdict, prev):
    payload = json.dumps({"seq": seq, "ts": ts, "event": event,
                          "verdict": verdict, "prev": prev},
                         ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class ReplayLedger:
    def __init__(self, path=None):
        self.path = path
        self.entries = []
        # v0.8.7：持久化健康态（persist_status 读出口可见，对齐 eval_replay
        # 0.8.0 / registry_gate 0.8.2 同族口径）
        self._persist_errors = 0
        self._last_flush_error = None
        self._corrupt_tail = None
        if path and os.path.exists(path):
            self._load()

    def _load(self):
        # v0.8.7：损坏隔离留证不阻塞启动（对齐 eval_replay 0.8.2 /
        # registry_gate 0.8.2 同族修法）——此前半截 JSON 行 json.loads
        # 裸崩，一次中断写坏链文件后实例永久起不来（fail-closed 退化成
        # fail-broken）。完整前缀照常载入，损坏尾部隔离备份留证并原子
        # 摘除（本件落盘为追加写，不摘除则坏字节永驻文件、每次重启重复
        # 隔离且坏尾之后的合法条目反复被弃）；损坏事实入链留痕，断链
        # 位置由 verify_chain 判定。
        try:
            with open(self.path, "rb") as f:
                raw = f.read()
        except OSError as exc:
            self._persist_errors += 1
            self._last_flush_error = "load_failed %s" % exc
            return
        lines = raw.splitlines(keepends=True)
        entries, corrupt_bytes, good_lines = [], b"", []
        for i, line in enumerate(lines):
            if not line.strip():
                continue
            try:
                entries.append(json.loads(line.decode("utf-8")))
                good_lines.append(line)
            except (ValueError, UnicodeDecodeError):
                corrupt_bytes = b"".join(lines[i:])
                break
        self.entries = entries
        if corrupt_bytes:
            self._corrupt_tail = "%d bytes isolated at entry %d" % (
                len(corrupt_bytes), len(entries) + 1)
            try:
                bak = "%s.corrupt-%s" % (
                    self.path, time.strftime("%Y%m%d%H%M%S"))
                with open(bak, "wb") as f:
                    f.write(corrupt_bytes)
                self._corrupt_tail += " backup=%s" % os.path.basename(bak)
            except OSError:
                pass
            # 原子摘除坏尾：文件重写为完整前缀，此后追加写不受坏字节影响
            try:
                tmp_path = self.path + ".tmp"
                with open(tmp_path, "wb") as f:
                    f.writelines(good_lines)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, self.path)
            except OSError as exc:
                self._persist_errors += 1
                self._last_flush_error = "corrupt_tail_rewrite_failed %s" % exc
            try:
                self.append({"chain_corrupt_isolated":
                             {"detail": self._corrupt_tail}},
                            {"decision": "isolated"})
            except Exception:
                pass

    def persist_status(self):
        """v0.8.7：持久化健康态读出口（对齐 eval_replay 0.8.0）——纯内存
        读取，不产生任何写操作。"""
        return {"path": self.path,
                "persist_errors": self._persist_errors,
                "last_flush_error": self._last_flush_error,
                "corrupt_tail": self._corrupt_tail}

    def append(self, event, verdict, ts=None):
        """追加一条判定留痕；返回条目哈希。"""
        # v0.8.5：入参侧浅引用收口（浅引用族第九落点，对齐 coord_gate
        # 0.8.3 同族修法）——event/verdict 若携带调用方对象引用，哈希按
        # 当时内容计算，调用方追加后原地私改即令内存验链报篡改，且下一次
        # 落盘把改写内容冲上盘致磁盘链哈希与内容永久错位。入参即快照脱钩。
        event = copy.deepcopy(event)
        verdict = copy.deepcopy(verdict)
        seq = len(self.entries)
        ts = ts if ts is not None else time.time()
        prev = self.entries[-1]["hash"] if self.entries else "GENESIS"
        h = _entry_hash(seq, ts, event, verdict, prev)
        entry = {"seq": seq, "ts": ts, "event": event,
                 "verdict": verdict, "prev": prev, "hash": h}
        self.entries.append(entry)
        if self.path:
            # v0.8.7：写失败降级内存留痕不阻塞主流程（对齐 eval_replay
            # 0.8.0 招数）——此前 OSError（路径失效/权限变化/介质故障）
            # 裸崩炸穿调用方主流程；条目仍在内存链上，persist_status
            # 读出口可见降级事实。
            try:
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            except OSError as exc:
                self._persist_errors += 1
                self._last_flush_error = "%s %s" % (
                    time.strftime("%Y-%m-%dT%H:%M:%S+08:00"), exc)
        return h

    def events(self, kind=None, limit=20):
        """台账读出口：统计全链事件分类（含全部拒绝/接管留痕），
        可按事件顶层键过滤，返回最近 limit 条摘要。
        修复「台账事件有写无读」：写入面丰富而操作面只能验真伪、
        看不到链上发生了什么（0.7.9）。"""
        stats = {}
        for e in self.entries:
            for k in e["event"]:
                stats[k] = stats.get(k, 0) + 1
        matched = [e for e in self.entries
                   if kind is None or kind in e["event"]]
        window = matched[-limit:] if (limit and limit > 0) else matched
        return {"total_entries": len(self.entries),
                "kinds": stats,
                "matched": len(matched),
                "events": [{"seq": e["seq"], "ts": e["ts"],
                            # v0.8.4：event 深拷贝快照出户——此前直接引用内部
                            # 条目的 event dict（读出口浅引用族第七落点），
                            # 调用方私改返回值即毒化内存链，verify_chain
                            # 报篡改且与真实攻击不可分辨。
                            "event": copy.deepcopy(e["event"]),
                            "decision": e["verdict"].get("decision")
                            if isinstance(e["verdict"], dict) else e["verdict"]}
                           for e in window]}

    def verify_chain(self):
        """全链校验：逐条重算哈希并核对前链指针。"""
        prev = "GENESIS"
        for e in self.entries:
            expect = _entry_hash(e["seq"], e["ts"], e["event"], e["verdict"], prev)
            if e["prev"] != prev:
                return False, {"broken_at": e["seq"], "reason": "前链指针不符"}
            if e["hash"] != expect:
                return False, {"broken_at": e["seq"], "reason": "条目哈希不符（疑似篡改）"}
            prev = e["hash"]
        return True, {"entries": len(self.entries), "head": prev}

    def replay(self, engine):
        """用当前规则包重放全部留存事件，返回与原判不一致的清单。"""
        mismatches = []
        for e in self.entries:
            try:
                v = engine.evaluate(e["event"])
                if v["decision"] != e["verdict"].get("decision"):
                    mismatches.append({"seq": e["seq"],
                                       "original": e["verdict"].get("decision"),
                                       "replayed": v["decision"]})
            except Exception as exc:
                mismatches.append({"seq": e["seq"], "original": e["verdict"].get("decision"),
                                   "replayed": "ERROR", "error": str(exc)})
        total = len(self.entries)
        return {"total": total, "consistent": total - len(mismatches),
                "mismatches": mismatches,
                "reproducible": (total > 0 and not mismatches)}


def selftest():
    import tempfile
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("  PASS  " if cond else "  FAIL  ") + name)
        ok = ok and cond

    pkg = {"package": "自检", "version": "t1", "fail_closed": True,
           "rules": [{"id": "R1", "title": "大额", "status": "live",
                      "match": {"field": "fields.amount", "op": ">", "value": 3000},
                      "message": "超限"}]}

    with tempfile.TemporaryDirectory() as td:
        rp = os.path.join(td, "rules.json")
        lp = os.path.join(td, "ledger.jsonl")
        with open(rp, "w", encoding="utf-8") as f:
            json.dump(pkg, f, ensure_ascii=False)

        # 引擎与台账（延迟导入避免循环依赖；自检时同目录）
        sys_path = os.path.dirname(os.path.abspath(__file__))
        if sys_path not in __import__("sys").path:
            __import__("sys").path.insert(0, sys_path)
        from fence_rule_engine import FenceEngine
        eng = FenceEngine(rp)

        led = ReplayLedger(lp)
        ev1 = {"fields": {"amount": 5000}}
        ev2 = {"fields": {"amount": 100}}
        led.append(ev1, eng.evaluate(ev1))
        led.append(ev2, eng.evaluate(ev2))

        chain_ok, detail = led.verify_chain()
        check("哈希链校验通过", chain_ok and detail["entries"] == 2)

        rep = led.replay(eng)
        check("重放与原判完全一致（可复算）", rep["reproducible"] and rep["consistent"] == 2)

        # 篡改中间一条的事件内容 → 链校验应发现
        led.entries[0]["event"]["fields"]["amount"] = 1
        chain_ok, detail = led.verify_chain()
        check("篡改条目 → 链校验发现不一致", not chain_ok and detail["broken_at"] == 0)

        # 持久化：新实例从文件恢复后链仍可校验
        led2 = ReplayLedger(lp)
        # 注意：文件里是未篡改的正本
        chain_ok2, _ = led2.verify_chain()
        check("从文件恢复后链校验仍通过", chain_ok2)

        # 0.7.9 回归：台账事件有写无读——读出口能统计、过滤、取回事件内容
        led2.append({"gate": "coord_arbitrate", "action": "reject",
                     "reason": "invalid_confidence"}, {"decision": "reject"})
        led2.append({"gate": "output_issue", "action": "reject",
                     "reason": "symbol_replay"}, {"decision": "reject"})
        led2.append({"takeover_restore_refused": {"why": "chain_broken"}},
                    {"decision": "refused"})
        ev_out = led2.events()
        check("读出口统计全链事件分类（含拒绝留痕）",
              ev_out["total_entries"] == 5
              and ev_out["kinds"].get("gate") == 2
              and ev_out["kinds"].get("takeover_restore_refused") == 1)
        ev_filtered = led2.events(kind="takeover_restore_refused")
        check("按事件类型过滤只返回匹配条目",
              ev_filtered["matched"] == 1
              and ev_filtered["events"][0]["decision"] == "refused")
        ev_rejects = led2.events(kind="gate", limit=1)
        check("limit 截取最近条目且内容与写入一致",
              len(ev_rejects["events"]) == 1
              and ev_rejects["events"][0]["event"]["reason"] == "symbol_replay"
              and ev_rejects["events"][0]["seq"] == 3)
        ev_empty = ReplayLedger().events()
        check("空台账读出口零噪音（total 0 不报错）",
              ev_empty["total_entries"] == 0 and ev_empty["events"] == [])

        # 0.8.4 回归：读出口浅引用泄漏——events() 返回的 event 须与内部
        # 条目脱钩，私改返回值不得毒化内存链（读出口浅引用族第七落点）
        led3 = ReplayLedger()
        led3.append({"action": "delete", "target": "x"}, {"decision": "deny"})
        snap = led3.events()["events"][0]["event"]
        check("读出口 event 与内部条目脱钩（非同一引用）",
              snap is not led3.entries[0]["event"])
        snap["action"] = "read"
        chain_ok3, _ = led3.verify_chain()
        check("私改读出口返回值不毒化内存链", chain_ok3)
        rep3 = led3.replay(type("E", (), {"evaluate": staticmethod(
            lambda ev: {"decision": "deny" if ev.get("action") == "delete"
                        else "allow"})})())
        check("私改读出口返回值不污染复算", rep3["reproducible"])

        # 0.8.5 回归：入参侧浅引用收口——append 的 event/verdict 按引用
        # 入链上条目，追加后原地私改即令内存验链报篡改、落盘内容与哈希
        # 永久错位（浅引用族第九落点，与 coord_gate 0.8.3 同族）。
        led4 = ReplayLedger()
        v_in = {"action": "delete", "target": "x"}
        v_verdict = {"decision": "deny"}
        led4.append(v_in, v_verdict)
        v_in["action"] = "read"                      # 追加后原地私改同一引用
        v_verdict["decision"] = "allow（篡改）"
        check("append入参与链上条目脱钩（非同一引用）",
              led4.entries[0]["event"] is not v_in
              and led4.entries[0]["verdict"] is not v_verdict)
        chain_ok4, _ = led4.verify_chain()
        check("append入参私改不毒化内存链", chain_ok4)
        check("append入参私改不毒化条目内容",
              led4.entries[0]["event"]["action"] == "delete"
              and led4.entries[0]["verdict"]["decision"] == "deny")

        # 0.8.7 回归：损坏隔离留证不阻塞启动——半截 JSON 行此前令构造
        # 裸崩（同族修法 eval_replay 0.8.2 / registry_gate 0.8.2，
        # 本件漏网），完整前缀照常载入、坏尾隔离备份留证、原子摘除。
        lp5 = os.path.join(td, "ledger5.jsonl")
        led5 = ReplayLedger(lp5)
        led5.append({"action": "delete", "target": "x"}, {"decision": "deny"})
        led5.append({"action": "read", "target": "y"}, {"decision": "allow"})
        with open(lp5, "r", encoding="utf-8") as f:
            raw5 = f.read()
        lines5 = raw5.rstrip("\n").split("\n")
        with open(lp5, "w", encoding="utf-8") as f:
            f.write("\n".join(lines5[:-1]) + "\n" + lines5[-1][:20])
        led5r = ReplayLedger(lp5)                      # 修复前此处 JSONDecodeError
        check("半截链不阻塞启动（完整前缀照常载入＋隔离事件入链）",
              len(led5r.entries) == 2
              and led5r.entries[0]["event"]["action"] == "delete"
              and "chain_corrupt_isolated" in led5r.entries[1]["event"])
        check("坏尾隔离留证 persist_status 可见",
              led5r.persist_status()["corrupt_tail"] is not None
              and "backup=" in led5r.persist_status()["corrupt_tail"])
        ok5, _ = led5r.verify_chain()
        check("隔离后内存链校验通过", ok5)
        check("损坏事实入链留痕",
              any("chain_corrupt_isolated" in e["event"] for e in led5r.entries))
        with open(lp5, "rb") as f:
            on_disk5 = f.read()
        check("坏尾原子摘除（磁盘不再含坏字节）",
              b"\xff" not in on_disk5
              and on_disk5.decode("utf-8").rstrip("\n").split("\n").__len__()
              == len(led5r.entries))
        led5r.append({"action": "audit"}, {"decision": "allow"})
        ok5b, _ = ReplayLedger(lp5).verify_chain()
        check("摘除后追加写恢复正常且重启可验", ok5b)

        # 0.8.7 回归：写失败降级内存留痕不阻塞主流程——OSError 此前
        # 裸崩炸穿调用方（对齐 eval_replay 0.8.0 招数）。
        led6 = ReplayLedger()                          # 构造不落盘
        led6.path = os.path.join(td)                   # path 指向目录必 OSError
        h6 = led6.append({"action": "delete"}, {"decision": "deny"})
        check("写失败不裸崩、条目仍在内存链", bool(h6) and len(led6.entries) == 1)
        check("写失败 persist_status 可见",
              led6.persist_status()["persist_errors"] == 1
              and led6.persist_status()["last_flush_error"] is not None)
        ok6, _ = led6.verify_chain()
        check("写失败后内存链仍可校验", ok6)

    print("SELFTEST %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        sys.exit(selftest())
    print(__doc__)
