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
"""output_gate.py — 约束运行时·输出闸 v0.1（L3 输出治理，2026-11-28）

定位：对齐《元枢 Agent OS 能力对齐规范 v0.1》第 03/04 章——官方攻关清单
「安全治理」项的输出侧算子。行为闸管「进去之前」，本件管「出来之后」：
智能体的输出在到达外部世界前，先过三道关——信符、限额、灰度。

核心概念：
- 无信符不出闸：每份对外输出必须先签发信符（内容哈希绑定），
  发布时核验信符与内容一致；无信符或内容不符一律拒绝（fail-closed）；
- 信符单次有效：同一信符不能发布两次，防重放；
- 限额即配额：每个身份每日签发配额，超配额拒绝——输出洪水的闸门；
- 灰度即水位：新版本输出按灰度比例放行到稳定通道，其余进影子通道，
  水位账本可查，出问题可回退；
- 事件入哈希链：签发、发布、拒绝、灰度分流全部入链，篡改可发现。

诚实边界：本件管「输出是否被授权发出」，不管「输出内容是否正确」——
内容正确性属于评测准入（L6）的职责；不防能同时改写内存与台账文件的
本地攻击者。配额计数设 chain_path 即随台账落盘，重启从台账重建
（0.5.0 评审修正）；信符单次有效状态仍为内存态，重启丢失即失效——
丢的是「不能再发」的能力，方向 fail-closed。

用法：
    from output_gate import OutputGate
    gate = OutputGate(daily_quota=100)
    sym = gate.issue("agent-1", "hello world")     # 签发信符
    ok, why = gate.release(sym["symbol"], "hello world")  # 核验发布
    ok, why = gate.release(sym["symbol"], "hello world")  # 重放 → 拒绝

CLI 自检：
    output_gate.py selftest
"""

import copy
import hashlib
import json
import os
import secrets
import time


def _entry_hash(seq, ts, event, detail, prev):
    payload = json.dumps({"seq": seq, "ts": ts, "event": event,
                          "detail": detail, "prev": prev},
                         ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class OutputGate:
    """输出闸：无信符不出闸、信符单次有效、限额即配额、灰度即水位。"""

    def __init__(self, chain_path=None, daily_quota=1000, gray_ratio=0.0):
        self.chain_path = chain_path
        self.daily_quota = daily_quota
        self.gray_ratio = gray_ratio      # 新版本进稳定通道的比例 0.0~1.0
        self.entries = []
        self.symbols = {}                 # symbol -> {"agent","content_hash","used","version"}
        self.issued_today = {}            # agent -> count
        self._day = time.strftime("%Y-%m-%d")
        # v0.8.2：持久化健康态（persist_status 读出口可见，对齐 approval_gate 0.8.1）
        self._persist_errors = 0
        self._last_flush_error = None
        self._corrupt_tail = None
        if chain_path and os.path.exists(chain_path):
            self._load_chain()
            self._rebuild_quota()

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

    def persist_status(self):
        """v0.8.2：持久化状态读出口（对齐 approval_gate 0.8.1）——纯内存
        模式 persisted=False 调用方可感知，写失败与损坏隔离不再静默。"""
        return {"persisted": self.chain_path is not None,
                "flush_errors": self._persist_errors,
                "last_flush_error": self._last_flush_error,
                "corrupt_tail": self._corrupt_tail}

    def _rebuild_quota(self):
        """从台账重建当日配额计数（0.5.0 评审修正：配额重启不清零）。
        台账逐笔记录 issue 事件，按当日时间戳过滤重放计数；
        跨日条目不计入，日切仍由 _roll_day 负责。"""
        for e in self.entries:
            if e.get("event") == "issue" and e.get("ts", "")[:10] == self._day:
                agent = e.get("detail", {}).get("agent")
                self.issued_today[agent] = self.issued_today.get(agent, 0) + 1

    def verify_chain(self):
        prev = "GENESIS"
        for e in self.entries:
            expect = _entry_hash(e["seq"], e["ts"], e["event"], e["detail"], prev)
            if e["prev"] != prev or e["hash"] != expect:
                return False, {"broken_at_seq": e["seq"]}
            prev = e["hash"]
        return True, {"entries": len(self.entries)}

    def _roll_day(self):
        today = time.strftime("%Y-%m-%d")
        if today != self._day:
            self._day = today
            self.issued_today = {}

    # ---------- 签发 ----------

    def issue(self, agent_id, content, version="v1"):
        """签发信符：绑定内容哈希与身份，受每日配额约束。

        v0.7.8：标识与入链值契约前置——agent_id/version 不可哈希或
        不可序列化、content 非字符串此前在查表、content.encode 或
        _append 处裸崩；半提交变体（配额内存已扣、信符已入册、链上
        无 issue 事件）会让重启后的配额重建少计、限额被绕过。契约
        校验全部前置到配额扣减之前，拒绝入链留痕。
        """
        if not isinstance(agent_id, str):
            self._append("issue_deny", {"reason": "invalid_agent"})
            return None
        if not isinstance(content, str):
            self._append("issue_deny", {"reason": "invalid_content"})
            return None
        if not isinstance(version, str):
            self._append("issue_deny", {"reason": "invalid_version"})
            return None
        self._roll_day()
        used = self.issued_today.get(agent_id, 0)
        if used >= self.daily_quota:
            self._append("issue_deny", {"agent": agent_id, "reason": "quota"})
            return None
        self.issued_today[agent_id] = used + 1
        symbol = secrets.token_hex(16)
        self.symbols[symbol] = {"agent": agent_id,
                                "content_hash": hashlib.sha256(
                                    content.encode("utf-8")).hexdigest(),
                                "used": False, "version": version}
        self._append("issue", {"agent": agent_id, "version": version})
        return {"symbol": symbol, "version": version}

    # ---------- 发布 ----------

    def release(self, symbol, content):
        """发布核验：信符有效 + 内容一致 + 未用过，缺一即拒绝零副作用。
        拒绝（含无信符与重放）同样入链留痕——重放尝试是最需要可审计的
        安全事件，不得在防篡改台账之外静默消失（0.5.1 评审修正）。

        v0.7.8：symbol/content 字符串契约前置——不可哈希 symbol 此前在
        查表处裸崩 TypeError 零留痕，content 非字符串在哈希处裸崩；
        现拒绝入链后响亮返回，与 no_symbol 等拒绝同口径。
        """
        if not isinstance(symbol, str):
            self._append("release_deny", {"reason": "invalid_symbol"})
            return False, "invalid_symbol"
        if not isinstance(content, str):
            self._append("release_deny", {"reason": "invalid_content"})
            return False, "invalid_content"
        rec = self.symbols.get(symbol)
        if rec is None:
            self._append("release_deny", {"reason": "no_symbol"})
            return False, "no_symbol"            # 无信符不出闸
        if rec["used"]:
            self._append("release_deny", {"reason": "symbol_replayed"})
            return False, "symbol_replayed"      # 信符单次有效
        content_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
        if content_hash != rec["content_hash"]:
            self._append("release_deny", {"reason": "content_mismatch"})
            return False, "content_mismatch"     # 内容被调包
        rec["used"] = True
        roll = secrets.randbelow(10000) / 10000.0
        channel = "stable" if (rec["version"] == "v1"
                               or roll < self.gray_ratio) else "shadow"
        self._append("release", {"channel": channel, "version": rec["version"]})
        return True, channel

    def watermark(self):
        """灰度水位账本：稳定/影子通道各放行了多少。"""
        stable = sum(1 for e in self.entries
                     if e["event"] == "release" and e["detail"]["channel"] == "stable")
        shadow = sum(1 for e in self.entries
                     if e["event"] == "release" and e["detail"]["channel"] == "shadow")
        return {"stable": stable, "shadow": shadow}


# ---------- CLI 自检 ----------

def selftest():
    results = []

    def check(name, cond):
        results.append((name, bool(cond)))

    # 1 无信符不出闸
    g = OutputGate()
    ok, why = g.release("fake-symbol", "hello")
    check("无信符发布拒绝", (not ok) and why == "no_symbol")

    # 2 有效信符发布接受
    g = OutputGate()
    sym = g.issue("a1", "hello world")
    ok, why = g.release(sym["symbol"], "hello world")
    check("有效信符发布接受", ok and why == "stable")

    # 3 信符重放拒绝（单次有效），且重放尝试入链留痕（0.5.1 评审修正）
    n_before = len(g.entries)
    ok, why = g.release(sym["symbol"], "hello world")
    check("信符重放拒绝", (not ok) and why == "symbol_replayed")
    check("重放尝试入链留痕",
          n_before + 1 == len(g.entries)
          and g.entries[-1]["event"] == "release_deny"
          and g.entries[-1]["detail"]["reason"] == "symbol_replayed")

    # 4 内容调包拒绝
    g = OutputGate()
    sym = g.issue("a1", "hello world")
    ok, why = g.release(sym["symbol"], "hello world!")
    check("内容调包拒绝", (not ok) and why == "content_mismatch")

    # 4b 无信符拒绝同样入链留痕（0.5.1 评审修正）
    n_before = len(g.entries)
    ok, why = g.release("ghost-symbol", "hello")
    check("无信符拒绝入链留痕",
          (not ok) and n_before + 1 == len(g.entries)
          and g.entries[-1]["event"] == "release_deny"
          and g.entries[-1]["detail"]["reason"] == "no_symbol")

    # 5 超配额拒绝
    g = OutputGate(daily_quota=3)
    syms = [g.issue("a1", f"m{i}") for i in range(5)]
    check("配额内签发成功", all(s is not None for s in syms[:3]))
    check("超配额签发拒绝", syms[3] is None and syms[4] is None)

    # 6 灰度水位：比例为 0 时新版本全进影子通道
    g = OutputGate(gray_ratio=0.0)
    for i in range(10):
        sym = g.issue("a1", f"m{i}", version="v2")
        g.release(sym["symbol"], f"m{i}")
    wm = g.watermark()
    check("灰度比例0全进影子", wm["shadow"] == 10 and wm["stable"] == 0)

    # 7 灰度水位：比例为 1 时新版本全进稳定通道
    g = OutputGate(gray_ratio=1.0)
    for i in range(10):
        sym = g.issue("a1", f"m{i}", version="v2")
        g.release(sym["symbol"], f"m{i}")
    wm = g.watermark()
    check("灰度比例1全进稳定", wm["stable"] == 10 and wm["shadow"] == 0)

    # 8 旧版本不受灰度影响
    g = OutputGate(gray_ratio=0.0)
    sym = g.issue("a1", "legacy", version="v1")
    ok, why = g.release(sym["symbol"], "legacy")
    check("旧版本直进稳定", ok and why == "stable")

    # 9 哈希链校验通过
    g = OutputGate()
    sym = g.issue("a1", "x")
    g.release(sym["symbol"], "x")
    ok, detail = g.verify_chain()
    check("哈希链校验通过", ok and detail["entries"] == 2)

    # 10 篡改发现
    g.entries[0]["detail"]["agent"] = "tampered"
    ok, detail = g.verify_chain()
    check("篡改可发现", (not ok) and detail["broken_at_seq"] == 1)

    # 11 配额持久化（0.5.0 评审修正）：重启后从台账重建当日计数，不清零
    import tempfile
    fd, qpath = tempfile.mkstemp(suffix=".jsonl")
    os.close(fd)
    os.unlink(qpath)
    g = OutputGate(chain_path=qpath, daily_quota=3)
    g.issue("a1", "m0")
    g.issue("a1", "m1")
    g2 = OutputGate(chain_path=qpath, daily_quota=3)  # 模拟重启
    s = g2.issue("a1", "m2")
    check("重启后配额延续", s is not None)
    s = g2.issue("a1", "m3")
    check("重启后超配额仍拒绝", s is None)
    os.unlink(qpath)

    # 12（0.7.8）标识通道契约：不可哈希/非字符串实参拒绝入链，不再裸崩
    g = OutputGate(daily_quota=3)
    check("issue 不可哈希 agent_id 拒绝", g.issue(["a1"], "x") is None)
    check("issue content 非字符串拒绝", g.issue("a1", b"bytes") is None)
    check("issue version 非字符串拒绝", g.issue("a1", "x", version=["v2"]) is None)
    check("issue 契约拒绝入链",
          any(e["event"] == "issue_deny" and e["detail"]["reason"] == "invalid_agent"
              for e in g.entries))
    # 半提交封堵：配额未被扣（三次拒绝后仍可签满 3 张）
    syms = [g.issue("a1", f"m{i}") for i in range(4)]
    check("契约拒绝不消耗配额（配额语义不变）",
          all(s is not None for s in syms[:3]) and syms[3] is None)
    ok, why = g.release(["sym"], "x")
    check("release 不可哈希 symbol 拒绝",
          (not ok) and why == "invalid_symbol")
    ok, why = g.release("ghost", b"bytes")
    check("release content 非字符串拒绝",
          (not ok) and why == "invalid_content")
    check("release 契约拒绝入链且验链通过",
          any(e["event"] == "release_deny" and e["detail"]["reason"] == "invalid_symbol"
              for e in g.entries) and g.verify_chain()[0])

    # N v0.8.2：覆盖写零防线＋半截链损坏隔离——不再销毁原链、不再裸崩
    import tempfile as _tf832
    with _tf832.TemporaryDirectory() as td:
        cp = os.path.join(td, "chain.jsonl")
        g4 = OutputGate(chain_path=cp)
        g4.issue("a1", "x")
        original = open(cp, encoding="utf-8").read()
        cp2 = os.path.join(td, "half.jsonl")
        with open(cp2, "w", encoding="utf-8") as f:
            f.write(original + '{"seq": 9, "ha')  # 半截行
        g5 = OutputGate(chain_path=cp2)
        check("半截链构造不裸崩", isinstance(g5, OutputGate))
        check("半截链损坏隔离可见",
              g5.persist_status()["corrupt_tail"] is not None)
        check("损坏留证备份落盘",
              len([n for n in os.listdir(td) if ".corrupt-" in n]) == 1)
        check("损坏事实入链",
              any(e["event"] == "chain_corrupt_isolated" for e in g5.entries))
        check("完整前缀照常载入", len(g5.entries) >= 1)
        g5.issue("a2", "y")
        check("隔离后新写入可重载",
              OutputGate(chain_path=cp2).verify_chain()[0])
        check("原子写零 tmp 残迹",
              not [n for n in os.listdir(td) if n.endswith(".tmp")])
        check("纯内存模式 persist_status 可感知",
              OutputGate().persist_status()["persisted"] is False)
        check("落盘重载后链校验通过",
              OutputGate(chain_path=cp).verify_chain()[0])

    # 0.8.11 回归：链重放类型损坏裸崩同族收口（载入层隔离，对齐 approval_gate 0.8.10）
    import tempfile as _tf811
    with _tf811.TemporaryDirectory() as _td811:
        _cp = os.path.join(_td811, "typedmg.jsonl")
        with open(_cp, "w", encoding="utf-8") as f:
            f.write('{"seq": 1, "ts": "t", "event": "noop"}\n5\n')  # 好 dict 条目＋裸数字
        _g811 = OutputGate(chain_path=_cp)
        check("类型损坏构造不裸崩", isinstance(_g811, OutputGate))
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
