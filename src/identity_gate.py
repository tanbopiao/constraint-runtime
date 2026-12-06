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
"""identity_gate.py — 约束运行时·身份闸 v0.1（L1 身份，2026-11-28）

定位：对齐《元枢 Agent OS 能力对齐规范 v0.1》第 03/04 章——官方攻关清单
「智能体标识」项的运行时算子。约束线前五件管「行为怎么管」，本件管
「谁在发请求」：没有可信身份的调用方，进不了决策流。

核心概念：
- 注册即登记：agent_id + 口令指纹（盐化哈希）+ 权限清单，一次登记；
- 挑战-应答握手：服务端发一次性 nonce，调用方以「口令指纹 + nonce」
  的哈希应答——服务端无需保存口令原文即可验证；
- nonce 单次有效：重放同一应答直接拒绝（防重放攻击）；
- 权限即清单：动作必须出现在该身份的权限清单内，未登记身份、
  未授权动作一律拒绝（fail-closed）；
- 吊销即生效：吊销后该身份一切握手与授权立即拒绝；
- 事件入哈希链：注册、握手、授权、吊销全部入链，篡改可发现。

诚实边界：本件是单机信任模型——不防能同时改写内存与台账文件的本地
攻击者；口令指纹用快速哈希而非慢哈希，生产环境暴露在离线爆破风险下
时应换慢哈希或改用硬件凭据。

用法：
    from identity_gate import IdentityGate
    gate = IdentityGate()
    gate.register("agent-1", "secret-1", {"read", "write"})
    ch = gate.challenge("agent-1")                 # 一次性 nonce
    proof = gate.proof_of("secret-1", ch["nonce"]) # 调用方侧计算
    ok, why = gate.handshake("agent-1", ch["nonce"], proof)
    ok, why = gate.authorize("agent-1", "write")   # 权限校验

CLI 自检：
    identity_gate.py selftest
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


class IdentityGate:
    """身份闸：注册即登记、握手验真、权限即清单、吊销即生效。"""

    def __init__(self, chain_path=None):
        self.chain_path = chain_path
        self.entries = []
        self.agents = {}     # agent_id -> {"fp": hex, "perms": set, "revoked": bool}
        self._used_nonce = set()
        self._legacy = False    # 旧格式链标记：fail-closed 拒写（v0.7.5）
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
        self._rebuild_from_chain()

    def persist_status(self):
        """v0.8.2：持久化状态读出口（对齐 approval_gate 0.8.1）——纯内存
        模式 persisted=False 调用方可感知，写失败与损坏隔离不再静默。"""
        return {"persisted": self.chain_path is not None,
                "flush_errors": self._persist_errors,
                "last_flush_error": self._last_flush_error,
                "corrupt_tail": self._corrupt_tail}
        self._rebuild_from_chain()

    def _rebuild_from_chain(self):
        """链重放重建内存态（v0.7.5）。

        此前 _load_chain 只重建 entries，身份表（含吊销态）随重启全失：
        已登记身份全部 unknown_agent、重注册绕过 already_registered 查重、
        吊销终局被重启遗忘。且 register 事件 detail 只存 agent+perms 不存
        口令指纹，链重放想重建也没有字段（与 0.7.3/0.7.4 恢复路径半重建
        同族）。现 register 事件携带指纹（盐化哈希，非口令原文），加载时
        两遍扫描：第一遍 legacy 判定（全有或全无，不做部分重建）——任何
        register 事件缺指纹即整条链 legacy；第二遍重建身份表。legacy 链
        只保留审计，写路径一律拒绝 legacy_chain_not_rebuildable。
        """
        # 第一遍：legacy 判定
        for e in self.entries:
            if e.get("event") == "register" and "fp" not in (e.get("detail") or {}):
                self._legacy = True
                return
        # 第二遍：重建身份表
        for e in self.entries:
            d = e.get("detail") or {}
            if e.get("event") == "register":
                self.agents[d["agent"]] = {"fp": d["fp"],
                                           "perms": set(d["perms"]),
                                           "revoked": False}
            elif e.get("event") == "revoke":
                if d.get("agent") in self.agents:
                    self.agents[d["agent"]]["revoked"] = True

    def _write_guard(self):
        """legacy 链写路径拦截：旧格式链只读审计，拒绝新写入。"""
        return not self._legacy

    def verify_chain(self):
        prev = "GENESIS"
        for e in self.entries:
            expect = _entry_hash(e["seq"], e["ts"], e["event"], e["detail"], prev)
            if e["prev"] != prev or e["hash"] != expect:
                return False, {"broken_at_seq": e["seq"]}
            prev = e["hash"]
        return True, {"entries": len(self.entries)}

    # ---------- 注册与吊销 ----------

    @staticmethod
    def fingerprint(secret):
        salt = "ys-identity-v1"
        return hashlib.sha256((salt + secret).encode("utf-8")).hexdigest()

    @staticmethod
    def proof_of(secret, nonce):
        """调用方侧应答：以口令指纹 + nonce 计算证明，口令原文不出本机。"""
        return hashlib.sha256(
            (IdentityGate.fingerprint(secret) + nonce).encode("utf-8")).hexdigest()

    def register(self, agent_id, secret, perms):
        if not self._write_guard():
            return False, "legacy_chain_not_rebuildable"
        # v0.7.5 契约收紧：perms 须为字符串集合。字符串实参会被 set()
        # 逐字迭代成单字权限（"read" -> {'r','e','a','d'}），authorize
        # 对单字动作放行，权限语义静默失真（与 0.1.14 采样输出逐字迭代
        # 同族），fail-closed 拒绝注册。
        if isinstance(perms, str) or not hasattr(perms, "__iter__") or \
                not all(isinstance(p, str) for p in perms):
            return False, "perms_must_be_string_collection"
        if agent_id in self.agents:
            return False, "already_registered"
        self.agents[agent_id] = {"fp": self.fingerprint(secret),
                                 "perms": set(perms), "revoked": False}
        self._append("register", {"agent": agent_id, "perms": sorted(perms),
                                  "fp": self.agents[agent_id]["fp"]})
        return True, "registered"

    def revoke(self, agent_id):
        if not self._write_guard():
            return False, "legacy_chain_not_rebuildable"
        if agent_id not in self.agents:
            return False, "unknown_agent"
        self.agents[agent_id]["revoked"] = True
        self._append("revoke", {"agent": agent_id})
        return True, "revoked"

    # ---------- 握手 ----------

    def challenge(self, agent_id):
        """签发一次性 nonce；未登记或已吊销身份直接拒绝。"""
        agent = self.agents.get(agent_id)
        if agent is None or agent["revoked"]:
            return None
        nonce = secrets.token_hex(16)
        self._used_nonce.add(nonce)
        return {"agent_id": agent_id, "nonce": nonce}

    def handshake(self, agent_id, nonce, proof):
        """验真：身份有效 + nonce 未用过 + 证明匹配，三者缺一即拒绝。

        0.4.1 评审修正：证明用常数时间比较（hmac.compare_digest），
        消除理论时序侧信道。nonce 在验证明前消费——错误证明同样作废
        nonce，防在线爆破；代价是知道 nonce 的中间人可作废合法方一次
        握手（fail-closed 方向，不泄露任何凭据信息）。
        """
        agent = self.agents.get(agent_id)
        if agent is None:
            return False, "unknown_agent"
        if agent["revoked"]:
            return False, "revoked"
        if nonce not in self._used_nonce:
            return False, "bad_nonce"          # 从未签发或已消费
        self._used_nonce.discard(nonce)         # nonce 单次有效
        expect = hashlib.sha256(
            (agent["fp"] + nonce).encode("utf-8")).hexdigest()
        if not isinstance(proof, str) or not hmac.compare_digest(proof, expect):
            self._append("handshake_fail", {"agent": agent_id})
            return False, "proof_mismatch"
        self._append("handshake_ok", {"agent": agent_id})
        return True, "authenticated"

    # ---------- 授权 ----------

    def authorize(self, agent_id, action):
        """权限即清单：未登记、已吊销、动作不在清单内，一律拒绝。"""
        agent = self.agents.get(agent_id)
        if agent is None:
            return False, "unknown_agent"
        if agent["revoked"]:
            return False, "revoked"
        if action not in agent["perms"]:
            self._append("authorize_deny", {"agent": agent_id, "action": action})
            return False, "permission_denied"
        return True, "allowed"


# ---------- CLI 自检 ----------

def selftest():
    results = []

    def check(name, cond):
        results.append((name, bool(cond)))

    # 1 正常握手通过
    g = IdentityGate()
    g.register("a1", "s1", {"read"})
    ch = g.challenge("a1")
    ok, why = g.handshake("a1", ch["nonce"], IdentityGate.proof_of("s1", ch["nonce"]))
    check("正常握手通过", ok and why == "authenticated")

    # 2 同一应答重放拒绝（nonce 单次有效）
    ok, why = g.handshake("a1", ch["nonce"], IdentityGate.proof_of("s1", ch["nonce"]))
    check("重放应答拒绝", (not ok) and why == "bad_nonce")

    # 3 错误证明拒绝
    g = IdentityGate()
    g.register("a2", "s2", {"read"})
    ch = g.challenge("a2")
    ok, why = g.handshake("a2", ch["nonce"], "0" * 64)
    check("错误证明拒绝", (not ok) and why == "proof_mismatch")

    # 4 未登记身份拒绝
    g = IdentityGate()
    ok, why = g.handshake("ghost", "n", "p")
    check("未登记身份拒绝", (not ok) and why == "unknown_agent")

    # 5 吊销即生效：已签发的挑战也作废
    g = IdentityGate()
    g.register("a3", "s3", {"read"})
    ch = g.challenge("a3")
    g.revoke("a3")
    ok, why = g.handshake("a3", ch["nonce"], IdentityGate.proof_of("s3", ch["nonce"]))
    check("吊销后握手拒绝", (not ok) and why == "revoked")

    # 6 权限即清单：未授权动作拒绝
    g = IdentityGate()
    g.register("a4", "s4", {"read"})
    ok, why = g.authorize("a4", "write")
    check("未授权动作拒绝", (not ok) and why == "permission_denied")
    ok, why = g.authorize("a4", "read")
    check("已授权动作放行", ok and why == "allowed")

    # 7 未登记身份授权拒绝（fail-closed）
    g = IdentityGate()
    ok, why = g.authorize("ghost", "read")
    check("未登记身份授权拒绝", (not ok) and why == "unknown_agent")

    # 8 吊销后授权拒绝
    g = IdentityGate()
    g.register("a5", "s5", {"read"})
    g.revoke("a5")
    ok, why = g.authorize("a5", "read")
    check("吊销后授权拒绝", (not ok) and why == "revoked")

    # 9 哈希链校验通过
    g = IdentityGate()
    g.register("a6", "s6", {"read"})
    ch = g.challenge("a6")
    g.handshake("a6", ch["nonce"], IdentityGate.proof_of("s6", ch["nonce"]))
    ok, detail = g.verify_chain()
    check("哈希链校验通过", ok and detail["entries"] == 2)

    # 10 篡改发现
    g.entries[0]["detail"]["agent"] = "tampered"
    ok, detail = g.verify_chain()
    check("篡改可发现", (not ok) and detail["broken_at_seq"] == 1)

    # 11 重启后身份表重建（v0.7.5）：握手照常通过
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "chain.jsonl")
        g = IdentityGate(chain_path=p)
        g.register("a7", "s7", {"read"})
        g2 = IdentityGate(chain_path=p)
        ch = g2.challenge("a7")
        ok, why = g2.handshake("a7", ch["nonce"],
                               IdentityGate.proof_of("s7", ch["nonce"]))
        check("重启后身份表重建握手通过", ok and why == "authenticated")

    # 12 重启后吊销态保留（v0.7.5）
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "chain.jsonl")
        g = IdentityGate(chain_path=p)
        g.register("a8", "s8", {"read"})
        g.revoke("a8")
        g2 = IdentityGate(chain_path=p)
        ok, why = g2.authorize("a8", "read")
        check("重启后吊销态保留", (not ok) and why == "revoked")

    # 13 重启后重注册查重仍拒绝（v0.7.5）
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "chain.jsonl")
        g = IdentityGate(chain_path=p)
        g.register("a9", "s9", {"read"})
        g2 = IdentityGate(chain_path=p)
        ok, why = g2.register("a9", "s9", {"read"})
        check("重启后重注册查重拒绝", (not ok) and why == "already_registered")

    # 14 legacy 链写路径拒绝（v0.7.5）：缺指纹的旧格式 register 事件令
    # 链不可重建，写路径 fail-closed
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "legacy.jsonl")
        ts = "2026-12-04T07:43:00+08:00"
        det = {"agent": "old", "perms": ["read"]}
        e1 = {"seq": 1, "ts": ts, "event": "register", "detail": det,
              "prev": "GENESIS",
              "hash": _entry_hash(1, ts, "register", det, "GENESIS")}
        with open(p, "w", encoding="utf-8") as f:
            f.write(json.dumps(e1, ensure_ascii=False, sort_keys=True) + "\n")
        g = IdentityGate(chain_path=p)
        ok, why = g.register("new", "sn", {"read"})
        check("legacy 链写路径拒绝",
              (not ok) and why == "legacy_chain_not_rebuildable")
        ok2, _ = g.verify_chain()
        check("legacy 链审计仍可查", ok2 and len(g.entries) == 1)

    # 15 perms 字符串实参拒绝注册（v0.7.5 契约收紧）
    g = IdentityGate()
    ok, why = g.register("a10", "s10", "read")
    check("perms 字符串实参拒绝", (not ok) and why == "perms_must_be_string_collection")

    # 16 perms 含非字符串元素拒绝（v0.7.5）
    g = IdentityGate()
    ok, why = g.register("a11", "s11", ["read", 3])
    check("perms 非字符串元素拒绝", (not ok) and why == "perms_must_be_string_collection")

    # N v0.8.2：覆盖写零防线＋半截链损坏隔离——不再销毁原链、不再裸崩
    import tempfile as _tf832
    with _tf832.TemporaryDirectory() as td:
        cp = os.path.join(td, "chain.jsonl")
        g4 = IdentityGate(chain_path=cp)
        g4.register("a1", "pw", ["read"])
        original = open(cp, encoding="utf-8").read()
        cp2 = os.path.join(td, "half.jsonl")
        with open(cp2, "w", encoding="utf-8") as f:
            f.write(original + '{"seq": 9, "ha')  # 半截行
        g5 = IdentityGate(chain_path=cp2)
        check("半截链构造不裸崩", isinstance(g5, IdentityGate))
        check("半截链损坏隔离可见",
              g5.persist_status()["corrupt_tail"] is not None)
        check("损坏留证备份落盘",
              len([n for n in os.listdir(td) if ".corrupt-" in n]) == 1)
        check("损坏事实入链",
              any(e["event"] == "chain_corrupt_isolated" for e in g5.entries))
        check("完整前缀照常载入", len(g5.entries) >= 1)
        g5.register("a2", "pw2", ["write"])
        check("隔离后新写入可重载",
              IdentityGate(chain_path=cp2).verify_chain()[0])
        check("原子写零 tmp 残迹",
              not [n for n in os.listdir(td) if n.endswith(".tmp")])
        check("纯内存模式 persist_status 可感知",
              IdentityGate().persist_status()["persisted"] is False)
        check("落盘重载后链校验通过",
              IdentityGate(chain_path=cp).verify_chain()[0])

    # 0.8.11 回归：链重放类型损坏裸崩同族收口（载入层隔离，对齐 approval_gate 0.8.10）
    import tempfile as _tf811
    with _tf811.TemporaryDirectory() as _td811:
        _cp = os.path.join(_td811, "typedmg.jsonl")
        with open(_cp, "w", encoding="utf-8") as f:
            f.write('{"seq": 1, "ts": "t", "event": "noop"}\n5\n')  # 好 dict 条目＋裸数字
        _g811 = IdentityGate(chain_path=_cp)
        check("类型损坏构造不裸崩", isinstance(_g811, IdentityGate))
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
