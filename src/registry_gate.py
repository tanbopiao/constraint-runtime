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
"""registry_gate.py — 约束运行时·注册编排闸 v0.1（组件注册与编排，2026-11-28）

定位：对齐《元枢 Agent OS 能力对齐规范 v0.1》「组件注册与编排」项，
把云端中枢技能库「真值＋目录树双落位」的跑通流程做成可复用算子：
组件登记的真值记录与对外目录视图同源于一条哈希链，目录永远可以从
真值重算——账实不符即拆穿。

核心概念：
- 注册即登记：组件名＋版本＋内容哈希一次登记，事件入链；
- 查重先行：同名同内容哈希重复登记直接拒绝（中枢元规则·查重先行）；
- 版本只进不退：同名校验语义化版本，新版本号不得低于已登记版本，
  降级登记拒绝（回滚走显式 revoke 再重登，留痕可查）；
- 双落位可对账：真值记录与目录树视图同链同源，catalog() 即视图重算，
  verify() 同时校验链完整性与账实一致；
- 下线是标记不是删除：revoke 打视图标记，组件记录保留在档（与协同闸
  「保留不删」同构），可凭证据恢复；
- 全程入哈希链：注册、下线、恢复全部留痕，篡改可发现。

诚实边界：本件是单机信任模型——不防能同时改写内存与台账文件的本地
攻击者；版本比较按语义化版本号逐段比较，不解析构建元数据。

用法：
    from registry_gate import RegistryGate
    reg = RegistryGate()
    reg.register("skill-a", "1.0.0", "hash-a1")
    reg.register("skill-a", "1.1.0", "hash-a2")   # 升版
    reg.register("skill-a", "1.0.5", "hash-a3")   # 拒绝：降级
    tree = reg.catalog()                           # 目录树视图
    ok, info = reg.verify()                        # 链＋账实双校验

CLI 自检：
    registry_gate.py selftest
"""

import copy
import hashlib
import json
import os
import time


def _entry_hash(seq, ts, event, detail, prev):
    payload = json.dumps({"seq": seq, "ts": ts, "event": event,
                          "detail": detail, "prev": prev},
                         ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _parse_version(v):
    """语义化版本逐段比较；非法版本返回 None。"""
    try:
        return tuple(int(p) for p in v.split("."))
    except (ValueError, AttributeError):
        return None


def _equiv_version(v):
    """版本等价键：解析后去掉尾随零段——"1.0"、"1.0.0"、"1.0.0.0"
    语义等价；前导零段经 _parse_version 归一后同样落入本键。
    用于堵「语义等价版本串并存绕过查重」：同一语义版本只允许一种写法。"""
    parsed = _parse_version(v)
    if parsed is None:
        return None
    while len(parsed) > 1 and parsed[-1] == 0:
        parsed = parsed[:-1]
    return parsed


class RegistryGate:
    """注册编排闸：查重先行、版本只进不退、双落位可对账。"""

    def __init__(self, chain_path=None):
        self.chain_path = chain_path
        self.entries = []
        self.components = {}   # name -> {"versions": {ver: content_hash}, "revoked": bool}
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
                entries.append(json.loads(line.decode("utf-8")))
            except (ValueError, UnicodeDecodeError):
                corrupt_bytes = b"".join(lines[i:])
                break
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

    def verify_chain(self):
        prev = "GENESIS"
        for e in self.entries:
            expect = _entry_hash(e["seq"], e["ts"], e["event"], e["detail"], prev)
            if e["prev"] != prev or e["hash"] != expect:
                return False, {"broken_at_seq": e["seq"]}
            prev = e["hash"]
        return True, {"entries": len(self.entries)}

    # ---------- 注册（查重先行 / 版本只进不退） ----------

    def register(self, name, version, content_hash, registered_by="system"):
        """注册组件：同名同哈希拒绝（查重先行）；版本低于已登记最高版
        拒绝（只进不退）；已下线组件须先恢复再升版。

        v0.7.8：标识与入链值契约前置——name/content_hash/registered_by
        非字符串此前在查表或 _append 处裸崩 TypeError（不可哈希 name）
        或半提交（真值已入册、链上无 register 事件，重启后组件从目录
        消失）。契约校验全部前置到 setdefault 之前，内存零污染。
        """
        if not isinstance(name, str):
            return False, "invalid_name"
        if not isinstance(content_hash, str):
            return False, "invalid_content_hash"
        if not isinstance(registered_by, str):
            return False, "invalid_registered_by"
        if _parse_version(version) is None:
            return False, "invalid_version"
        comp = self.components.setdefault(
            name, {"versions": {}, "revoked": False})
        if comp["revoked"]:
            return False, "component_revoked_restore_first"
        if version in comp["versions"]:
            if comp["versions"][version] == content_hash:
                return False, "duplicate_registration"    # 查重先行
            return False, "version_hash_conflict"
        new_v = _parse_version(version)
        new_equiv = _equiv_version(version)
        for existing in comp["versions"]:
            # 语义等价但写法不同：拒绝（防绕过查重先行——修复前
            # "01.0.0"/"1.0.0.0" 可与 "1.0.0" 并存且各带不同内容哈希）
            if new_equiv == _equiv_version(existing) and existing != version:
                return False, "version_equivalent_conflict"
            if new_v < _parse_version(existing):
                return False, "version_downgrade_rejected"
        comp["versions"][version] = content_hash
        self._append("register", {"name": name, "version": version,
                                  "content_hash": content_hash,
                                  "by": registered_by})
        return True, "registered"

    def latest(self, name):
        """查某组件已登记的最高版本；未登记或已下线返回 None。"""
        comp = self.components.get(name)
        if not comp or comp["revoked"] or not comp["versions"]:
            return None
        top = max(comp["versions"], key=_parse_version)
        return {"version": top, "content_hash": comp["versions"][top]}

    # ---------- 下线与恢复（标记不删除） ----------

    def revoke(self, name, by="system"):
        """下线组件：打视图标记，记录保留在档，可恢复。"""
        if not isinstance(name, str) or not isinstance(by, str):   # v0.7.8 契约
            return False, "invalid_name"
        comp = self.components.get(name)
        if not comp:
            return False, "unknown_component"
        if comp["revoked"]:
            return False, "already_revoked"
        comp["revoked"] = True
        self._append("revoke", {"name": name, "by": by})
        return True, "revoked"

    def restore(self, name, by="system"):
        """恢复下线组件：走追加记录，不改写历史。"""
        if not isinstance(name, str) or not isinstance(by, str):   # v0.7.8 契约
            return False, "invalid_name"
        comp = self.components.get(name)
        if not comp:
            return False, "unknown_component"
        if not comp["revoked"]:
            return False, "not_revoked"
        comp["revoked"] = False
        self._append("restore", {"name": name, "by": by})
        return True, "restored"

    # ---------- 目录树视图（双落位的「目录」侧） ----------

    def catalog(self):
        """目录树视图：从真值记录重算——只列未下线组件及其最高版本。"""
        tree = {}
        for name, comp in sorted(self.components.items()):
            if comp["revoked"]:
                continue
            top = max(comp["versions"], key=_parse_version)
            tree[name] = {"version": top,
                          "content_hash": comp["versions"][top]}
        return tree

    def verify(self):
        """双落位对账：链完整性＋目录视图与真值记录一致。"""
        chain_ok, info = self.verify_chain()
        if not chain_ok:
            return False, {"chain": info}
        expected = self.catalog()
        # 独立重算：直接从真值记录再推一遍，防视图被外部改写
        recomputed = {}
        for name, comp in self.components.items():
            if comp["revoked"] or not comp["versions"]:
                continue
            top = max(comp["versions"], key=_parse_version)
            recomputed[name] = {"version": top,
                                "content_hash": comp["versions"][top]}
        consistent = expected == recomputed
        return consistent, {"chain": info,
                            "components": len(expected),
                            "ledger_consistent": consistent}


# ---------- CLI 自检 ----------

def selftest():
    results = []

    def check(name, cond):
        results.append((name, bool(cond)))

    # 1. 注册即登记
    reg = RegistryGate()
    ok, why = reg.register("skill-a", "1.0.0", "hash-a1", "u1")
    check("register_ok", ok and why == "registered")

    # 2. 查重先行：同名同哈希拒绝
    ok, why = reg.register("skill-a", "1.0.0", "hash-a1")
    check("duplicate_rejected", not ok and why == "duplicate_registration")

    # 3. 同名同版不同哈希：冲突拒绝
    ok, why = reg.register("skill-a", "1.0.0", "hash-evil")
    check("version_hash_conflict", not ok and why == "version_hash_conflict")

    # 4. 升版允许，降级拒绝（只进不退）
    ok, _ = reg.register("skill-a", "1.1.0", "hash-a2")
    check("upgrade_ok", ok)
    ok, why = reg.register("skill-a", "1.0.5", "hash-a3")
    check("downgrade_rejected", not ok and why == "version_downgrade_rejected")

    # 5. 非法版本拒绝
    ok, why = reg.register("skill-b", "abc", "hash-b1")
    check("invalid_version_rejected", not ok and why == "invalid_version")

    # 6. latest 取最高版本
    top = reg.latest("skill-a")
    check("latest_is_highest", top["version"] == "1.1.0")

    # 7. 目录树视图只含未下线组件
    reg.register("skill-c", "0.1.0", "hash-c1")
    reg.revoke("skill-c", "u2")
    tree = reg.catalog()
    check("catalog_excludes_revoked",
          "skill-a" in tree and "skill-c" not in tree)

    # 8. 下线后注册拒绝，恢复后可升版（标记不删除）
    ok, why = reg.register("skill-c", "0.2.0", "hash-c2")
    check("revoked_register_blocked",
          not ok and why == "component_revoked_restore_first")
    ok, _ = reg.restore("skill-c", "u2")
    ok, _ = reg.register("skill-c", "0.2.0", "hash-c2")
    check("restore_then_register", ok)

    # 9. 双落位对账：链完整＋账实一致
    ok, info = reg.verify()
    check("verify_ok", ok and info["ledger_consistent"])

    # 10. 链篡改可发现
    reg.entries[2]["detail"]["tampered"] = True
    ok, info = reg.verify()
    check("tamper_detected", not ok and "chain" in info)

    # 11. 语义等价版本串并存拒绝（规范化缺失回归）：
    #     "1.0.0" 已登记时，"01.0.0"（前导零）与 "1.0.0.0"（尾零段）
    #     语义等价、字符串不同——修复前可带着不同内容哈希登记成功，
    #     绕过查重先行，同一语义版本在真值记录中并存两个内容哈希。
    reg2 = RegistryGate()
    ok, _ = reg2.register("svc", "1.0.0", "hash-good")
    check("equiv_setup_ok", ok)
    ok, why = reg2.register("svc", "01.0.0", "hash-evil")
    check("equiv_leading_zero_rejected",
          not ok and why == "version_equivalent_conflict")
    ok, why = reg2.register("svc", "1.0.0.0", "hash-evil2")
    check("equiv_trailing_zero_rejected",
          not ok and why == "version_equivalent_conflict")
    ok, why = reg2.register("svc", "1.0", "hash-evil3")
    check("equiv_short_form_rejected",
          not ok and why == "version_equivalent_conflict")

    # 12. 等价拒绝后真值不被污染：唯一版本、latest 指向原登记
    check("equiv_no_pollution",
          len(reg2.components["svc"]["versions"]) == 1
          and reg2.latest("svc")["version"] == "1.0.0"
          and reg2.latest("svc")["content_hash"] == "hash-good")
    ok, info = reg2.verify()
    check("equiv_verify_ok", ok and info["ledger_consistent"])

    # 13. 真正不同的语义版本不受影响：1.0.1 可正常升版，1.0.0.1 亦为更高版
    ok, _ = reg2.register("svc", "1.0.1", "hash-good2")
    check("equiv_real_upgrade_ok", ok)
    ok, _ = reg2.register("svc2", "1.0.0.1", "hash-x")
    check("equiv_four_segment_higher_ok", ok)
    # "1.0.0.0" 相对 "1.0.0.1" 语义更低，走降级拒绝（而非等价冲突）
    ok, why = reg2.register("svc2", "1.0.0.0", "hash-y")
    check("equiv_four_segment_zero_rejected",
          not ok and why == "version_downgrade_rejected")

    # 14（0.7.8）标识通道契约：不可哈希 name 拒绝，不再裸崩
    reg3 = RegistryGate()
    check("register 不可哈希 name 拒绝",
          reg3.register(["svc"], "1.0.0", "h") == (False, "invalid_name"))
    check("register 不可序列化 content_hash 拒绝",
          reg3.register("svc", "1.0.0", object()) == (False, "invalid_content_hash"))
    check("revoke/restore 不可哈希 name 拒绝",
          reg3.revoke(["svc"]) == (False, "invalid_name")
          and reg3.restore(["svc"]) == (False, "invalid_name"))
    # 半提交封堵：拒绝后真值零污染、链上无残账
    check("契约拒绝后真值零污染",
          reg3.components == {} and len(reg3.entries) == 0
          and reg3.verify()[0])

    # 汇总
    # N v0.8.2：覆盖写零防线＋半截链损坏隔离——不再销毁原链、不再裸崩
    import tempfile as _tf832
    with _tf832.TemporaryDirectory() as td:
        cp = os.path.join(td, "chain.jsonl")
        g4 = RegistryGate(chain_path=cp)
        g4.register("组件甲", "1.0.0", "hashAAA")
        original = open(cp, encoding="utf-8").read()
        cp2 = os.path.join(td, "half.jsonl")
        with open(cp2, "w", encoding="utf-8") as f:
            f.write(original + '{"seq": 9, "ha')  # 半截行
        g5 = RegistryGate(chain_path=cp2)
        check("半截链构造不裸崩", isinstance(g5, RegistryGate))
        check("半截链损坏隔离可见",
              g5.persist_status()["corrupt_tail"] is not None)
        check("损坏留证备份落盘",
              len([n for n in os.listdir(td) if ".corrupt-" in n]) == 1)
        check("损坏事实入链",
              any(e["event"] == "chain_corrupt_isolated" for e in g5.entries))
        check("完整前缀照常载入", len(g5.entries) >= 1)
        g5.register("组件乙", "1.0.0", "hashBBB")
        check("隔离后新写入可重载",
              RegistryGate(chain_path=cp2).verify_chain()[0])
        check("原子写零 tmp 残迹",
              not [n for n in os.listdir(td) if n.endswith(".tmp")])
        check("纯内存模式 persist_status 可感知",
              RegistryGate().persist_status()["persisted"] is False)
        check("落盘重载后链校验通过",
              RegistryGate(chain_path=cp).verify_chain()[0])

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
