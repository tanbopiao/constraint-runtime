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
"""approval_gate.py — 约束运行时·人工确认闸 v0.1（AIIA 行为可控预对标缺口 #2，2026-12-03）

定位：把「高风险操作人工确认」从 coord_gate 的组合行为关口泛化为可挂接
任意操作的统一确认算子。复用 coord_gate 人工关口的既有语义（材料备妥、
否决终局、同因缓存），扩展四项通用能力：

1. 确认人：按操作类型指定确认人（角色或主体标识），角色不符的确认无效；
2. 确认凭据：确认动作必须携带凭据并与登记哈希匹配（常数时间比较），
   防口头放行——凭据原文不落盘，只存盐化哈希；
3. 超时策略：确认请求超时默认拒绝（fail-closed，不允许静默放行），
   超时时长按风险分级配置（L3 默认 24h，L4 默认 4h）；
4. 升级策略：超时或确认人否决后可升级到上一级确认人，升级链留痕，
   升级后确认窗口按同档位超时重新计时；升级须由持当前层级角色的
   确认人凭据授权（v0.7.2），无鉴权升级一律拒绝——超时 fail-closed
   与否决终局不可被匿名升级绕过。

同因缓存：同一动作被否决后缓存，重复发起确认请求直接拒绝，不重复打扰；
确认达标（批准为新的人工决定）清除同因缓存——与 coord_gate 语义一致。

诚实边界：本件是单机信任模型——不防能同时改写内存与台账文件的本地
攻击者；确认人凭据的质量（是否本人、是否被盗用）不在本闸防御范围内，
本闸保证「确认了就留痕、没确认不放行、超时不静默」。

用法：
    from approval_gate import ApprovalGate
    g = ApprovalGate()
    g.register_confirmer("manager-1", "cred-m1", ["财务经理"])
    g.request("AP-1", "batch_update", risk_level=3, required=1,
              roles=["财务经理"])
    g.confirm("AP-1", "manager-1", "cred-m1")     # 错凭据会被拒绝
    status, info = g.resolve("AP-1")               # approved / vetoed /
                                                   # expired / pending

CLI 自检：
    approval_gate.py selftest
"""

import hashlib
import hmac
import copy
import json
import os
import time

APPROVAL_VERSION = "approval-gate v0.1.4"

# 超时默认策略（秒）：按风险档位配置。L3 批量改数据默认 24h，
# L4 对外发送默认 4h；未列出的档位沿用 24h 兜底。
DEFAULT_TIMEOUT = {3: 86400, 4: 14400}
_FALLBACK_TIMEOUT = 86400

# 请求状态
PENDING = "pending"
APPROVED = "approved"
VETOED = "vetoed"
EXPIRED = "expired"


def _entry_hash(seq, ts, event, detail, prev):
    payload = json.dumps({"seq": seq, "ts": ts, "event": event,
                          "detail": detail, "prev": prev},
                         ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class ApprovalGate:
    """人工确认闸：确认人、确认凭据、超时默认拒绝、升级链留痕。"""

    def __init__(self, chain_path=None, clock=time.time, timeouts=None):
        self.chain_path = chain_path
        self._clock = clock
        self._timeouts = dict(DEFAULT_TIMEOUT)
        if timeouts:
            # 配置文件里的键可能是字符串，归一为 int；畸形键明确拒绝，
            # 不裸崩 TypeError 也不静默跳过（v0.7.4）
            for k, v in timeouts.items():
                try:
                    ik = int(k)
                except (TypeError, ValueError):
                    raise ValueError(
                        "invalid_timeout_config_key: %r" % (k,))
                self._timeouts[ik] = v
        self._confirmers = {}   # subject -> {"credential": sha256, "roles": [...]}
        self._requests = {}     # approval_id -> request dict
        self._veto_cache = {}   # 同因否决缓存：fingerprint -> "vetoed"
        self._legacy = False    # 旧格式链标记：fail-closed 拒写（v0.7.4）
        self._replay_broken = None  # v0.8.10：重放类型损坏断点（fail-closed 拒写）
        self.entries = []       # 哈希链事件
        self._seq = 0
        # v0.8.1：持久化健康态（persist_status 读出口可见，对齐 eval_replay 0.8.0）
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
        # 覆盖写一打开即截断原链，写中途失败即销毁全部链上批准/否决证据，
        # 且 OSError 裸崩炸穿 resolve 等主流程；改 tmp+fsync+os.replace，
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
        # 起不来（确认人/否决缓存全部失效，fail-closed 退化成 fail-broken）。
        # 完整前缀照常载入，损坏尾部隔离备份留证，损坏事实入链留痕；
        # 断链位置由 verify 侧哈希校验判定。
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
                "corrupt_tail": self._corrupt_tail,
                "replay_broken": self._replay_broken}

    def _rebuild_from_chain(self):
        """v0.7.4：恢复路径从链重放重建内存态——确认人、确认请求、同因
        否决缓存不再随重启丢失。此前 _load_chain 只重建 entries，
        重启后已批准请求 resolve 返回 unknown（「确认了就留痕」承诺在
        重启侧失效）、同因缓存清零（被否决动作可重新发起，否决终局被
        重启整个绕过）。旧格式链（事件缺重建所需字段）fail-closed：
        只保留审计，写路径一律拒绝 legacy_chain_not_rebuildable。
        v0.8.10：重放原子化＋类型损坏隔离——此前重放直接改
        self._confirmers/_requests/_veto_cache，链上畸形类型条目
        （JSON 可解析但类型不符：非 dict 条目、roles 不可迭代、
        action 非字符串等）在重放中途裸崩，实例永久起不来
        （fail-broken；0.8.1 只隔离了解析损坏，类型损坏漏网）。
        修法：①重放先在局部完成，全部成功才提交内存（与围栏引擎
        0.8.9 装配原子化同族）；②单条目重放异常不再炸穿构造——标记
        replay_broken（fail-closed：写路径拒绝、内存态不提交，
        resolve 一律按无记录 unknown 拒绝），断点与原因
        persist_status 可见，审计条目原样保留可 verify。"""
        # 第一遍：legacy 判定（全有或全无，不做部分重建）
        for e in self.entries:
            if not isinstance(e, dict):
                self._replay_broken = "non-dict entry: %r" % (
                    e if isinstance(e, (str, int, float, bool)) else type(e).__name__,)
                return
            ev, d = e.get("event"), e.get("detail") or {}
            if ev == "register_confirmer":
                need = ("subject", "credential_hash", "roles")
            elif ev == "request":
                need = ("approval_id", "action", "risk_level", "required",
                        "roles", "opened_at", "deadline")
            elif ev == "escalate":
                need = ("to_roles", "opened_at", "deadline")
            else:
                continue
            if not isinstance(d, dict) or any(k not in d for k in need):
                self._legacy = True
                return
        # 第二遍：重放重建（局部态，全部成功才提交——重放原子化）
        new_confirmers, new_requests, new_veto = {}, {}, {}
        for idx, e in enumerate(self.entries):
            ev, d = e.get("event"), e.get("detail") or {}
            try:
                if ev == "register_confirmer":
                    new_confirmers[d["subject"]] = {
                        "credential": d["credential_hash"],
                        "roles": list(d["roles"])}
                elif ev == "request":
                    new_requests[d["approval_id"]] = {
                        "approval_id": d["approval_id"],
                        "action": d["action"],
                        "risk_level": d["risk_level"],
                        "required": d["required"],
                        "roles": list(d["roles"]),
                        "requester": d.get("requester"),
                        "opened_at": d["opened_at"],
                        "deadline": d["deadline"],
                        "status": PENDING,
                        "confirmations": [],
                        "levels": [{"roles": list(d["roles"]),
                                    "opened_at": d["opened_at"]}],
                    }
                elif ev == "confirm":
                    req = new_requests.get(d.get("approval_id"))
                    if req is not None and d.get("subject") is not None \
                            and d["subject"] not in req["confirmations"]:
                        req["confirmations"].append(d["subject"])
                elif ev == "approved":
                    req = new_requests.get(d.get("approval_id"))
                    if req is not None:
                        req["status"] = APPROVED
                        req["confirmations"] = list(d.get("confirmations") or [])
                        fp = hashlib.sha256(
                            req["action"].encode("utf-8")).hexdigest()
                        new_veto.pop(fp, None)
                elif ev == "vetoed":
                    req = new_requests.get(d.get("approval_id"))
                    if req is not None:
                        req["status"] = VETOED
                        fp = hashlib.sha256(
                            req["action"].encode("utf-8")).hexdigest()
                        new_veto[fp] = "vetoed"
                elif ev == "expired":
                    req = new_requests.get(d.get("approval_id"))
                    if req is not None:
                        req["status"] = EXPIRED
                elif ev == "escalate":
                    req = new_requests.get(d.get("approval_id"))
                    if req is not None:
                        req["status"] = PENDING
                        req["roles"] = list(d.get("to_roles") or [])
                        req["confirmations"] = []
                        req["deadline"] = d["deadline"]
                        req["levels"].append({"roles": list(d.get("to_roles") or []),
                                              "opened_at": d["opened_at"]})
                # 拒绝路径事件（*_refused）不改变状态，重放跳过
            except (TypeError, KeyError, AttributeError, ValueError) as exc:
                self._replay_broken = (
                    "entry %d (seq %r, event %r): %s: %s"
                    % (idx, e.get("seq"), ev, type(exc).__name__, exc))
                return
        # 全部重放成功，才提交内存状态（重放原子化提交点）
        self._confirmers = new_confirmers
        self._requests = new_requests
        self._veto_cache = new_veto

    def _ensure_rebuildable(self):
        """legacy 链写路径拦截：旧格式链只读审计，拒绝新写入。
        v0.8.10：重放类型损坏同样拒写（replay_broken_chain_not_rebuildable）。"""
        if self._legacy:
            return False, "legacy_chain_not_rebuildable"
        if self._replay_broken:
            return False, "replay_broken_chain_not_rebuildable"
        return True, "ok"

    def verify_chain(self):
        prev = "GENESIS"
        for e in self.entries:
            expect = _entry_hash(e["seq"], e["ts"], e["event"], e["detail"], prev)
            if e["prev"] != prev or e["hash"] != expect:
                return False, {"broken_at_seq": e["seq"]}
            prev = e["hash"]
        return True, {"entries": len(self.entries)}

    # ---------- 确认人登记 ----------

    def register_confirmer(self, subject, credential, roles):
        """登记确认人：凭据只存哈希（盐化），确认时比对哈希不比对原文。
        v0.7.4：凭据哈希入链（恢复路径重放重建确认人表）；roles 须为
        字符串列表——传字符串会被逐字迭代成单字角色，静默退化。"""
        ok, why = self._ensure_rebuildable()
        if not ok:
            return False, why
        if not isinstance(subject, str) or not subject:
            return False, "invalid_subject"
        if not isinstance(credential, str) or not credential:
            return False, "invalid_credential"
        if not isinstance(roles, list) or not roles \
                or not all(isinstance(r, str) and r for r in roles):
            return False, "invalid_roles"
        cred_hash = hashlib.sha256(
            ("approval-gate:" + subject + ":" + credential).encode("utf-8")
        ).hexdigest()
        self._confirmers[subject] = {"credential": cred_hash,
                                     "roles": list(roles)}
        self._append("register_confirmer",
                     {"subject": subject, "roles": list(roles),
                      "credential_hash": cred_hash})
        return True, "registered"

    def _check_credential(self, subject, credential):
        """凭据校验：常数时间比较，错凭据与未登记同样拒绝（不泄露登记状态）。"""
        rec = self._confirmers.get(subject)
        if not rec:
            return False
        cred_hash = hashlib.sha256(
            ("approval-gate:" + subject + ":" + credential).encode("utf-8")
        ).hexdigest()
        return hmac.compare_digest(rec["credential"], cred_hash)

    def _role_ok(self, subject, roles):
        rec = self._confirmers.get(subject)
        if not rec:
            return False
        if "*" in roles or "*" in rec["roles"]:
            return True
        return bool(set(rec["roles"]) & set(roles))

    # ---------- 确认请求 ----------

    def request(self, approval_id, action, risk_level, required,
                roles=None, timeout_seconds=None, requester=None):
        """发起确认请求：按操作类型指定确认人角色；超时按档位配置，
        未显式给出时 L3 默认 24h、L4 默认 4h。同因否决缓存命中直接拒绝。
        v0.7.4：action 须为非空字符串、risk_level 须为 int（bool 除外，
        不可哈希类型原本在超时查表处裸崩 TypeError 零留痕）、roles 须为
        字符串列表或 None（传字符串会被逐字迭代成单字角色静默退化）；
        opened_at/deadline 入链（恢复路径重放重建请求状态）。"""
        ok, why = self._ensure_rebuildable()
        if not ok:
            return False, why
        if approval_id in self._requests:
            return False, "duplicate_approval_id"
        if not isinstance(action, str) or not action:
            return False, "invalid_action"
        if not isinstance(risk_level, int) or isinstance(risk_level, bool):
            return False, "invalid_risk_level"
        if not isinstance(required, int) or isinstance(required, bool) \
                or required < 1:
            return False, "invalid_required"
        if roles is not None and (not isinstance(roles, list)
                                  or not all(isinstance(r, str) and r
                                             for r in roles)):
            return False, "invalid_roles"
        fp = hashlib.sha256(action.encode("utf-8")).hexdigest()
        if fp in self._veto_cache:
            return False, "same_cause_veto_cached"
        if timeout_seconds is None:
            timeout_seconds = self._timeouts.get(risk_level,
                                                 _FALLBACK_TIMEOUT)
        if not isinstance(timeout_seconds, (int, float)) \
                or timeout_seconds < 0:
            return False, "invalid_timeout"
        req = {
            "approval_id": approval_id,
            "action": action,
            "risk_level": risk_level,
            "required": required,
            "roles": list(roles or []),
            "requester": requester,
            "opened_at": self._clock(),
            "deadline": self._clock() + timeout_seconds,
            "status": PENDING,
            "confirmations": [],       # 已确认主体（去重）
            "levels": [{"roles": list(roles or []),
                        "opened_at": self._clock()}],   # 升级链
        }
        self._requests[approval_id] = req
        self._append("request", {"approval_id": approval_id,
                                 "action": action, "risk_level": risk_level,
                                 "required": required,
                                 "roles": list(roles or []),
                                 "timeout": timeout_seconds,
                                 "requester": requester,
                                 "opened_at": req["opened_at"],
                                 "deadline": req["deadline"]})
        return True, approval_id

    def get_request(self, approval_id):
        """读取请求当前状态（供编排层与调用方查询，不改变状态）。

        v0.7.1：深拷贝返回——dict() 浅拷贝会让 confirmations/levels 列表
        按引用共享，读取口可原地注入假确认污染确认计数（required=2 注入
        1 条假确认后 1 个真人确认即达标），且台账只记合法事件、验链全绿
        零痕迹。"""
        req = self._requests.get(approval_id)
        if req is None:
            return None
        return copy.deepcopy(req)

    # ---------- 确认 / 否决 ----------

    def _expire_if_due(self, req):
        """惰性过期判定（v0.7.1 抽取共用）：pending 且已过截止时间即落
        EXPIRED 并入链。confirm/reject/escalate/resolve 共用——过期判定
        若只在 resolve 路径生效，编排层不调 resolve 直接 confirm 时超时
        fail-closed 形同虚设（超时后确认照样批准）。"""
        if req["status"] == PENDING and self._clock() >= req["deadline"]:
            req["status"] = EXPIRED
            self._append("expired", {"approval_id": req["approval_id"],
                                     "deadline": req["deadline"]})
        return req["status"]

    def confirm(self, approval_id, subject, credential):
        """确认：凭据必带且须匹配；确认人须持有请求指定角色；同一确认人
        重复确认只计一次。确认达标即 approved，并清除同因否决缓存。"""
        req = self._requests.get(approval_id)
        if req is None:
            return False, "unknown_approval_id"
        ok, why = self._ensure_rebuildable()
        if not ok:
            return False, why
        if req["status"] == APPROVED:
            return False, "already_approved"
        if req["status"] in (VETOED, EXPIRED):
            return False, "request_not_pending_use_escalate"
        # v0.7.1：确认前先做惰性过期判定——超时请求不放行（fail-closed），
        # 不依赖调用方先调 resolve
        if self._expire_if_due(req) == EXPIRED:
            return False, "request_expired"
        if not self._check_credential(subject, credential):
            self._append("confirm_refused",
                         {"approval_id": approval_id, "subject": subject,
                          "reason": "credential_mismatch"})
            return False, "credential_mismatch"
        if not self._role_ok(subject, req["roles"]):
            self._append("confirm_refused",
                         {"approval_id": approval_id, "subject": subject,
                          "reason": "role_mismatch"})
            return False, "role_mismatch"
        if subject in req["confirmations"]:
            return True, "already_confirmed_dedup"
        req["confirmations"].append(subject)
        fp = hashlib.sha256(req["action"].encode("utf-8")).hexdigest()
        if len(req["confirmations"]) >= req["required"]:
            req["status"] = APPROVED
            self._veto_cache.pop(fp, None)   # 批准为新的人工决定，清同因缓存
            self._append("approved", {"approval_id": approval_id,
                                      "confirmations": list(req["confirmations"])})
            return True, "approved"
        self._append("confirm", {"approval_id": approval_id,
                                 "subject": subject,
                                 "count": len(req["confirmations"]),
                                 "required": req["required"]})
        return True, "confirmed_pending"

    def reject(self, approval_id, subject, credential, reason=""):
        """否决：凭据校验同确认；否决为当前层级终局并缓存同因——
        同动作再发起确认请求直接拒绝，不重复打扰。升级链可越级重开。

        v0.7.2：否决前先做惰性过期判定——超时请求落 EXPIRED 返回
        request_expired，不记人为否决、不污染同因缓存（与 confirm
        同口径，过期判定不只在 resolve 单一路径生效）。"""
        req = self._requests.get(approval_id)
        if req is None:
            return False, "unknown_approval_id"
        ok, why = self._ensure_rebuildable()
        if not ok:
            return False, why
        if req["status"] == APPROVED:
            return False, "already_approved"
        if self._expire_if_due(req) == EXPIRED:
            return False, "request_expired"
        if not self._check_credential(subject, credential):
            self._append("reject_refused",
                         {"approval_id": approval_id, "subject": subject,
                          "reason": "credential_mismatch"})
            return False, "credential_mismatch"
        if not self._role_ok(subject, req["roles"]):
            # v0.7.4：拒绝路径入链——此前 role_mismatch 只返回不入链，
            # 与 confirm 同路径入链口径不对称，角色试探零留痕
            self._append("reject_refused",
                         {"approval_id": approval_id, "subject": subject,
                          "reason": "role_mismatch"})
            return False, "role_mismatch"
        req["status"] = VETOED
        fp = hashlib.sha256(req["action"].encode("utf-8")).hexdigest()
        self._veto_cache[fp] = "vetoed"
        self._append("vetoed", {"approval_id": approval_id,
                                "subject": subject, "reason": reason})
        return True, "vetoed_final"

    # ---------- 判定 / 升级 ----------

    def resolve(self, approval_id):
        """判定请求状态。超时默认拒绝（fail-closed）：pending 且已过
        截止时间 → expired，不允许静默放行。返回 (status, info)。"""
        req = self._requests.get(approval_id)
        if req is None:
            return "unknown", {}
        if req["status"] == PENDING and self._clock() >= req["deadline"]:
            req["status"] = EXPIRED
            self._append("expired", {"approval_id": approval_id,
                                     "deadline": req["deadline"]})
        return req["status"], {"confirmations": list(req["confirmations"]),
                               "required": req["required"],
                               "levels": len(req["levels"]),
                               # v0.7.7：补回 action/risk_level——编排层
                               # 消费确认状态须复核凭证与动作/档位的绑定
                               # （复现 .tmp/repro/repro_constraint_1543.py）
                               "action": req["action"],
                               "risk_level": req["risk_level"]}

    def escalate(self, approval_id, to_roles, subject=None, credential=None):
        """升级：超时或否决后升级到上一级确认人。升级链留痕，确认窗口
        按同档位超时重新计时，已收确认清零（上一级重新确认）。

        v0.7.2：升级须鉴权——调用者必须携带凭据且持有当前层级角色
        （由当前层确认人授权升级）；无鉴权、错凭据、角色不符一律拒绝
        并入链。超时后升级是设计功能，惰性过期仅作入链记录，不因
        EXPIRED 拒绝。
        v0.7.4：to_roles 须为非空字符串列表（传字符串会被逐字迭代成
        单字角色静默退化）；opened_at/deadline 入链（恢复路径重放
        重建升级链与确认窗口）。"""
        req = self._requests.get(approval_id)
        if req is None:
            return False, "unknown_approval_id"
        ok, why = self._ensure_rebuildable()
        if not ok:
            return False, why
        if req["status"] == APPROVED:
            return False, "already_approved"
        if req["status"] == PENDING and self._clock() < req["deadline"]:
            return False, "window_not_expired"
        if not isinstance(to_roles, list) or not to_roles \
                or not all(isinstance(r, str) and r for r in to_roles):
            return False, "invalid_roles"
        if subject is None or credential is None:
            self._append("escalate_refused",
                         {"approval_id": approval_id,
                          "reason": "escalation_authentication_required"})
            return False, "escalation_authentication_required"
        if not self._check_credential(subject, credential):
            self._append("escalate_refused",
                         {"approval_id": approval_id, "subject": subject,
                          "reason": "credential_mismatch"})
            return False, "credential_mismatch"
        if not self._role_ok(subject, req["roles"]):
            self._append("escalate_refused",
                         {"approval_id": approval_id, "subject": subject,
                          "reason": "role_mismatch"})
            return False, "role_mismatch"
        # 惰性过期仅作入链记录：超时后升级走合法授权流，不因 EXPIRED 拒绝
        self._expire_if_due(req)
        timeout_seconds = self._timeouts.get(req["risk_level"],
                                             _FALLBACK_TIMEOUT)
        req["status"] = PENDING
        req["roles"] = list(to_roles)
        req["confirmations"] = []
        req["deadline"] = self._clock() + timeout_seconds
        req["levels"].append({"roles": list(to_roles),
                              "opened_at": self._clock()})
        self._append("escalate", {"approval_id": approval_id,
                                  "to_roles": list(to_roles),
                                  "by": subject,
                                  "level": len(req["levels"]),
                                  "opened_at": self._clock(),
                                  "deadline": req["deadline"]})
        return True, "escalated"

    def report(self):
        """水位：请求总数与各状态计数，供巡检。"""
        counts = {PENDING: 0, APPROVED: 0, VETOED: 0, EXPIRED: 0}
        for req in self._requests.values():
            counts[req["status"]] += 1
        return {"version": APPROVAL_VERSION, "requests": len(self._requests),
                "status_counts": counts, "veto_cache": len(self._veto_cache),
                "legacy_chain": self._legacy}


# ---------- CLI 自检 ----------

def selftest():
    import tempfile
    ok = True
    now = [1000.0]

    def clock():
        return now[0]

    def check(name, cond):
        nonlocal ok
        print(("  PASS  " if cond else "  FAIL  ") + name)
        ok = ok and cond

    g = ApprovalGate(clock=clock)
    g.register_confirmer("manager-1", "cred-m1", ["财务经理"])
    g.register_confirmer("cfo-2", "cred-c2", ["财务总监"])

    # 1. 确认凭据：无凭据/错凭据拒绝，对凭据确认成功
    g.request("AP-1", "批量修改报销单", 3, required=1, roles=["财务经理"])
    check("错凭据拒绝", not g.confirm("AP-1", "manager-1", "错的凭据")[0])
    check("错凭据后仍 pending", g.resolve("AP-1")[0] == PENDING)
    ok_c, why_c = g.confirm("AP-1", "manager-1", "cred-m1")
    check("对凭据确认达标 → approved",
          ok_c and why_c == "approved" and g.resolve("AP-1")[0] == APPROVED)

    # 2. 确认人角色：不在指定角色内的确认无效
    g.request("AP-2", "批量修改报表", 3, required=1, roles=["财务总监"])
    check("角色不符确认拒绝",
          not g.confirm("AP-2", "manager-1", "cred-m1")[0])
    check("角色不符后仍 pending", g.resolve("AP-2")[0] == PENDING)

    # 3. 重复确认去重：同一确认人只计一次
    g.request("AP-3", "批量归档", 3, required=2, roles=["*"])
    g.confirm("AP-3", "manager-1", "cred-m1")
    r = g.confirm("AP-3", "manager-1", "cred-m1")
    check("重复确认去重", r[1] == "already_confirmed_dedup"
          and g.resolve("AP-3")[0] == PENDING)
    g.confirm("AP-3", "cfo-2", "cred-c2")
    check("双确认达标 → approved", g.resolve("AP-3")[0] == APPROVED)

    # 4. 超时默认拒绝（fail-closed）：不允许静默放行
    g.request("AP-4", "对外发送报表", 4, required=1, roles=["*"])
    now[0] += 14400 + 1                  # L4 默认 4h 过期
    check("超时 → expired（默认拒绝）", g.resolve("AP-4")[0] == EXPIRED)
    check("过期后确认不放行",
          not g.confirm("AP-4", "manager-1", "cred-m1")[0])

    # 5. 否决终局＋同因缓存：同动作再请求直接拒绝
    g.request("AP-5", "跨系统同步", 5, required=1, roles=["*"])
    g.reject("AP-5", "manager-1", "cred-m1", reason="越权")
    check("否决 → vetoed", g.resolve("AP-5")[0] == VETOED)
    ok_r, why_r = g.request("AP-5b", "跨系统同步", 5, required=1, roles=["*"])
    check("同因再请求被缓存拒绝", not ok_r and why_r == "same_cause_veto_cached")

    # 6. 升级：超时后升级到上级角色，新窗口确认可 approved，升级链留痕
    g.request("AP-6", "大额批量修改", 3, required=1, roles=["财务经理"])
    now[0] += 86400 + 1                  # L3 默认 24h 过期
    check("AP-6 超时", g.resolve("AP-6")[0] == EXPIRED)
    ok_e, why_e = g.escalate("AP-6", ["财务总监"],
                             subject="manager-1", credential="cred-m1")
    check("超时后升级 → 重新 pending",
          ok_e and g.resolve("AP-6")[0] == PENDING)
    check("升级后原角色确认无效（角色已切换）",
          not g.confirm("AP-6", "manager-1", "cred-m1")[0])
    g.confirm("AP-6", "cfo-2", "cred-c2")
    check("升级后上级确认 → approved", g.resolve("AP-6")[0] == APPROVED)
    req6 = g.get_request("AP-6")
    check("升级链留痕（两级）", len(req6["levels"]) == 2)

    # 7. 否决后升级：上级批准清除同因缓存
    g.request("AP-7", "敏感导出", 4, required=1, roles=["财务经理"])
    g.reject("AP-7", "manager-1", "cred-m1", reason="材料不全")
    g.escalate("AP-7", ["财务总监"], subject="manager-1", credential="cred-m1")
    g.confirm("AP-7", "cfo-2", "cred-c2")
    check("升级后批准清除同因缓存",
          g.request("AP-7b", "敏感导出", 4, required=1, roles=["*"])[0])

    # 8. 请求契约：重复 ID 拒绝 / required 非法拒绝 / 未知请求拒绝
    g.request("AP-8", "普通操作", 3, required=1, roles=["*"])
    check("重复 approval_id 拒绝",
          not g.request("AP-8", "普通操作", 3, required=1, roles=["*"])[0])
    check("required=0 拒绝",
          not g.request("AP-9", "x", 3, required=0, roles=["*"])[0])
    check("未知请求确认拒绝",
          not g.confirm("NOPE", "manager-1", "cred-m1")[0])

    # 8b. 超时防线 confirm 路径（v0.7.1）：不调 resolve 直接 confirm，
    # 过期请求同样拒绝（过期判定不能只在 resolve 单一路径生效）
    g.request("AP-10", "超时直确认", 4, required=1, roles=["*"])
    now[0] += 14400 + 1                  # L4 默认 4h 过期
    ok_x, why_x = g.confirm("AP-10", "manager-1", "cred-m1")
    check("超时后直接 confirm 拒绝（request_expired）",
          not ok_x and why_x == "request_expired")
    check("超时直确认后状态 EXPIRED 且过期事件入链",
          g.resolve("AP-10")[0] == EXPIRED
          and any(e["event"] == "expired"
                  and e["detail"].get("approval_id") == "AP-10"
                  for e in g.entries))

    # 8c. get_request 深拷贝（v0.7.1）：读取口注入假确认不污染内部状态
    g.request("AP-11", "双人确认动作", 3, required=2, roles=["*"])
    ghost = g.get_request("AP-11")
    ghost["confirmations"].append("ghost-injected")
    ok_y, why_y = g.confirm("AP-11", "manager-1", "cred-m1")
    check("注入假确认后 1 个真人确认不达标",
          ok_y and why_y == "confirmed_pending"
          and len(g.get_request("AP-11")["confirmations"]) == 1)
    g.confirm("AP-11", "cfo-2", "cred-c2")
    check("仍需第 2 个真人确认才 approved",
          g.resolve("AP-11")[0] == APPROVED
          and "ghost-injected" not in g.get_request("AP-11")["confirmations"])

    # 8d. 升级鉴权（v0.7.2）：无鉴权/错凭据/非当前层级角色升级拒绝，
    # 拒绝路径入链，否决终局不被匿名升级推翻；持当前层级角色凭据的
    # 合法升级不受影响
    g.request("AP-12", "被否决的敏感动作", 4, required=1, roles=["财务经理"])
    g.reject("AP-12", "manager-1", "cred-m1", reason="不同意")
    check("无鉴权升级拒绝",
          not g.escalate("AP-12", ["财务总监"])[0])
    check("错凭据升级拒绝",
          not g.escalate("AP-12", ["财务总监"],
                         subject="manager-1", credential="错的凭据")[0])
    check("非当前层级角色升级拒绝",
          not g.escalate("AP-12", ["财务总监"],
                         subject="cfo-2", credential="cred-c2")[0])
    check("升级拒绝路径入链",
          any(e["event"] == "escalate_refused"
              and e["detail"].get("approval_id") == "AP-12"
              for e in g.entries))
    check("匿名升级后仍 vetoed（终局未被推翻）",
          g.resolve("AP-12")[0] == VETOED)
    ok_z, why_z = g.escalate("AP-12", ["财务总监"],
                             subject="manager-1", credential="cred-m1")
    check("持当前层级角色凭据升级成功",
          ok_z and g.resolve("AP-12")[0] == PENDING)
    g.confirm("AP-12", "cfo-2", "cred-c2")
    check("升级后新角色确认 approved 并清同因缓存",
          g.resolve("AP-12")[0] == APPROVED
          and g.request("AP-12b", "被否决的敏感动作", 4, required=1,
                        roles=["*"])[0])

    # 8e. 超时后合法升级不受影响：fail-closed 只挡匿名/越权升级
    g.request("AP-13", "超时升级动作", 3, required=1, roles=["财务经理"])
    now[0] += 86400 + 1
    check("AP-13 超时", g.resolve("AP-13")[0] == EXPIRED)
    ok_w, why_w = g.escalate("AP-13", ["财务总监"],
                             subject="manager-1", credential="cred-m1")
    check("超时后持当前角色凭据升级成功（合法流不受影响）",
          ok_w and g.resolve("AP-13")[0] == PENDING)

    # 8f. 超时请求 reject（v0.7.2）：落 EXPIRED 返回 request_expired，
    # 不记人为否决、不污染同因缓存
    g.request("AP-14", "超时否决动作", 3, required=1, roles=["财务经理"])
    now[0] += 86400 + 1
    ok_v, why_v = g.reject("AP-14", "manager-1", "cred-m1", reason="晚了")
    check("超时请求 reject 返回 request_expired",
          not ok_v and why_v == "request_expired")
    check("超时 reject 后状态 EXPIRED 且不入同因缓存",
          g.resolve("AP-14")[0] == EXPIRED
          and g.request("AP-14b", "超时否决动作", 3, required=1,
                        roles=["*"])[0])

    # 8g. 恢复路径重放重建（v0.7.4）：重启后确认人/请求状态/同因缓存
    # 从链重建——已批准请求仍可查、被否决动作仍被同因缓存拒绝
    with tempfile.TemporaryDirectory() as td:
        cp2 = os.path.join(td, "approval2.jsonl")
        ga = ApprovalGate(chain_path=cp2, clock=clock)
        ga.register_confirmer("m1", "c1", ["经理"])
        ga.register_confirmer("cfo", "c2", ["总监"])
        ga.request("R-1", "批量修改", 3, required=1, roles=["经理"])
        ga.confirm("R-1", "m1", "c1")
        ga.request("R-2", "敏感导出", 4, required=1, roles=["经理"])
        ga.reject("R-2", "m1", "c1", reason="不同意")
        ga.request("R-3", "待确认动作", 3, required=1, roles=["经理"])
        gb = ApprovalGate(chain_path=cp2, clock=clock)   # 重启
        check("重启后已批准请求状态可查",
              gb.resolve("R-1")[0] == APPROVED)
        check("重启后被否决请求状态可查", gb.resolve("R-2")[0] == VETOED)
        check("重启后同因缓存仍拒绝再发起",
              not gb.request("R-2b", "敏感导出", 4, required=1,
                             roles=["经理"])[0])
        check("重启后确认人凭据仍有效",
              gb.confirm("R-3", "m1", "c1")[1] == "approved")
        check("重启后链校验通过", gb.verify_chain()[0])
        # 升级链重建：R-3 超时→升级→重启→上级确认可批准
        gb.request("R-4", "升级动作", 3, required=1, roles=["经理"])
        now[0] += 86400 + 1
        gb.resolve("R-4")
        gb.escalate("R-4", ["总监"], subject="m1", credential="c1")
        gc = ApprovalGate(chain_path=cp2, clock=clock)   # 再次重启
        check("重启后升级链与窗口重建（上级可确认）",
              gc.confirm("R-4", "cfo", "c2")[1] == "approved")

    # 8h. 旧格式链 legacy fail-closed（v0.7.4）：缺重建字段的事件令
    # 写路径全部拒绝（legacy_chain_not_rebuildable），审计验链不受影响
    with tempfile.TemporaryDirectory() as td:
        cp3 = os.path.join(td, "approval3.jsonl")
        with open(cp3, "w", encoding="utf-8") as f:
            f.write(json.dumps({"seq": 1, "ts": "t", "prev": "GENESIS",
                                "hash": "x", "event": "register_confirmer",
                                "detail": {"subject": "m1",
                                           "roles": ["经理"]}},
                               ensure_ascii=False) + "\n")
        gd = ApprovalGate(chain_path=cp3, clock=clock)
        check("legacy 链写路径拒绝",
              not gd.register_confirmer("m2", "c2", ["经理"])[0]
              and not gd.request("L-1", "动作", 3, required=1,
                                 roles=["经理"])[0])
        check("legacy 拒绝原因明确",
              gd.request("L-1", "动作", 3, required=1,
                         roles=["经理"])[1] == "legacy_chain_not_rebuildable")
        check("legacy 链审计仍可查", len(gd.entries) == 1
              and gd.report()["legacy_chain"] is True)

    # 8i. 参数契约（v0.7.4）：roles/to_roles 字符串拒绝、risk_level 不可
    # 哈希拒绝、timeouts 配置键畸形构造期明确拒绝、reject 角色不符入链
    ge = ApprovalGate(clock=clock)
    ge.register_confirmer("m1", "c1", ["经理"])
    check("request roles 字符串拒绝",
          ge.request("C-1", "动作", 3, required=1, roles="经理")
          == (False, "invalid_roles"))
    check("register roles 字符串拒绝",
          ge.register_confirmer("m2", "c2", "经理")
          == (False, "invalid_roles"))
    check("risk_level 不可哈希拒绝",
          ge.request("C-2", "动作", {"adv": 1}, required=1, roles=["经理"])
          == (False, "invalid_risk_level"))
    check("action 非字符串拒绝",
          ge.request("C-3", 123, 3, required=1, roles=["经理"])
          == (False, "invalid_action"))
    ge.request("C-4", "动作", 3, required=1, roles=["总监"])
    n_e0 = len(ge.entries)
    check("reject 角色不符拒绝", ge.reject("C-4", "m1", "c1")
          == (False, "role_mismatch"))
    check("reject 角色不符拒绝入链",
          any(e["event"] == "reject_refused"
              and e["detail"].get("reason") == "role_mismatch"
              for e in ge.entries[n_e0:]))
    ge.request("C-5", "动作", 3, required=1, roles=["经理"])
    now[0] += 86400 + 1
    ge.resolve("C-5")
    check("escalate to_roles 字符串拒绝",
          ge.escalate("C-5", "总监", subject="m1", credential="c1")
          == (False, "invalid_roles"))
    try:
        ApprovalGate(clock=clock, timeouts={None: 100})
        check("timeouts 配置键畸形明确拒绝", False)
    except ValueError:
        check("timeouts 配置键畸形明确拒绝", True)
    except TypeError:
        check("timeouts 配置键畸形明确拒绝", False)

    # 9. 链校验：全程留痕且篡改可发现
    chain_ok, _ = g.verify_chain()
    check("确认链完整", chain_ok)
    g.entries[2]["detail"]["tampered"] = True
    chain_ok2, info2 = g.verify_chain()
    check("篡改可发现", not chain_ok2 and "broken_at_seq" in info2)

    # 10. 持久化：落盘重载后链仍可校验
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        cp = os.path.join(td, "approval.jsonl")
        g2 = ApprovalGate(chain_path=cp, clock=clock)
        g2.register_confirmer("m1", "c1", ["*"])
        g2.request("P-1", "动作", 3, required=1, roles=["*"])
        g3 = ApprovalGate(chain_path=cp, clock=clock)
        chain_ok3, _ = g3.verify_chain()
        check("落盘重载后链校验通过", chain_ok3 and len(g3.entries) == 2)

    # 11. v0.8.1：半截链损坏隔离——不再裸崩、留证可见、前缀可用
    with tempfile.TemporaryDirectory() as td:
        cp = os.path.join(td, "approval.jsonl")
        with open(cp, "w", encoding="utf-8") as f:
            f.write('{"seq": 1, "ts": "t", "event": "boot", "deta')  # 半截
        g4 = ApprovalGate(chain_path=cp, clock=clock)
        check("半截链构造不裸崩", isinstance(g4, ApprovalGate))
        check("半截链损坏隔离可见",
              g4.persist_status()["corrupt_tail"] is not None)
        check("损坏留证备份落盘",
              len([n for n in os.listdir(td) if ".corrupt-" in n]) == 1)
        check("损坏事实入链",
              any(e["event"] == "chain_corrupt_isolated" for e in g4.entries))
        g4.register_confirmer("m1", "c1", ["*"])
        g5 = ApprovalGate(chain_path=cp, clock=clock)
        check("隔离后新写入可重载", len(g5.entries) >= 2)
        # 原子写：无 .tmp 残迹
        g5.register_confirmer("m2", "c2", ["*"])
        check("原子写零 tmp 残迹",
              not [n for n in os.listdir(td) if n.endswith(".tmp")])
        check("纯内存模式 persist_status 可感知",
              ApprovalGate(clock=clock).persist_status()["persisted"] is False)

        # 0.8.10 回归：链重放类型损坏隔离——合法 JSON 但类型不符的条目
        # 不再炸穿构造（0.8.1 只隔离解析损坏，类型损坏漏网）。
        # 好条目＋非 dict 条目 → 构造成功、replay_broken 可见、
        # 写路径拒绝、内存态不提交（resolve 按 unknown 拒绝）。
        cp2 = os.path.join(td, "typebroken.jsonl")
        good_entry = {"seq": 1, "ts": "t", "event": "request",
                      "detail": {"approval_id": "AP-TB", "action": "deploy",
                                 "risk_level": 3, "required": 1,
                                 "roles": ["oncall"], "opened_at": "t",
                                 "deadline": "t"},
                      "prev": "GENESIS", "hash": "x"}
        with open(cp2, "w", encoding="utf-8") as f:
            f.write(json.dumps(good_entry) + "\n")
            f.write("5\n")  # 合法 JSON、非 dict
        g6 = ApprovalGate(chain_path=cp2, clock=clock)
        check("类型损坏条目构造不裸崩", isinstance(g6, ApprovalGate))
        check("重放损坏断点可见",
              g6.persist_status()["replay_broken"] is not None)
        ok_w, why_w = g6._ensure_rebuildable()
        check("重放损坏写路径拒绝",
              not ok_w and why_w == "replay_broken_chain_not_rebuildable")
        check("重放损坏内存态不提交：resolve 按 unknown 拒绝",
              g6.resolve("AP-TB")[0] == "unknown")
        # 好链重放不受影响：正常批准链重启后状态完整重建
        cp3 = os.path.join(td, "goodchain.jsonl")
        g7 = ApprovalGate(chain_path=cp3, clock=clock)
        g7.register_confirmer("m1", "c1", ["*"])
        g7.request("AP-OK", "批量归档", 3, required=1, roles=["*"])
        g7.confirm("AP-OK", "m1", "c1")
        g8 = ApprovalGate(chain_path=cp3, clock=clock)
        check("好链重启重放：批准状态完整重建",
              g8.resolve("AP-OK")[0] == APPROVED
              and g8.persist_status()["replay_broken"] is None)

    print("SELFTEST %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        sys.exit(selftest())
    print(__doc__)
