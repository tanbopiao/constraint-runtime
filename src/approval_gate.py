#!/usr/bin/env python3
#
# Copyright 2026 元极恒一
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

APPROVAL_VERSION = "approval-gate v0.1.2"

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
            # 配置文件里的键可能是字符串，归一为 int
            for k, v in timeouts.items():
                self._timeouts[int(k)] = v
        self._confirmers = {}   # subject -> {"credential": sha256, "roles": [...]}
        self._requests = {}     # approval_id -> request dict
        self._veto_cache = {}   # 同因否决缓存：fingerprint -> "vetoed"
        self.entries = []       # 哈希链事件
        self._seq = 0
        if chain_path and os.path.exists(chain_path):
            self._load_chain()

    # ---------- 哈希链 ----------

    def _append(self, event, detail):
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
        with open(self.chain_path, "w", encoding="utf-8") as f:
            for e in self.entries:
                f.write(json.dumps(e, ensure_ascii=False, sort_keys=True) + "\n")

    def _load_chain(self):
        with open(self.chain_path, encoding="utf-8") as f:
            self.entries = [json.loads(line) for line in f if line.strip()]
        self._seq = len(self.entries)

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
        """登记确认人：凭据只存哈希（盐化），确认时比对哈希不比对原文。"""
        if not isinstance(subject, str) or not subject:
            return False, "invalid_subject"
        if not isinstance(credential, str) or not credential:
            return False, "invalid_credential"
        if not roles:
            return False, "roles_required"
        cred_hash = hashlib.sha256(
            ("approval-gate:" + subject + ":" + credential).encode("utf-8")
        ).hexdigest()
        self._confirmers[subject] = {"credential": cred_hash,
                                     "roles": list(roles)}
        self._append("register_confirmer",
                     {"subject": subject, "roles": list(roles)})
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
        未显式给出时 L3 默认 24h、L4 默认 4h。同因否决缓存命中直接拒绝。"""
        if approval_id in self._requests:
            return False, "duplicate_approval_id"
        if not isinstance(required, int) or isinstance(required, bool) \
                or required < 1:
            return False, "invalid_required"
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
                                 "requester": requester})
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
                               "levels": len(req["levels"])}

    def escalate(self, approval_id, to_roles, subject=None, credential=None):
        """升级：超时或否决后升级到上一级确认人。升级链留痕，确认窗口
        按同档位超时重新计时，已收确认清零（上一级重新确认）。

        v0.7.2：升级须鉴权——调用者必须携带凭据且持有当前层级角色
        （由当前层确认人授权升级）；无鉴权、错凭据、角色不符一律拒绝
        并入链。超时后升级是设计功能，惰性过期仅作入链记录，不因
        EXPIRED 拒绝。"""
        req = self._requests.get(approval_id)
        if req is None:
            return False, "unknown_approval_id"
        if req["status"] == APPROVED:
            return False, "already_approved"
        if req["status"] == PENDING and self._clock() < req["deadline"]:
            return False, "window_not_expired"
        if not to_roles:
            return False, "roles_required"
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
                                  "level": len(req["levels"])})
        return True, "escalated"

    def report(self):
        """水位：请求总数与各状态计数，供巡检。"""
        counts = {PENDING: 0, APPROVED: 0, VETOED: 0, EXPIRED: 0}
        for req in self._requests.values():
            counts[req["status"]] += 1
        return {"version": APPROVAL_VERSION, "requests": len(self._requests),
                "status_counts": counts, "veto_cache": len(self._veto_cache)}


# ---------- CLI 自检 ----------

def selftest():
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

    print("SELFTEST %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        sys.exit(selftest())
    print(__doc__)
