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
"""circuit_breaker.py — 约束运行时·熔断停机器 v0.1（架构补齐方案组件三，2026-11-22）

定位：检测到异常（连续失败、失败率越界、显式异常信号）时自主降级或停机，
不带病继续跑。参照写方守卫的 fail-closed 原则：状态不明一律不放行。

状态机：
    CLOSED（正常放行）
      → 连续失败达阈值 / 窗口失败率越界 / 收到显式 trip 信号 → OPEN（熔断，拒绝放行）
    OPEN（冷却中，全部拒绝）
      → 冷却期满 → HALF_OPEN（试探：放行一次探针）
    HALF_OPEN
      → 探针成功（probe_verdict(True)）→ CLOSED；探针失败（probe_verdict(False)）→ 回 OPEN（重新冷却）

用法：
    from circuit_breaker import CircuitBreaker
    cb = CircuitBreaker(max_consecutive_failures=3, window_size=10,
                        max_failure_rate=0.5, cooldown_seconds=60)
    if cb.allow():
        ... 执行 ...
        # v0.8.8 归因探针：本次放行若是 HALF_OPEN 探针，回执必须走
        # probe_verdict；普通回执走 record_success / record_failure。
        if cb.last_admission_probe:
            cb.probe_verdict(success=True)
        else:
            cb.record_success()

v0.8.8 归因探针（陈旧在飞回执劫持收口）：熔断前已放行的在飞请求，其
迟到的成功回执曾能把 HALF_OPEN 判成 CLOSED——探针尚未回音，恢复即被
宣布，随后的探针失败报告在 CLOSED 口径下只算普通失败，依赖仍坏却全量
放行（fail-open）。现 HALF_OPEN 期间 record_success / record_failure
一律视为陈旧回执：只计数留痕（report().stale_reports），不改状态不出
判定；唯一能出探针判定的是归因通道 probe_verdict()，调用方以
last_admission_probe 识别自己是否探针后如实回执。

CLI 自检：
    circuit_breaker.py selftest
"""

import time


class CircuitBreaker:
    def __init__(self, max_consecutive_failures=3, window_size=10,
                 max_failure_rate=0.5, cooldown_seconds=60, clock=time.time):
        if max_consecutive_failures < 1 or window_size < 1:
            raise ValueError("thresholds must be positive")
        if not 0 < max_failure_rate <= 1:
            raise ValueError("max_failure_rate must be in (0, 1]")
        self.max_consecutive_failures = max_consecutive_failures
        self.window_size = window_size
        self.max_failure_rate = max_failure_rate
        self.cooldown_seconds = cooldown_seconds
        self._clock = clock
        self.state = "CLOSED"
        self._consecutive_failures = 0
        self._window = []            # 最近 window_size 次结果（True=成功）
        self._opened_at = None
        self._half_open_probe_used = False
        self._half_open_at = None     # 探针发出时刻（探针超时复位用）
        self._trip_reason = None
        self._trip_count = 0
        # v0.8.8 归因探针：本次 allow() 放行是否即 HALF_OPEN 探针；
        # 陈旧回执计数（HALF_OPEN 期间经老接口到达的回执）。
        self.last_admission_probe = False
        self._stale_reports = 0

    # ---- 对外主接口 ----
    def allow(self):
        """是否放行。状态不明/内部异常一律拒绝（fail-closed）。

        v0.8.8：放行同时更新 last_admission_probe——调用方据此识别本次
        放行是否 HALF_OPEN 探针，回执走对应通道（probe_verdict 或
        record_success/record_failure）。"""
        try:
            if self.state == "OPEN":
                if self._clock() - self._opened_at >= self.cooldown_seconds:
                    self.state = "HALF_OPEN"
                    self._half_open_probe_used = False
                else:
                    self.last_admission_probe = False
                    return False
            if self.state == "HALF_OPEN":
                if self._half_open_probe_used:
                    # 探针发出后一个冷却期仍无回音（调用方挂死/崩溃）：
                    # 复位回 OPEN 重新冷却，防永久停在 HALF_OPEN 停机。
                    if self._clock() - self._half_open_at >= self.cooldown_seconds:
                        self.state = "OPEN"
                        self._opened_at = self._clock()
                        self._trip_reason = "探针超时无回音，复位重新冷却"
                    self.last_admission_probe = False
                    return False
                self._half_open_probe_used = True
                self._half_open_at = self._clock()
                self.last_admission_probe = True
                return True
            self.last_admission_probe = False
            return True             # CLOSED
        except Exception:
            self.last_admission_probe = False
            return False

    def probe_verdict(self, success, reason=""):
        """v0.8.8 归因探针回执：只有本通道能出 HALF_OPEN 探针判定。

        调用方在 allow() 放行且 last_admission_probe=True 时，探针执行
        完毕后如实回执：success=True → 回 CLOSED；success=False → 回
        OPEN 重新冷却。非 HALF_OPEN 状态到达的回执一律视为陈旧（迟到/
        重复），只计数留痕不改状态，返回 False 供调用方感知。
        """
        if self.state != "HALF_OPEN":
            self._stale_reports += 1
            return False
        if success:
            self._push(True)
            self._consecutive_failures = 0
            self.state = "CLOSED"
            self._trip_reason = None
        else:
            self._push(False)
            self._trip("探针失败：" + reason)
        return True

    def record_success(self):
        """普通成功回执。v0.8.8：HALF_OPEN 期间视为陈旧回执——只计数
        留痕，不再把熔断器判回 CLOSED（防陈旧在飞成功劫持探针判定，
        fail-open）；探针回执须走 probe_verdict。"""
        if self.state == "HALF_OPEN":
            self._stale_reports += 1
            return
        self._consecutive_failures = 0
        self._push(True)

    def record_failure(self, reason=""):
        """普通失败回执。v0.8.8：HALF_OPEN 期间视为陈旧回执——只计数
        留痕，不再充当探针失败判定（归因通道 probe_verdict(False) 才
        是探针失败）；CLOSED/OPEN 口径不变。"""
        if self.state == "HALF_OPEN":
            self._stale_reports += 1
            return
        self._consecutive_failures += 1
        self._push(False)
        if self._consecutive_failures >= self.max_consecutive_failures:
            self._trip("连续失败 %d 次：%s" % (self._consecutive_failures, reason))
        elif self._failure_rate() is not None and self._failure_rate() > self.max_failure_rate:
            self._trip("窗口失败率 %.0f%% 越界：%s"
                       % (self._failure_rate() * 100, reason))

    def trip(self, reason="显式熔断信号"):
        """外部显式熔断（如人工发现异常、上游告警联动）。"""
        self._trip(reason)

    def recovery_ready(self):
        """只读查询：熔断解除条件是否满足（不改变任何状态）。
        v0.7.0（AIIA 预对标缺口 #3）：供接管恢复状态机做恢复前自检——
        CLOSED 恒满足；OPEN 冷却期满即满足；HALF_OPEN 探针可用即满足。
        内部异常按未就绪处理（fail-closed）。"""
        try:
            if self.state == "CLOSED":
                return True, {"state": "CLOSED"}
            if self.state == "OPEN":
                ready = self._clock() - self._opened_at >= self.cooldown_seconds
                return ready, {"state": "OPEN", "cooldown_elapsed": ready}
            if self.state == "HALF_OPEN":
                ready = (not self._half_open_probe_used
                         or self._clock() - self._half_open_at
                         >= self.cooldown_seconds)
                return ready, {"state": "HALF_OPEN",
                               "probe_available": ready}
            return False, {"state": self.state}
        except Exception:
            return False, {"error": "recovery_check_failed"}

    # ---- 内部 ----
    def _push(self, success):
        self._window.append(success)
        if len(self._window) > self.window_size:
            self._window.pop(0)

    def _failure_rate(self):
        if len(self._window) < self.window_size:
            return None                 # 窗口未满不评失败率，避免冷启动误熔断
        return 1 - sum(self._window) / float(len(self._window))

    def _trip(self, reason):
        self.state = "OPEN"
        self._opened_at = self._clock()
        self._trip_reason = reason
        self._trip_count += 1
        self._consecutive_failures = 0

    # ---- 观测 ----
    def report(self):
        return {"state": self.state, "trip_count": self._trip_count,
                "trip_reason": self._trip_reason,
                "consecutive_failures": self._consecutive_failures,
                "window_failure_rate": self._failure_rate(),
                # v0.8.8: HALF_OPEN 期间经老接口到达的陈旧回执计数——
                # 留痕写了要有人读，静默吞掉等于没留痕。
                "stale_reports": self._stale_reports}


def selftest():
    ok = True
    now = [1000.0]

    def clock():
        return now[0]

    def check(name, cond):
        nonlocal ok
        print(("  PASS  " if cond else "  FAIL  ") + name)
        ok = ok and cond

    cb = CircuitBreaker(max_consecutive_failures=3, window_size=4,
                        max_failure_rate=0.75, cooldown_seconds=60, clock=clock)

    check("初始 CLOSED 放行", cb.allow())
    cb.record_failure("偶发")
    cb.record_failure("偶发")
    check("未达阈值仍放行", cb.allow())
    cb.record_failure("第三次")
    check("连续失败达阈值 → OPEN 拒绝", cb.state == "OPEN" and not cb.allow())

    now[0] += 61                       # 冷却期满
    check("冷却期满 → HALF_OPEN 放行探针", cb.allow())
    check("探针名额已用 → 其余拒绝", not cb.allow())
    cb.probe_verdict(True)             # v0.8.8：探针回执走归因通道
    check("探针成功 → 回 CLOSED", cb.state == "CLOSED" and cb.allow())

    # 失败率越界：4 次里 3 次失败 = 75% 不越界（阈值 0.75），第 4 次失败后 4/4 越界
    cb2 = CircuitBreaker(max_consecutive_failures=99, window_size=4,
                         max_failure_rate=0.5, cooldown_seconds=60, clock=clock)
    cb2.record_failure("a"); cb2.record_success(); cb2.record_failure("b")
    check("窗口未满不评失败率", cb2.state == "CLOSED")
    cb2.record_failure("c")
    check("窗口失败率 100% 越界 → OPEN", cb2.state == "OPEN")

    # 显式熔断
    cb3 = CircuitBreaker(clock=clock)
    cb3.trip("人工发现异常")
    check("显式 trip → OPEN", cb3.state == "OPEN" and not cb3.allow())

    # 探针超时复位回归：探针发出后调用方挂死/崩溃（既不 success 也不
    # failure），修复前熔断器永久停在 HALF_OPEN，allow() 永久拒绝且无
    # 任何恢复路径——单次探针超时即永久停机。
    cb4 = CircuitBreaker(max_consecutive_failures=2, cooldown_seconds=60,
                         clock=clock)
    cb4.record_failure("a"); cb4.record_failure("b")
    check("cb4 达阈值 → OPEN", cb4.state == "OPEN")
    now[0] += 61
    check("cb4 冷却期满放行探针", cb4.allow() and cb4.state == "HALF_OPEN")
    check("cb4 探针窗口内其余拒绝", not cb4.allow())
    now[0] += 61                       # 探针发出后一个冷却期无回音
    check("cb4 探针超时其余仍拒绝", not cb4.allow())
    check("cb4 超时后复位回 OPEN", cb4.state == "OPEN")
    now[0] += 61                       # 复位后重新冷却期满
    check("cb4 重新冷却后新探针放行", cb4.allow() and cb4.state == "HALF_OPEN")
    cb4.probe_verdict(True)            # v0.8.8：探针回执走归因通道
    check("cb4 新探针成功 → CLOSED", cb4.state == "CLOSED" and cb4.allow())

    # v0.7.0：recovery_ready 只读查询（接管恢复状态机的恢复前自检用）
    cb5 = CircuitBreaker(max_consecutive_failures=2, cooldown_seconds=60,
                         clock=clock)
    ok_r, info_r = cb5.recovery_ready()
    check("CLOSED 恒就绪", ok_r and info_r["state"] == "CLOSED")
    cb5.record_failure("a"); cb5.record_failure("b")
    ok_r, info_r = cb5.recovery_ready()
    check("OPEN 冷却未满 → 未就绪（只读，状态不变）",
          not ok_r and cb5.state == "OPEN" and info_r["cooldown_elapsed"] is False)
    now[0] += 61
    ok_r, info_r = cb5.recovery_ready()
    check("OPEN 冷却期满 → 就绪（仍保持 OPEN 不改状态）",
          ok_r and cb5.state == "OPEN")
    cb5.allow()                        # 进入 HALF_OPEN，探针已发出
    ok_r, info_r = cb5.recovery_ready()
    check("HALF_OPEN 探针已消耗 → 未就绪（只读，不改状态）",
          not ok_r and cb5.state == "HALF_OPEN"
          and info_r["probe_available"] is False)
    now[0] += 61                       # 探针超时窗口过后，视为可重新探测
    ok_r, info_r = cb5.recovery_ready()
    check("HALF_OPEN 探针超时后 → 就绪", ok_r
          and info_r["probe_available"] is True)

    # v0.8.8 归因探针回归：陈旧在飞成功曾把 HALF_OPEN 劫持判成 CLOSED
    # （探针未回音恢复即被宣布，随后的探针失败在 CLOSED 口径下只算普通
    # 失败，依赖仍坏却全量放行，fail-open）。
    cb6 = CircuitBreaker(max_consecutive_failures=2, cooldown_seconds=60,
                         clock=clock)
    cb6.allow()                        # 请求 A 在熔断前放行（在飞）
    cb6.record_failure("依赖故障1"); cb6.record_failure("依赖故障2")
    check("cb6 达阈值 → OPEN", cb6.state == "OPEN")
    now[0] += 61
    check("cb6 冷却期满放行探针且归因标记为真",
          cb6.allow() and cb6.state == "HALF_OPEN"
          and cb6.last_admission_probe is True)
    cb6.record_success()               # 陈旧在飞请求 A 迟到的成功回执
    check("cb6 陈旧成功不再劫持 → 仍 HALF_OPEN",
          cb6.state == "HALF_OPEN" and cb6.report()["stale_reports"] == 1)
    cb6.record_failure("陈旧失败同样只计数")
    check("cb6 陈旧失败不改状态", cb6.state == "HALF_OPEN"
          and cb6.report()["stale_reports"] == 2)
    cb6.probe_verdict(False, "探针实测依赖仍坏")
    check("cb6 归因探针失败 → 回 OPEN 重新冷却", cb6.state == "OPEN")
    now[0] += 61
    check("cb6 重新冷却后新探针放行", cb6.allow()
          and cb6.state == "HALF_OPEN" and cb6.last_admission_probe is True)
    cb6.probe_verdict(True)
    check("cb6 归因探针成功 → CLOSED", cb6.state == "CLOSED")
    check("cb6 非探针放行归因标记为假", cb6.allow()
          and cb6.last_admission_probe is False)
    check("cb6 非 HALF_OPEN 的探针回执视为陈旧",
          cb6.probe_verdict(True) is False
          and cb6.report()["stale_reports"] == 3)

    print("SELFTEST %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        sys.exit(selftest())
    print(__doc__)
