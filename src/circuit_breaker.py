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
      → 探针成功 → CLOSED；探针失败 → 回 OPEN（重新冷却）

用法：
    from circuit_breaker import CircuitBreaker
    cb = CircuitBreaker(max_consecutive_failures=3, window_size=10,
                        max_failure_rate=0.5, cooldown_seconds=60)
    if cb.allow():
        ... 执行 ...
        cb.record_success() 或 cb.record_failure("原因")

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

    # ---- 对外主接口 ----
    def allow(self):
        """是否放行。状态不明/内部异常一律拒绝（fail-closed）。"""
        try:
            if self.state == "OPEN":
                if self._clock() - self._opened_at >= self.cooldown_seconds:
                    self.state = "HALF_OPEN"
                    self._half_open_probe_used = False
                else:
                    return False
            if self.state == "HALF_OPEN":
                if self._half_open_probe_used:
                    # 探针发出后一个冷却期仍无回音（调用方挂死/崩溃）：
                    # 复位回 OPEN 重新冷却，防永久停在 HALF_OPEN 停机。
                    if self._clock() - self._half_open_at >= self.cooldown_seconds:
                        self.state = "OPEN"
                        self._opened_at = self._clock()
                        self._trip_reason = "探针超时无回音，复位重新冷却"
                    return False
                self._half_open_probe_used = True
                self._half_open_at = self._clock()
                return True
            return True             # CLOSED
        except Exception:
            return False

    def record_success(self):
        self._consecutive_failures = 0
        self._push(True)
        if self.state == "HALF_OPEN":
            self.state = "CLOSED"
            self._trip_reason = None

    def record_failure(self, reason=""):
        self._consecutive_failures += 1
        self._push(False)
        if self.state == "HALF_OPEN":
            self._trip("探针失败：" + reason)
            return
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
                "window_failure_rate": self._failure_rate()}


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
    cb.record_success()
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
    cb4.record_success()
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

    print("SELFTEST %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        sys.exit(selftest())
    print(__doc__)
