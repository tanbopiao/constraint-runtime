# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.8.12] - 2026-12-07

### Fixed
- 评测算子「字段级类型与形状损坏裸崩」两处（0.8.11 载入层类型守卫的字段级漏网面）：①`EvalReplay._load_chain()` 重放循环对条目 `detail` 字段不验类型直接 `d.get()`，`detail` 被写坏成非 dict（如字符串 `{"seq":1,...,"detail":"oops",...}`）即 AttributeError，实例永久起不来（fail-broken）——与 0.8.1 半截行、0.8.11 顶层非 dict 同族（0.8.11 只守卫顶层类型，字段类型漏网）；修法＝字段级类型守卫，`detail` 非 dict 与顶层非 dict 同权并入损坏尾部隔离备份留证。②`verify_chain()` 对形状不完整条目（缺 seq/ts/event/detail/prev/hash 任一字段的合法 JSON dict，如外部工具截断写坏）裸下标 KeyError 裸崩——链校验器的职责是报告断链位置，不是自己崩掉；修法＝防御性取字段，缺字段按哈希不匹配同权返回 `(False, {"broken_at_seq": seq})`。复现 2/2→0/2，selftest 41/41 全绿（新增回归 4 例：detail 非 dict 载入不裸崩、隔离尾部可见、缺字段条目判链报断链、好链判链语义不变）。

## [0.8.9] - 2026-12-06

### Fixed
- 围栏规则引擎「热更半提交：装配期异常时内存已换新包，报错语义与执政规则脱节」（0.7.8 收口过的「内存已改、报错返回」半提交族在热更路径漏修）：`FenceEngine._load()` 先改内存状态（`package`/`package_version`/`fail_closed`/`rules` 全部换新）最后才跑 `_precompile_regex()`；新规则包带非法正则时 `reload()` 向调用方报错，但引擎内存已是新包——操作员以为热更失败旧规则仍在执政，实际新策略已生效（含 `fail_closed` 翻转变体风险）。修法＝装配原子化：JSON 解析、结构校验、风险档校验、正则预编译全部先在局部完成（`_precompile_regex` 改为可传入待装配 rules，默认 `self.rules` 保持兼容），全部通过后才提交引擎内存状态；reload 报错即旧包继续执政，报错语义与内存执政一致。复现 1/1→0/1，全组件 selftest 全绿（围栏引擎 26/26 含新增回归 7 例：坏正则包 reload 报错后版本号不变、判定仍按旧规则 BLOCK、修好文件 reload 成功恢复等）。

## [0.8.10] - 2026-12-06

### Fixed
- 审批闸「链重放类型损坏裸崩」：`ApprovalGate._rebuild_from_chain()` 对链文件中的非 dict 条目（如 JSON 数组里混入一行裸数字 `5`）第一遍 legacy 判定直接 `e.get("event")` AttributeError，实例永久起不来（fail-broken）——与 0.8.1 修掉的「半截 JSON 行裸崩」同族（那次只隔离了解析损坏，类型损坏漏网）。修法＝重放原子化＋类型损坏隔离 fail-closed：第一遍遇非 dict 条目置 `_replay_broken` 返回；第二遍重放改局部 dict（new_confirmers/new_requests/new_veto）逐条 try/except（TypeError/KeyError/AttributeError/ValueError），全部成功才提交内存；`_ensure_rebuildable` 对 `_replay_broken` 拒写（`replay_broken_chain_not_rebuildable`），`persist_status` 暴露 `replay_broken`。复现 1/1→0/1，审批闸 selftest 全绿含新增回归 5 例（类型损坏构造不裸崩、断点可见、写路径拒绝、resolve 按 unknown 拒绝、好链重启重放完整重建）。APPROVAL_VERSION 升 v0.1.4。

## [0.8.11] - 2026-12-06

### Fixed
- 五个链组件（协同闸/身份闸/留痕重放器/输出闸/结算闸）「链重放类型损坏裸崩」同族收口：`_load_chain()` 对 `json.loads` 结果不验类型直接入链，非 dict 条目（如链文件一行裸数字 `5`）流入 `_rebuild_from_chain`/`_replay_state`/`_rebuild_quota` 重放循环 `e.get()` 即 AttributeError，实例永久起不来（fail-broken）——与 0.8.1 半截行、0.8.10 审批闸重放类型损坏同族（0.8.1 只隔离解析损坏；0.8.10 只收口审批闸一处，本轮按「修一处不等于同族清零」对 13 组件做类型损坏族完整性审计，坐实其余 5 组件载入层同款漏网）。修法＝载入层类型守卫：非 dict 条目与半截行同权，并入损坏尾部隔离备份留证，完整前缀照常载入，重放循环不再接触类型损坏（approval_gate 已有 0.8.10 重放级守卫，保持双层防御不变）。独立 PoC 旧版裸崩 1/1→修复后 0/1，全组件 selftest 全绿（5 组件各新增回归 3 例：构造不裸崩、隔离可见、前缀照常载入）。

## [0.1] - 2026-11-22

### Added
- 十个约束组件：围栏规则引擎、影子运行器、熔断停机器、留痕重放器、结算凭证闸、身份闸、输出闸、评测算子、协同闸、注册编排闸。
- 标准笼头（编排层）：配置驱动，把十件散件按默认管线一次串起来。
- 社区标准件：CONTRIBUTING、CODE_OF_CONDUCT、SECURITY。

## [0.8.8] - 2026-12-06

### Fixed
- 熔断停机器「陈旧在飞回执劫持探针判定」（库级状态机洞，与探针超时永久停机同族）：熔断前放行的在飞请求，其迟到的 `record_success()` 在状态被 `allow()` 推进到 HALF_OPEN 后把熔断器判回 CLOSED——探针尚未回音即被宣布恢复；随后探针失败报告在 CLOSED 口径下只算普通失败（阈值 2 时不再熔断），依赖仍坏却全量放行，fail-open。修法＝归因探针通道：`allow()` 放行时维护 `last_admission_probe` 归因标记，新增 `probe_verdict(success, reason)` 作为唯一能出 HALF_OPEN 判定的通道（True→CLOSED、False→`_trip("探针失败：...")`、非 HALF_OPEN 到达计陈旧回执返回 False）；HALF_OPEN 期间 `record_success`/`record_failure` 视为陈旧回执只计入 `report()` 的 `stale_reports` 不改状态。行为变化：HALF_OPEN 期间老接口回执不再影响状态机，并发调用方须迁移到归因探针通道；CLOSED/OPEN 口径下老接口语义不变。`runtime_harness` 全部调用点已迁移（ALLOW 分流 probe/普通回执、三处失败按归因分流 `probe_verdict(False, ...)`）。复现 1/1→0/1，全组件 selftest 全绿（熔断器 30/30 含新增回归 8 例：陈旧成功不劫持、探针失败回 OPEN、归因探针成功回 CLOSED 等）。

## [0.8.7] - 2026-12-06

### Fixed
- 留痕重放器持久化健壮性两处（损坏隔离族漏网落点）：①`_load` 对半截 JSON 行裸崩 `JSONDecodeError`——进程中断写坏链文件（追加写无原子替换，末行截断可发生）后实例永久起不来，fail-closed 退化成 fail-broken；同族修法 eval_replay 0.8.2 / registry_gate 0.8.2 均已修，本件为漏网。修法对齐同族：完整前缀照常载入，损坏尾部隔离备份留证（`*.corrupt-<时间戳>`）并原子摘除（本件落盘为追加写，不摘除则坏字节永驻文件、每次重启重复隔离且坏尾之后的合法条目反复被弃），损坏事实以 `chain_corrupt_isolated` 入链留痕，断链位置由 verify_chain 判定；②`append` 落盘 OSError（路径失效/权限变化/介质故障）裸崩炸穿调用方主流程，对齐 eval_replay 0.8.0 招数降级内存留痕不阻塞，条目仍在内存链上。新增 `persist_status()` 持久化健康态读出口（对齐 eval_replay 0.8.0 口径）。复现 2/2→0/2，全组件 selftest 全绿（台账自测含新增回归 8 例）。

## [0.8.6] - 2026-12-06

### Fixed
- 阈值算子非有限数值绕过（NaN 哨兵值族新落点）：fence_rule_engine 的 `_eval_condition` 对 `>`/`>=`/`<`/`<=`/`==`/`!=` 阈值算子无有限性校验——NaN 与任何阈值比较恒为 False，守护规则被静默放行（fail-open）；Inf 则被当合法超限值触发拦截，两者都让阈值判据失真。NaN 经标准 json 序列化往返仍是 NaN，可经事件载荷远程投递。修法：算子分发前加闸，非有限数值（`math.isfinite` 为假）按求值异常 raise，由 evaluate 既有 except 捕获入 errors 走 FAIL_CLOSED 顶格（fail_closed 默认开），对齐招数库「NaN 哨兵值绕过阈值比较」条目口径。复现 3/3→0/3，全量 selftest 全绿（围栏引擎含新增回归 5 例：NaN 拒绝、Inf 拒绝、JSON 往返投递仍拒、正常超限仍 BLOCK、正常小额仍 PASS）。

## [0.8.5] - 2026-12-05

### Fixed
- 入参侧浅引用泄漏两处（浅引用族第九落点）：①coord_gate.write 的 value/subject/predicate/source_agent 按调用方引用存入 mids 内存条目（_append 已于 0.8.3 深拷贝，但内存条目仍持调用方引用），写入后原地私改即令内存态与链上快照分歧、classify 互斥判定与写侧预检被入参私改翻转；②replay_ledger.append 的 event/verdict 按调用方引用存入链上条目，哈希按当时内容计算，追加后原地私改即令内存验链报篡改、下一次落盘把改写内容冲上盘致磁盘链哈希与内容永久错位。两处入参即 copy.deepcopy 快照脱钩，复现 4/4→0/4，全量 selftest 全绿（协同闸 64/64、台账自测含新增回归 4 例）。

## [0.8.4] - 2026-12-05

### Fixed
- 读出口浅引用泄漏两处（浅引用族第七落点）：①replay_ledger.events() 返回结构中 events[].event 直接引用内部条目的 event dict，调用方原地私改即毒化内存链——verify_chain() 哈希错位报篡改（无辜改写与真实攻击不可分辨）、replay() 复算被污染；②coord_gate.recall() 的 entries 直接是内部 mids 条目 dict 引用，私改 confidence 即伪造高置信翻转自动仲裁、私改 status 即绕过重开闸层级闸。两处统一 copy.deepcopy 快照出户，复现 6/6→0/6，全量 selftest 全绿（协同闸 60/60 含新增回归 3 例，台账自测含新增回归 3 例）。

## [0.8.3] - 2026-12-05

### Fixed
- 七个链闸（输出/身份/登记/结算/协同/评测/确认）入链载荷统一深拷贝脱钩（浅引用入链族收口，对齐 agent-eval-engine 0.4.2 / jiushu-governance 0.1.22 同族修法）——此前 `coord_gate.write` 的 `value`、`settlement_receipt_gate.settle` 的 `outcome` 等载荷以调用方引用直接入链，入链哈希按当时内容计算，调用方持同一引用原地私改即令内存验链报篡改（无辜改写毒化全链），且下一次落盘把改写内容冲上盘致磁盘链哈希与内容永久错位。复现 4 项全消，全量 selftest 全绿（协同闸 57/57、结算闸 38/38 含新增回归 4 例）。

## [Unreleased]

### Changed
- 许可证由 AGPL-3.0 调整为 Apache-2.0（版权持有人唯一，重许可合规）。
