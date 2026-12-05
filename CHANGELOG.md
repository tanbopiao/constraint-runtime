# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.1] - 2026-11-22

### Added
- 十个约束组件：围栏规则引擎、影子运行器、熔断停机器、留痕重放器、结算凭证闸、身份闸、输出闸、评测算子、协同闸、注册编排闸。
- 标准笼头（编排层）：配置驱动，把十件散件按默认管线一次串起来。
- 社区标准件：CONTRIBUTING、CODE_OF_CONDUCT、SECURITY。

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
