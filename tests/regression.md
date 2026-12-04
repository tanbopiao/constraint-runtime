# 回归用例沉淀 — constraint-runtime

> 红蓝对抗常态化：发布前后自攻，修复过的缺陷固化为回归用例，防复发。
> 本文件登记已沉淀进自检的回归用例；全部用例随各组件 selftest 运行（`python3 src/<组件>.py selftest`）。

## 已沉淀回归用例

| 日期 | 缺陷 | 固化位置 | 用例 |
| --- | --- | --- | --- |
| 2026-12-05 | 评测算子：链文件覆盖写零防线——open("w") 一打开即截断原链，写中途失败即销毁全部链上证据且 OSError 裸崩炸穿主流程（改 tmp+fsync+os.replace 原子替换，写失败降级内存留痕） | src/eval_replay.py selftest 第 18 组 | 写失败不裸崩／原链证据完好／persist_status 可见／锚定态保留防重锚定 |
| 2026-12-05 | 评测算子：损坏链装载零防线——半截 JSON 行 json.loads 裸崩，一次中断写坏文件后实例永久起不来（改逐行解析损坏隔离，前缀载入＋尾部备份留证＋损坏事实入链） | src/eval_replay.py selftest 第 19 组 | 损坏链装载不裸崩且前缀可复算／隔离留证可见／损坏事实入链／备份文件在场 |
| 2026-12-05 | 评测算子：纯内存模式 record 报成功但零持久化零回传（新增 persist_status 读出口，persisted=False 可感知） | src/eval_replay.py selftest 第 20 组 | 内存模式 persisted=False 可感知 |
| 2026-11-28 | 协同闸：人工批准后未清除同因否决缓存，同组合重复动作被旧缓存误拦 | src/coord_gate.py selftest | 人工批准清除同因缓存（`_combo_cache.pop`） |
| 2026-11-28 | 协同闸：时序递进用例缺 valid_end 导致分类误拒 | src/coord_gate.py selftest | 时序递进不算冲突（给 m1 补 valid_end） |
| 2026-11-28 | 编排层：规则包损坏在装配期抛异常而非管线期 fail-closed | src/runtime_harness.py selftest | fail-closed 拒绝／喂熔断／熔断后拒绝 三连 |
| 2026-11-28 | 编排层：模板说明字段（下划线前缀）漏进熔断参数 | src/runtime_harness.py selftest | selftest 全量重跑（17/17） |
| 2026-11-28 | 编排层：配置文件相对路径按进程 CWD 误解析 | deliver/ 三模板冒烟 | 三模板冒烟全通 |
| 2026-11-22 | 台账篡改：改任一条目后链校验必报不一致 | examples/tamper_demo.py | 篡改发现实验（quickstart 第 3 步） |
| 2026-11-28 | 编排层：身份段只查权限清单不验凭据，冒充 agent_id 可过（补握手验真） | src/runtime_harness.py selftest 第 13 组 | 冒充攻击回归：无握手标记／错证明拒绝／对证明放行 三连 |
| 2026-11-28 | 时序侧信道：握手证明与结算凭证用非常数时间比较（改 hmac.compare_digest） | src/identity_gate.py、src/settlement_receipt_gate.py selftest | 常数时间比较加固（含非字符串前置检查） |
| 2026-11-28 | 每日配额全内存态，重启清零（从台账重建当日计数，输出段配 chain_path 即持久） | src/output_gate.py selftest 第 11 组、src/runtime_harness.py selftest 第 14 组 | 重启后配额延续／重启后超配额仍拒绝 |
| 2026-11-28 | regex 算子事件期反复编译且模式不校验（改装配期预编译，非法模式装配即拒） | src/fence_rule_engine.py selftest | 正则装配预编译／命中不命中判定／非法正则装配即拒 |
| 2026-12-02 | 输出闸：无信符/信符重放两条拒绝路径不入哈希链（改全部拒绝路径入链，0.5.1） | src/output_gate.py selftest | 重放入链／无信符入链 |
| 2026-12-02 | 结算凭证闸：settle 三条拒绝路径（未知任务/非执行中/过期凭证）与已结算再认领静默返回不入链（改全部拒绝路径入链，0.5.2） | src/settlement_receipt_gate.py selftest 第 10–13 组 | 过期凭证拒绝入链／未知任务拒绝入链／已结算再认领拒绝入链／拒绝留痕后验链通过 |
| 2026-12-02 | 影子运行器：feed 不校验 decision 枚举，拼错值（BLCOK/小写 block）静默按放行分类，窗口统计失真污染转正建议且零留痕（改契约校验＋拒绝计数留痕，0.5.3） | src/shadow_runner.py selftest | 拼错基线拒绝／拼错影子拒绝／拒绝计数留痕不入窗口／拒绝后合法喂入正常 |

| 2026-12-03 | 结算凭证闸：持久化恢复只重建哈希链不重建任务状态，重启后已结算任务可被重新认领签发新凭证，「防假完成」被重启整个绕过（改从链重放重建任务状态，凭证号不落盘、重启后旧凭证一律失效，0.5.4） | src/settlement_receipt_gate.py selftest 第 14–15 组 | 重启后已结算再认领拒绝／重启后旧凭证回写拒绝（fail-closed）／重启后 retry 重认领可回写 |
| 2026-12-03 | 注册编排闸：语义等价版本串并存绕过查重——"01.0.0"/"1.0.0.0"/"1.0" 与 "1.0.0" 语义等价但字符串不同，可带不同内容哈希登记成功，同一语义版本在真值记录中并存多个内容哈希（改登记前按等价键归一比较，等价异写拒绝 version_equivalent_conflict，0.5.5） | src/registry_gate.py selftest 第 11–13 组 | 前导零异写拒绝／尾零段异写拒绝／短写法拒绝／等价拒绝后真值不被污染／真升版不受影响 |
| 2026-12-03 | 熔断停机器：HALF_OPEN 探针发出后调用方挂死/崩溃（既不 success 也不 failure），熔断器永久停在 HALF_OPEN，allow() 永久拒绝且无恢复路径——单次探针超时即永久停机（改探针超一个冷却期无回音复位回 OPEN 重新冷却，0.5.5） | src/circuit_breaker.py selftest cb4 组 | 探针窗口内其余拒绝／超时后复位回 OPEN／重新冷却后新探针放行／新探针成功回 CLOSED |
| 2026-12-03 | 协同闸 NaN 哨兵绕过仲裁阈值：置信度写入无校验，NaN 与任何阈值比较恒 False，同层级下自动仲裁阈值守卫失效、合法高置信条目被 superseded 而毒化条目保持 active（改写入口 isfinite＋[0,1] 值域校验、仲裁侧有限性守卫拒绝 invalid_confidence，0.5.6） | src/coord_gate.py selftest 第 16 组 | NaN 置信度写入拒绝／历史链 NaN 仲裁拒绝／双方保持 active 不误杀 |
| 2026-12-03 | 协同闸联邦投票权重未校验：负权重可压过正票翻转仲裁结果，NaN/inf 权重使 max 判定失真（改权重 float 换算＋非负有限校验拒绝 invalid_weight，0.5.6）；同修仲裁回执 before 字段在改后取值致与 after 恒相同（改改前快照） | src/coord_gate.py selftest 第 16 组 | 负权重拒绝／非有限权重拒绝／回执 before 为改前状态 |
| 2026-12-03 | AIIA 预对标缺口 #2/#3（人工确认通用化＋接管恢复状态机）：高风险人工确认原仅挂组合行为关口，任务级/工具级无统一入口；人工接管后的恢复路径无运行时语义（改 approval_gate 统一确认算子——确认人按角色注册、凭据盐化哈希常数时间比较、同因否决缓存、超时按档位 fail-closed、否决/超时可升级且升级链留痕；runtime_harness 五态接管状态机——恢复前三项自检（熔断解除＋台账验链＋影子抽样零破口）缺一即拒、每步入链、恢复后再熔断自动回退接管态，0.7.0） | src/approval_gate.py selftest、src/runtime_harness.py selftest 第 16/17 组、src/circuit_breaker.py selftest cb5 组、examples/tenant_expense.py approval_flow | pending 拒绝／错凭据仍拒／approved 放行／L4 双确认达标／否决拒绝／未知请求拒绝／超时默认拒绝／confirmations 兼容路径不变／非法状态流转拒／抽样破口拒恢复／三项齐备 RESTORED／审计闭环／恢复后再熔断回退且标记恢复失败／回退后管线拒绝／台账验链失败拒恢复／接管全程入链且篡改可发现 |

## 约定

- 修复缺陷时，先在对应 selftest 加用例再改代码，用例名说清缺陷场景；
- 发布前全量 selftest 必须全绿；红一条即停发；
- 本文件与提交记录互为证据：每条用例能对应到修复提交。
| 2026-12-03 | AIIA 行为可控预对标缺口 #1（风险分级管控）：管控为白名单二元制，无风险等级维度（改规则可标五档风险、带档规则只定档不拦截、编排层按档位路由管控强度——L3 单确认/L4 双确认/L5 默认禁绝＋显式放行清单，确认不足 fail-closed，0.6.0） | src/fence_rule_engine.py selftest 风险组、src/runtime_harness.py selftest 第 15 组、examples/tenant_expense.py risk_routing | L3 无确认拒绝／单确认放行／L4 单确认拒绝／双确认放行（重复去重）／L5 默认禁绝／清单内放行／未标注缺省 L2／风险档乱标装配即拒／风险判定入链 |
| 2026-12-03 | 确认闸超时防线只在 resolve 单一路径生效：EXPIRED 仅在 resolve() 惰性落账，编排层不调 resolve 直接 confirm 时过 deadline 请求照样 approved，「超时默认拒绝」在确认主路径 fail-open（改抽 _expire_if_due 共用，confirm 前先过期判定拒绝 request_expired，0.7.1） | src/approval_gate.py selftest 第 8b 组 | 超时后直接 confirm 拒绝（request_expired）／状态 EXPIRED 且过期事件入链 |
| 2026-12-03 | 确认闸 get_request 浅拷贝泄漏可变引用：dict(req) 不拷贝 confirmations/levels 列表，读取口可原地注入假确认，required=2 注入 1 条假确认后 1 个真人确认即 approved，台账只记合法事件、验链全绿零痕迹（改 copy.deepcopy 返回，0.7.1） | src/approval_gate.py selftest 第 8c 组 | 注入假确认后 1 个真人确认不达标／仍需第 2 个真人确认才 approved 且注入项不入内部状态 |
| 2026-12-03 | 确认闸升级通道无闸：escalate 无鉴权、无角色层级约束，任何持任意已登记角色者可无鉴权升级到自己的角色自批——否决终局被推翻（approve 还清同因缓存）、超时 fail-closed 被绕过且 deadline 重置（改升级须持当前层级角色凭据授权，拒绝路径入链 escalate_refused，成功事件记 by，0.7.2） | src/approval_gate.py selftest 第 8d 组 | 无鉴权升级拒绝／错凭据升级拒绝／非当前层级角色升级拒绝／拒绝路径入链／匿名升级后仍 vetoed／持当前层级角色凭据升级成功／升级后新角色确认 approved 并清同因缓存 |
| 2026-12-03 | 确认闸 reject 路径缺惰性过期判定：超时请求被 reject 会记成人为否决并污染同因缓存，审计失真（改否决前先 _expire_if_due，落 EXPIRED 返回 request_expired，0.7.2） | src/approval_gate.py selftest 第 8e/8f 组 | 超时后持当前角色凭据升级成功（合法流不受影响）／超时请求 reject 返回 request_expired／状态 EXPIRED 且不入同因缓存 |
| 2026-12-03 | 评测算子恢复路径半重建：锚定态不入链不重建——_load_chain 只重建 entries 不重建 cases，三元组哈希与证据哈希只活内存，重启后同 case_id 可重锚定换卷换答案（「记录即锚定」被重启绕过）、旧案例 verify/claim 全部 unknown_case 复算归零；同族拒绝路径零留痕：重复锚定拒绝、input/config_drift 拒绝均不入链（改 record 事件携带三元组＋证据哈希、_load_chain 链重放重建 cases＋legacy_ids、旧格式链 legacy fail-closed、全部拒绝路径入链，0.7.3） | src/eval_replay.py selftest 第 12–15 组 | 重启后复算可用／重启后重锚定拒绝／重启后对账语义不变／legacy 重锚定拒绝／legacy 复算 fail-closed／legacy 对账拒绝／重复锚定拒绝入链／漂移拒绝入链 |
| 2026-12-04 | 确认闸恢复路径半重建：_load_chain 只重建 entries 不重建内存态——确认人表/请求状态/同因否决缓存重启全失，已批准请求 resolve 返回 unknown（「确认了就留痕」在重启侧失效）、被否决动作可重新发起（否决终局被重启绕过，与 0.7.2 修的「终局不可被匿名升级推翻」同族）；同族畸形面：reject 角色不符拒绝不入链（confirm 同路径入链，防御不对称）、roles/to_roles 传字符串被逐字迭代成单字角色静默退化、risk_level 不可哈希在超时查表处裸崩 TypeError 零留痕、timeouts 配置键畸形构造裸崩（改链重放重建内存态＋凭据哈希与 opened_at/deadline 入链＋旧格式链 legacy fail-closed 拒写＋参数契约校验拒绝＋reject 角色不符入链，0.7.4） | src/approval_gate.py selftest 第 8g/8h/8i 组 | 重启后已批准/被否决状态可查／重启后同因缓存仍拒绝再发起／重启后确认人凭据有效／重启后升级链与窗口重建（上级可确认）／legacy 链写路径拒绝且审计可查／roles 字符串拒绝（request/register/escalate）／risk_level 不可哈希拒绝／action 非字符串拒绝／reject 角色不符拒绝入链／timeouts 配置键畸形明确 ValueError |
| 2026-12-04 | 身份闸恢复路径半重建：_load_chain 只重建 entries 不重建身份表——已登记身份重启后全部 unknown_agent（challenge 即拒绝，可用性归零）、重注册绕过 already_registered 查重制造重复 register 事件、吊销终局随重启遗忘（重注册后吊销身份复活）；且 register 事件 detail 只存 agent+perms 不存口令指纹，链重放想重建也没有字段（与 0.7.3/0.7.4 恢复路径半重建同族第三处）；同族契约面：perms 传字符串被 set() 逐字迭代成单字权限（"read"→{'r','e','a','d'}），authorize 对单字动作放行，权限语义静默失真（改 register 事件携带指纹＋_load_chain 两遍扫描重建身份表（legacy 全有或全无判定）＋旧格式链 legacy fail-closed 拒写＋perms 须为字符串集合契约，0.7.5） | src/identity_gate.py selftest 第 11–16 组 | 重启后身份表重建握手通过／重启后吊销态保留／重启后重注册查重拒绝／legacy 链写路径拒绝且审计可查／perms 字符串实参拒绝／perms 非字符串元素拒绝 |
| 2026-12-04 | 协同闸恢复路径半重建＋重开通道无闸：_load_chain 只重建 entries 不重建 mids——重启后已登记条目从召回视图消失（可用性归零）、新写入重新从 m1 编号与历史 mid 冲突（同 mid 双事实）、人工否决终局与批准白名单随重启遗忘（被否决组合可重新发起）；且 write 事件 detail 只存 mid/group/hints 不存重建字段，链重放想重建也没有字段（恢复路径半重建同族第四处）；重开通道证据是任意字符串、无层级校验，任何调用方可凭任意字符串复活被仲裁淘汰条目，3.4 优先级兜底序在重开路径 fail-open（与 0.7.2 升级通道无闸同族）；同族契约面：combo_check/human_verdict 的 agents 传字符串被 sorted 逐字迭代成单字 agent（改 _load_chain 链重放两遍扫描重建条目视图/仲裁态/白名单/否决缓存＋write 事件携带全部重建字段＋legacy fail-closed 拒写＋reopen 补证据层级闸（须声明层级且严格高于条目自身层级，拒绝路径入链 reopen_refused）＋agents 字符串集合契约，0.7.6） | src/coord_gate.py selftest 第 13、17–21 组 | 重启后条目视图/仲裁态/白名单/否决缓存全重建／重启后新写入 mid 不冲突／legacy 链写路径拒绝且审计可查／reopen 无层级拒绝／未知层级拒绝／层级不足拒绝／拒绝入链留痕／合法层级重开成功／agents 字符串实参拒绝且不入链 |
| 2026-12-04 | 确认凭证与动作/档位脱钩：runtime_harness.process 的 approval_id 路径只验 resolve 返回 status=="approved"，不校验确认请求的 action 与当前动作一致、risk_level 与当前档位一致、required 达到当前档位需要人数——为 L3 动作发起的单人确认 approval_id 可直接放行 L4 双人确认动作、同档位跨动作复用凭证；兼容路径按 need 人数校验而 approval_id 路径只看状态，两条路径防线不对等；且 approval_gate.resolve 返回 info 不含 action/risk_level，编排层想校验也没有现成字段（改 resolve info 补回 action/risk_level＋process 侧绑定校验，脱钩按 approval_mismatch 拒绝，0.7.7） | src/runtime_harness.py selftest 第 16b 组 | L3 单人凭证放行 L4 动作拒绝／跨动作复用凭证拒绝／绑定匹配合法凭证仍放行／L4 双确认凭证跨档位放行 L3 动作拒绝 |
| 2026-12-04 | 四座链闸标识通道无契约＋写入口半提交：settlement_receipt_gate 的 claim/settle、registry_gate 的 register/revoke/restore、output_gate 的 issue/release、eval_replay 的 record/verify/claim_done/attach_evidence 对 task_id/name/agent_id/symbol/case_id 等标识零契约——不可哈希标识在查表处裸崩 TypeError 零留痕；不可序列化值（outcome/content_hash/version/三元组哈希）在内存变更之后才进 _append 裸崩，造成「内存已改、链上无账」半提交：已结算任务重启回 processing 可重复执行、组件真值入册而目录无账重启消失、配额内存已扣链上无账重启少计限额被绕过、锚定态入册无账重启后可换卷重锚定（agent-eval-engine 0.3.7 标识通道同族在约束运行时四座链闸的全面排查；改标识字符串契约＋入链值可序列化契约全部前置到内存变更之前，拒绝路径按各闸既有口径入链留痕，0.7.8） | src/settlement_receipt_gate.py selftest 第 16–17 组＋src/registry_gate.py selftest 第 14 组＋src/output_gate.py selftest 第 12 组＋src/eval_replay.py selftest 第 16–17 组 | claim/settle/register/issue/release/record 等口不可哈希标识响亮拒绝且入链（各闸口径）／不可序列化值在内存零变更前拒绝／拒绝后真值·配额·锚定态零污染且验链通过／合法流不受影响 |
| 2026-12-05 | 台账事件有写无读：0.7.8 把全部拒绝路径入链后写入面丰富，但操作面只有 ledger_append（写，回传仅哈希）与 ledger_verify（验真伪布尔＋重放一致性）——链上发生了什么（拒绝留痕、接管恢复拒绝等）操作者无任何出口能取回或统计，审计「看得见账本锁得好、看不见账本记了啥」（agent-eval-engine 0.3.8「台账事件有写无读」同族在约束运行时的在场确认；改 replay_ledger 新增 events() 读出口——全链事件顶层键分类统计＋按类型过滤＋最近 limit 条摘要（seq/ts/event/decision），MCP 面新增 ledger_events 读工具，0.7.9） | src/replay_ledger.py selftest 0.7.9 组 | 读出口统计全链事件分类（含拒绝留痕）／按事件类型过滤只返回匹配条目／limit 截取最近条目且内容与写入一致／空台账读出口零噪音 |
