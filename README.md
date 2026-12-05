# arbiter — 离线 Windows ACL 权限裁定器（全合成数据）

针对“Windows 隔离验收 + 一批虚构目录”场景的离线裁定器：对象按世代编号，树上 ACE
按顺序求值（允许/拒绝 + OI/CI/NP/IO/IA 标记 + 继承保护），令牌含普通组、deny-only
组、受限 SID 集与完整性等级；每个请求分别在**常规 SID 集**与**受限 SID 集**求掩码，
再执行完整性门槛，逐位产出**首个决定条目与继承来源**；支持原子重挂、断开继承、替换父
ACL，晚到日志按生效序号更正，已封存判定只追加差异；并枚举足以移除误放的声明纠正组合，
给出最小成本集合与同成本替代。

- 语言：Go 1.27（仅标准库，无外部依赖，可离线构建）
- 模块：`example.invalid/annot-47753`
- 任务自带种子夹具：[`task/restricted-acl-reparent.json`](task/restricted-acl-reparent.json)（已被加载器原生兼容）

## 快速复现

```powershell
# 全量测试（含独立 Oracle 穷举对照、10 万节点精确差异、双 Oracle 实现互证）
go test ./... -count=1

# 一键运行全部演示并写出 out/ 产物（无参数等价于 all）
go run . all

# 分项
go run . verify                 # 小树独立穷举验证（四大场景），写 out/verify.json
go run . fixture                # 裁定 task/restricted-acl-reparent.json（重挂前/后）
go run . reconcile              # 事故端到端：台账 + 误放诊断 + 纠正枚举 + 回验
go run . scale --nodes 100000   # 10 万节点改仅继承规则，写 out/scale-diff.json 与 scale-rows.jsonl
go run . scale --check          # 重新计算并与已写出的 scale-diff.json 哈希比对（可复验）
go vet ./...
go build ./...
```

## 代码结构

| 文件 | 职责 |
|---|---|
| `main.go` | CLI：`verify / fixture / reconcile / scale / all`，JSON/JSONL 产物与人类可读报告 |
| `internal/arbiter/model.go` | SID、权限位、IL、ACE/标志、Object、Token、Request、逐位裁定链类型 |
| `internal/arbiter/tree.go` | 权限树、深拷贝、有效序列构造（OI/CI 种类匹配、NP 距离、Protected 截断） |
| `internal/arbiter/evaluate.go` | 按序首决求值、常规/受限双掩码交集、完整性门槛、指纹 |
| `internal/arbiter/oracle.go` | 两套独立参考实现：上行链逐跳模拟（`OracleEvaluate`）与向下 BFS 传播（`OracleEvaluateBFS`） |
| `internal/arbiter/events.go` | 事件流（create/reparent/break-inherit/replace-acl/set-label/update-ace）、按 `Seq` 折叠、到达边界快照 |
| `internal/arbiter/ledger.go` | 只追加封存台账：`SealedDecision` 不可变 + `Delta` 位级差异 |
| `internal/arbiter/reconcile.go` | 通用加权集合覆盖枚举：全部充分组合、最小成本解、同成本替代、包含极小覆盖 |
| `internal/arbiter/reconcile_run.go` | canonical 事故运行器：阶段 A 封存 → 晚到更正追加 Delta → 误放诊断 → 纠正试应用复验 → 枚举 → 推荐集回验 |
| `internal/arbiter/canonical.go` | 虚构目录批次合成案例（4 对象关键节点 + 4 条旧审核记录 + 11 个候选纠正 + 完整时间线） |
| `internal/arbiter/fixture.go` | `task/restricted-acl-reparent.json` 紧凑元组格式加载与语义映射 |
| `internal/arbiter/scale.go` | 确定性 10 叉堆式 10 万节点树、仅继承规则变更、全量重算、差异与 SHA-256 |
| `internal/arbiter/verify.go` | 穷举验证套件（CLI 与 `go test` 共用） |
| `internal/arbiter/arbiter_test.go` | 全部测试 |

## 裁定规范（本工具的合成契约，可独立复验）

1. **有效序列顺序**：目标对象自身显式 ACE（存储顺序；带 `IO` 的仅继承 ACE 不作用于
   持有者）→ 父 → 祖父 …（每祖先内部按 DACL 存储顺序）。遇 `Protected` 对象，收录其
   自身 ACE 后截断更上层继承链。
2. **继承传播**：祖先 ACE 须带 `OI`/`CI`；路径上每个子节点的种类（叶子↔OI、容器↔CI）
   都须匹配；`NP` 只允许到达直接子级（代数=1）。
3. **按序首决（first-decision-wins per bit）**：对每个请求位，序列中第一个覆盖该位且
   主体匹配的 ACE 即该位的**首个决定条目**，记录 ACE ID、类型、受托者、来源对象/世代/
   深度与是否继承；其后 ACE 不再改变该位。无匹配 → `Unresolved`（默认拒绝）。
4. **令牌匹配**：常规遍的允许集 = 用户 + 普通组；`DenyOnly` 组只进入拒绝匹配集
   （因此 deny-only SID 上的 Allow ACE 永不命中，Deny ACE 命中）。紧凑夹具中
   `groups∩denyOnly` 的组按 deny-only 属性处理。
5. **双掩码**：存在受限 SID 集时，在同一序列上对受限集再求一遍掩码；某位仅当两遍都
   显式 `Allow` 才通过掩码阶段（复刻受限令牌双重访问检查的交集语义；任一遍 Deny 即
   Deny）。
6. **完整性门槛**：掩码之后，写类位（Write/Delete/WriteACL）在
   `NoWriteUp && token.IL < object.Label` 时被完整性标签拒绝，最终决定来源记为 IL
   门槛；读位不受影响。
7. **时序与台账**：状态只由事件按生效序号 `Seq` 折叠得到，与到达顺序无关；晚到事件
   （`Arrival` 大、`Seq` 小）并入后重算历史快照。首次封存的判定写入 Ledger 后不可变；
   更正只能追加 `Delta`（含每位旧/新最终裁定与旧/新首决条目），无变化则追加
   `Reconfirmed`。
8. **纠正枚举**：每条误放是一个待覆盖项；每个候选声明纠正带成本与“试应用到克隆案例
   并重算”后经验证的覆盖集。枚举全部子集得所有充分组合，求最小总成本解，返回推荐集
   （同成本下根因纠正优先、条目少优先）与全部同成本替代，以及所有包含极小覆盖。

> 语义边界说明：本工具实现的是任务指定的“有序首决”合成裁定模型（便于逐位审计首个决定
> 条目），并忠实建模 Windows 的结构特征（deny-only、受限双检查、MIC NoWriteUp、
> OI/CI/NP/IO、DACL_PROTECTED、世代/时序）。它不是内核 `SeAccessCheck` 的
> “任意匹配 Deny 累积优先”实现；所有人物、SID、目录、日志均为合成数据。

## 实测结果（本机 Go 1.27.4 / windows-amd64，确定性可复现）

### `go test ./... -count=1`

```
PASS TestVerifySuite            （穷举核对 1044 用例，全部通过）
  pillar-deny-only                       60/60
  pillar-parent-deny-vs-child-allow     528/528
  pillar-reparent-old-generation         40/40
  pillar-low-integrity-write            400/400
  task-fixture-restricted-acl-reparent    2/2
  canonical-reconcile-enumeration-ledger 14/14
PASS TestEnumerateCoversTieAndAlternatives
PASS TestCanonicalIncidentEnumeration
PASS TestScale100kExactDiff      （两次完整 10 万节点运行哈希一致，1.5s 级）
PASS TestOracleImplementationsAgree
PASS TestTaskCompactFixture
ok  example.invalid/annot-47753/internal/arbiter
```

四大场景的独立穷举要点：

- **deny-only**：3 种成员模式（缺席/普通/deny-only）× 5 种 ACE 有序子序列 × Allow ACE
  是否 IO，共 30 配置；断言 deny-only 模式下 Allow ACE 永远不能成为首决，Deny 存在即
  Deny。生产器与两套 Oracle 逐位一致。
- **父拒绝 vs 子显式允许**：8 种树状态（父 Deny 有无 × 子 Write Allow 有无 × 子
  Protected）× 63 个非空请求掩码；关键不变量——子显式 Allow（序列更靠前）成为 Write
  首决并压过父继承 Deny；子未覆盖的 Delete 位由父 Deny（来源 `P`，inherited）首决；
  子 Protected 后父链截断。
- **重挂后旧世代**：`M` 初挂 `P`（世代 1，P 有 Deny G Write|Delete），seq=10 原子
  重挂到 `Q`（世代 2，Q 有继承 Allow）。seq=4 旧快照中 Medium 令牌 Write 被
  `rp-p-deny-g-write@P` 首决拒绝；seq=10 新快照中首决变为 `rp-q-allow-g-write@Q`
  放行；Low 令牌两世代 Write 均被 IL 门槛拒绝，但首决来源分别保留旧 P 拒绝与新 Q
  允许。
- **低完整性写入**：2（NoWriteUp 开/关）× 5 令牌 IL × 5 对象 IL × 4 权限位 = 200
  组全枚举；写位仅在策略开启且令牌 IL<对象标签时 Deny（决定条目 stage=integrity），
  Read 始终走 ACE。

### 任务夹具 `task/restricted-acl-reparent.json`

令牌映射为 `User=U, Groups=[], DenyOnly=[G], Restricted=[R], IL=Low`（G 同时出现在
groups/denyOnly，按 deny-only 处理）；请求 `child` 的 Read|Write（掩码 0x3），重挂
事件 seq=4 把 child 挂到 root：

- 序列：`fx-acl-1 Allow U mask=0x3 explicit @child`（首决，决定 Read+Write）→
  `fx-acl-0 Deny G mask=0x2 OI|CI @root`（继承 depth=1；常规阶段 `matchDeny=true`
  但因 Write 已有更早首决而不再决定）。
- Read：常规 Allow（child）但受限集 `{R}` 无任何匹配 → 双重交集 `Unresolved`。
- Write：掩码阶段同上不通过交集，且 Low<Medium 触发完整性门槛 → 最终 `Deny`，
  `FirstDecider=fx-acl-1`，最终决定条目为 IL 门槛。重挂前 root 拒绝不在 child 序列中。

### 事故核对与纠正枚举（`out/reconcile.json`）

- 4 条旧审核记录全部与权威重算不符，形成 4 项误放：
  `D-AUDIT-001=integrity`（Low 写 Medium 对象）、`D-AUDIT-002=no-grant`（Delete 在
  父 ACL 被 seq40 替换后无任何允许）、`D-AUDIT-003=deny-only`（GD 仅拒绝匹配命中
  `ace-d-deny-gd`）、`D-AUDIT-004=restricted-mask`（受限集 GR 不匹配任何 ACE）。
- 台账：4 条封存（SEAL-0001..0004）；晚到的 seq=40 `deny-parent` ACL 替换
  （Arrival=1000）并入后追加 4 条 Delta——AUDIT-001 首决由
  `ace-p-deny-write-g@deny-parent/g1` 更正为 `ace-p2-allow-write-g@deny-parent/g2`
  （最终仍被 IL 门槛拒），AUDIT-002 Delete 由父 Deny 更正为 `Unresolved`；
  AUDIT-003/004 再确认。封存快照本身保持旧首决不变（有测试断言）。
- 11 个候选纠正（覆盖均经克隆案例试应用重算验证）；枚举 **1465** 个充分组合；最小
  总成本 **4**，共 **9** 个最小成本解：
  - 推荐（根因优先）：`K_IL + K_LOG3 + K_MASK2 + K_RS4`（更正 Low→Medium 声明、
    AUDIT-003 结论更正、Delete→Write 掩码声明、受限集 GR→G），回验 4/4 消除；
  - 同成本替代：单动作批次撤回 `K_BATCH`（cost=4 覆盖全部）、直接结论四连改
    `K_LOG1+K_LOG2+K_LOG3+K_LOG4`、以及 6 个根因/结论混合集（完整清单见
    `out/reconcile.json` 的 `enumeration.minCostSolutions`）。

### 十万节点仅继承规则变更（`out/scale-diff.json`、`out/scale-rows.jsonl`）

- 树：恰好 100,000 节点的确定性 10 叉堆式树（`node-000000..node-099999`，
  `parent(i)=floor((i-1)/10)`，有孩子者为容器）。
- 变更规则：`node-000001` 上的仅继承读允许 `ace-scale-io-read`
  （Allow `G-READER` Read，标志 `OI|CI|IO`）改为 `CI|IO`（去掉 OI，seq=200001）。
- **实际全量重算 100,000 个对象**（变更前后各一遍，每节点经独立 Oracle 对照，全部
  一致）；**决策变化 10,000 个对象**，恰为最深层叶子区间
  `node-011111 .. node-021110`：其 Read 首决由 `ace-scale-io-read@node-000001`
  （继承 depth=4）变为无决定 `Unresolved`；1,110 个容器后代仍经 CI 继承保持 Allow，
  持有者自身因 IO 始终不受该 ACE 作用。
- 指纹 SHA-256（对全部 10 万行 `id<TAB>语义签名` 规范化哈希）：
  - before `802865731b23b3e30b9b347610496bd8c854f425bcb5cc199cbebb97ab9ba141`
  - after  `0b5c226518a65aec9c46249fde1fe4be5e8c64caa0db846927e4b352a007c0f4`
  - diff 载荷 `f920c89552cf7d37cfb5f3f211a0d62fa9df3665f55869880513fc28f6fd1f3b`
- 复验：`go run . scale --check` 重新生成并比对 `out/scale-diff.json` 中三个哈希与
  计数，输出“复验通过”；`TestScale100kExactDiff` 两次独立运行哈希一致。
- 逐节点前后语义指纹见 `out/scale-rows.jsonl`（100,000 行，每行含
  `id/beforeSig/afterSig/changed/beforeFinal/afterFinal/beforeDecider/afterDecider`）。

## 产物清单（`out/`）

| 文件 | 内容 |
|---|---|
| `verify.json` | 穷举验证报告（6 检查项、1044 用例、失败明细） |
| `fixture.json` | 任务夹具重挂前/后完整逐位裁定与序列痕迹 |
| `reconcile.json` | 事故完整报告：台账封存/Delta、误放、11 候选、1465 组合、9 最小解、推荐集回验 |
| `scale-diff.json` | 10 万节点实验摘要、10,000 个变化 ID 全量清单、区间与三个 SHA-256 |
| `scale-rows.jsonl` | 100,000 节点逐节点前后指纹（可逐行复验） |
