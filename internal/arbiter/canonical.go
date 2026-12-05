package arbiter

// 合成主体词汇（与 task/restricted-acl-reparent.json 的单字母约定一致）：
//
//	U = 请求用户 SID；G = 普通组；GD = 仅拒绝匹配组；GR = 受限 SID；EVERYONE = 通用主体。
const (
	SIDUser     SID = "U"
	SIDGroup    SID = "G"
	SIDDenyOnly SID = "GD"
	SIDRestrict SID = "GR"
	SIDEveryone SID = "EVERYONE"
)

// ACE 构造辅助（合成数据）。
func ace(id string, typ ACEType, trustee SID, mask Perm, flags ACEFlag) *ACE {
	return &ACE{ID: id, Type: typ, Trustee: trustee, Mask: mask, Flags: flags}
}

// BuildCanonical 构建“虚构目录批次”事故的完整合成案例。
//
// 时间线（Seq 为生效序号；Arrival 为验收到达次序）：
//
//	seq 1..7  创建 root / deny-parent(P) / clean-parent(Q) / child-explicit(C)
//	           / denyonly-obj(D) / il-obj(L) / fdir-0001(M，初挂 P)
//	seq 40     晚到事件：整体替换 P 的父 ACL —— 原始 Deny(G,Write|Delete,OI|CI) 被
//	           干净的 Allow(G,Read|Write,OI|CI) 取代（“拒绝规则看似已删掉”）。
//	seq 50     AUDIT-001：Low 完整性令牌 T_LOW 对 M 请求 Write，记录为 ALLOW。
//	seq 80     AUDIT-002：Medium 令牌 T_G 对 C 请求 Delete，记录为 ALLOW。
//	seq 100    原子事务 TXN-REMOUNT-FDIR-1：M 由 P 重挂到 Q（M 世代 +1 → 旧世代）。
//	seq 120    原子事务 TXN-PROTECT-C：C 断开继承（Protected）。
//	seq 130    AUDIT-003（deny-only GD 写 D，记录 ALLOW）；AUDIT-004（受限 GR 写 L，记录 ALLOW）。
//	Arrival    seq40 的 ACL 替换以 Arrival=1000 晚到：首次封存只知道 Arrival<=13 的事件。
func BuildCanonical() *Case {
	c := &Case{Name: "canonical-fictional-dirs", Base: NewTree("canonical-base")}

	// ---- 初始世界（seq 1..7 的 Create 事件）----
	create := func(seq int64, id string, ord int, kind Kind, parent string, label IL, acl ...*ACE) *Event {
		return &Event{
			Seq: seq, Arrival: seq, Kind: EvCreate, ObjectID: id,
			Ord: ord, Kind2: kind, NewParent: parent, Label: label,
			ACL: acl,
		}
	}

	c.Events = append(c.Events,
		create(1, "root", 1, KindContainer, "", ILMedium),
		create(2, "deny-parent", 2, KindContainer, "root", ILMedium,
			ace("ace-p-deny-write-g", ACEDeny, SIDGroup, PermWrite|PermDelete, FlagOI|FlagCI),
		),
		create(3, "clean-parent", 3, KindContainer, "root", ILMedium,
			ace("ace-q-allow-write-g", ACEAllow, SIDGroup, PermRead|PermWrite, FlagOI|FlagCI),
		),
		create(4, "child-explicit", 4, KindContainer, "deny-parent", ILMedium,
			ace("ace-c-allow-read-g", ACEAllow, SIDGroup, PermRead, 0),
			ace("ace-c-allow-write-g", ACEAllow, SIDGroup, PermWrite, 0),
			ace("ace-c-allow-exec-u", ACEAllow, SIDUser, PermExecute, 0),
		),
		create(5, "denyonly-obj", 5, KindContainer, "root", ILMedium,
			ace("ace-d-allow-gd", ACEAllow, SIDDenyOnly, PermWrite, 0),
			ace("ace-d-deny-gd", ACEDeny, SIDDenyOnly, PermWrite, 0),
		),
		create(6, "il-obj", 6, KindContainer, "clean-parent", ILMedium,
			ace("ace-l-allow-write-g", ACEAllow, SIDGroup, PermWrite, 0),
		),
		create(7, "fdir-0001", 7, KindContainer, "deny-parent", ILMedium,
			ace("ace-m-allow-read-g", ACEAllow, SIDGroup, PermRead, 0),
		),
	)

	// ---- 晚到的父 ACL 替换（生效序号 40，到达次序 1000）----
	c.Events = append(c.Events, &Event{
		Seq: 40, Arrival: 1000, Txn: "TXN-REPLACE-P-ACL-LATE", Kind: EvReplaceACL,
		ObjectID: "deny-parent", Note: "晚到日志：P 的父 ACL 在生效序号 40 已整体替换，拒绝条目删除",
		ACL: []*ACE{
			ace("ace-p2-allow-write-g", ACEAllow, SIDGroup, PermRead|PermWrite, FlagOI|FlagCI),
		},
	})

	// ---- 原子重挂 M：P → Q（seq100，到达次序 8）----
	c.Events = append(c.Events, &Event{
		Seq: 100, Arrival: 8, Txn: "TXN-REMOUNT-FDIR-1", Kind: EvRemount,
		ObjectID: "fdir-0001", NewParent: "clean-parent",
		Note: "原子事务重挂：fdir-0001 由 deny-parent 挂载到 clean-parent",
	})

	// ---- 断开 C 的继承（seq120，到达次序 9）----
	c.Events = append(c.Events, &Event{
		Seq: 120, Arrival: 9, Txn: "TXN-PROTECT-C", Kind: EvBreakInherit,
		ObjectID: "child-explicit", Protected: true,
		Note: "断开继承：child-explicit 设置 DACL_PROTECTED，父 P 的继承 ACE 不再进入其序列",
	})

	// ---- 旧审核记录（全部合成；Recorded 是审核系统声称的结果）----
	c.Records = []*AuditRecord{
		{
			ID: "AUDIT-001", ObjectID: "fdir-0001", EffectiveSeq: 50, Arrival: 10,
			Request: Request{
				ID: "REQ-AUDIT-001", Target: "fdir-0001", Mask: PermWrite,
				Token: Token{User: SIDUser, Groups: []SID{SIDGroup}, Integrity: ILLow},
				Note:  "低完整性令牌曾写入对象（旧审核记录）",
			},
			Recorded: "ALLOW",
			Note:     "旧审核记录显示低完整性令牌写入 fdir-0001",
		},
		{
			ID: "AUDIT-002", ObjectID: "child-explicit", EffectiveSeq: 80, Arrival: 11,
			Request: Request{
				ID: "REQ-AUDIT-002", Target: "child-explicit", Mask: PermDelete,
				Token: Token{User: SIDUser, Groups: []SID{SIDGroup}, Integrity: ILMedium},
				Note:  "删除权限请求",
			},
			Recorded: "ALLOW",
			Note:     "记录声称 G 令牌删除 child-explicit",
		},
		{
			ID: "AUDIT-003", ObjectID: "denyonly-obj", EffectiveSeq: 130, Arrival: 12,
			Request: Request{
				ID: "REQ-AUDIT-003", Target: "denyonly-obj", Mask: PermWrite,
				Token: Token{User: SIDUser, Groups: []SID{SIDGroup}, DenyOnly: []SID{SIDDenyOnly}, Integrity: ILMedium},
				Note:  "GD 仅在 deny-only 组列表中",
			},
			Recorded: "ALLOW",
			Note:     "记录声称含 deny-only 组 GD 的令牌写入 denyonly-obj",
		},
		{
			ID: "AUDIT-004", ObjectID: "il-obj", EffectiveSeq: 130, Arrival: 13,
			Request: Request{
				ID: "REQ-AUDIT-004", Target: "il-obj", Mask: PermWrite,
				Token: Token{User: SIDUser, Groups: []SID{SIDGroup}, Restricted: []SID{SIDRestrict}, Integrity: ILMedium},
				Note:  "受限 SID 集只有 GR，ACL 只授权 G/U",
			},
			Recorded: "ALLOW",
			Note:     "记录声称受限令牌（restricted=GR）写入 il-obj",
		},
	}

	c.Claims = []*Claim{
		{ID: "CLAIM-BATCH-OK", Kind: "batch-attest", Subject: "batch-fictional-dirs", Asserted: "all-4-records-are-genuine-writes", Note: "验收批次的总体放行声明"},
		{ID: "CLAIM-AUDIT-001", Kind: "record-outcome", Subject: "AUDIT-001", Asserted: "ALLOW"},
		{ID: "CLAIM-AUDIT-002", Kind: "record-outcome", Subject: "AUDIT-002", Asserted: "ALLOW"},
		{ID: "CLAIM-AUDIT-003", Kind: "record-outcome", Subject: "AUDIT-003", Asserted: "ALLOW"},
		{ID: "CLAIM-AUDIT-004", Kind: "record-outcome", Subject: "AUDIT-004", Asserted: "ALLOW"},
		{ID: "CLAIM-TOKEN-LOW-IL", Kind: "token-il", Subject: "REQ-AUDIT-001", Asserted: "low"},
		{ID: "CLAIM-MASK-002", Kind: "request-mask", Subject: "AUDIT-002", Asserted: "Delete(0x8)"},
		{ID: "CLAIM-DENYONLY-003", Kind: "deny-only", Subject: "REQ-AUDIT-003", Asserted: "GD is deny-only"},
		{ID: "CLAIM-RESTRICTED-004", Kind: "restricted-set", Subject: "REQ-AUDIT-004", Asserted: "GR"},
		{ID: "CLAIM-LABEL-M", Kind: "object-label", Subject: "fdir-0001@seq50", Asserted: "Medium"},
	}
	return c
}

// PhaseAArrival 是首次封存时已知事件的到达边界（晚到 seq40 事件 Arrival=1000 不在内）。
const PhaseAArrival int64 = 13

// LateBatchArrival 是晚到批次到达的次序。
const LateBatchArrival int64 = 1000
