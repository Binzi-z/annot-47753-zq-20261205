package arbiter

import (
	"fmt"
	"sort"
)

// RecordResult 是一条审核记录的权威重算结果及其误放诊断。
type RecordResult struct {
	Record      *AuditRecord `json:"record"`
	Decision    *Decision    `json:"decision"`
	Discrepancy *Discrepancy `json:"discrepancy,omitempty"`
}

// CorrectionCandidate 是带“试应用复验”结论的候选纠正。
type CorrectionCandidate struct {
	Action   CorrectionAction `json:"action"`
	Verified bool             `json:"verified"`
	Note     string           `json:"note"`
}

// RecordPost 是纠正集合应用后单条记录的复验状态。
type RecordPost struct {
	RecordID  string `json:"recordId"`
	Final     string `json:"final"`
	FullAllow bool   `json:"fullAllow"`
	Recorded  string `json:"recorded"`
	Resolved  bool   `json:"resolved"`
	Note      string `json:"note,omitempty"`
}

// PostCheck 是推荐纠正集合应用后的闭环复验。
type PostCheck struct {
	Applied     []string     `json:"applied"`
	AllResolved bool         `json:"allResolved"`
	Resolved    []string     `json:"resolved"`
	Remaining   []string     `json:"remaining"`
	Details     []RecordPost `json:"details"`
}

// IncidentReport 是 canonical 事故端到端运行的完整报告。
type IncidentReport struct {
	Name          string                 `json:"name"`
	Ledger        *Ledger                `json:"ledger"`
	Results       []*RecordResult        `json:"results"`
	Discrepancies []*Discrepancy         `json:"discrepancies"`
	Candidates    []*CorrectionCandidate `json:"candidates"`
	Enumeration   *EnumerationResult     `json:"enumeration"`
	PostCheck     *PostCheck             `json:"postCheck"`
	Highlights    []string               `json:"highlights"`
}

// correctionSpec 把目录中的纠正动作绑定到“试应用到克隆案例”的变更函数。
type correctionSpec struct {
	action   CorrectionAction
	recordID string
	direct   bool // 直接更正审核结论声明
	batch    bool // 批次级声明撤回
	mutate   func(c *Case)
}

// CloneCase 深拷贝案例（事件 ACL、令牌组切片均独立）。
func CloneCase(c *Case) *Case {
	cc := &Case{Name: c.Name, Base: c.Base.Clone()}
	for _, e := range c.Events {
		ce := *e
		ce.ACL = cloneACEs(e.ACL)
		cc.Events = append(cc.Events, &ce)
	}
	for _, r := range c.Records {
		cr := *r
		cr.Request.Token.Groups = append([]SID(nil), r.Request.Token.Groups...)
		cr.Request.Token.DenyOnly = append([]SID(nil), r.Request.Token.DenyOnly...)
		cr.Request.Token.Restricted = append([]SID(nil), r.Request.Token.Restricted...)
		cc.Records = append(cc.Records, &cr)
	}
	for _, cl := range c.Claims {
		cp := *cl
		cc.Claims = append(cc.Claims, &cp)
	}
	return cc
}

func findRecord(c *Case, id string) *AuditRecord {
	for _, r := range c.Records {
		if r.ID == id {
			return r
		}
	}
	return nil
}

func setRecorded(c *Case, id, outcome string) {
	if r := findRecord(c, id); r != nil {
		r.Recorded = outcome
	}
}

func containsSID(ss []SID, s SID) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// discrepancyID 是记录对应的误放项 ID 约定。
func discrepancyID(recordID string) string { return "D-" + recordID }

// diagnoseRecord 对比记录声称结果与权威重算，产出误放项与主因。
func diagnoseRecord(r *AuditRecord, d *Decision) *Discrepancy {
	if r.Recorded != "ALLOW" || d.FullAllow {
		return nil
	}
	cause, detail := "no-grant", "请求位均无匹配允许条目（默认拒绝）"
	for _, br := range d.Bits {
		if br.Final == VerdictAllow {
			continue
		}
		switch {
		case br.IntegrityHit:
			cause = "integrity"
			detail = br.Integrity.Reason
		case br.Normal != nil && br.Normal.Verdict == VerdictDeny && br.Normal.Decider != nil && br.Normal.Decider.ACE != nil:
			a := br.Normal.Decider.ACE
			src := br.Normal.Decider.Source
			if containsSID(r.Request.Token.DenyOnly, a.Trustee) {
				cause = "deny-only"
				detail = fmt.Sprintf("deny-only 组 %s 仅参与拒绝匹配，首个决定条目为拒绝 ACE %s（来源 %s@Gen%d，继承=%v）",
					a.Trustee, a.ID, src.ObjectID, src.ObjectGen, src.Inherited)
			} else {
				cause = "acl-deny"
				detail = fmt.Sprintf("按序首决为拒绝 ACE %s（ trustee=%s mask=0x%x；来源 %s@Gen%d，depth=%d）",
					a.ID, a.Trustee, uint32(a.Mask), src.ObjectID, src.ObjectGen, src.Depth)
			}
		case br.Restricted != nil && br.Restricted.Verdict != VerdictAllow &&
			br.Normal != nil && br.Normal.Verdict == VerdictAllow:
			cause = "restricted-mask"
			detail = "常规 SID 集给出允许掩码，但受限 SID 集上无匹配允许（双重检查交集不通过）"
		default:
			cause = "no-grant"
			if br.FirstDecider == nil {
				detail = fmt.Sprintf("权限位 %s 在常规/受限序列中均无匹配决定条目", br.BitName)
			}
		}
		break // 以第一个失败位作为主因
	}
	adjudicated := "Unresolved"
	for _, br := range d.Bits {
		if br.Final == VerdictDeny {
			adjudicated = "Deny"
			break
		}
	}
	return &Discrepancy{
		ID:           discrepancyID(r.ID),
		RecordID:     r.ID,
		ObjectID:     r.ObjectID,
		EffectiveSeq: r.EffectiveSeq,
		Recorded:     r.Recorded,
		Adjudicated:  adjudicated,
		Cause:        cause,
		Detail:       detail,
	}
}

// buildCorrectionSpecs 构造候选声明纠正目录。每个动作的覆盖集合随后由试应用复验填充。
func buildCorrectionSpecs() []correctionSpec {
	return []correctionSpec{
		{
			action:   CorrectionAction{ID: "K_LOG1", Title: "把 AUDIT-001 的审核结论声明更正为 DENY", Kind: "record-outcome", Cost: 1},
			recordID: "AUDIT-001", direct: true,
			mutate: func(c *Case) { setRecorded(c, "AUDIT-001", "DENY") },
		},
		{
			action:   CorrectionAction{ID: "K_LOG2", Title: "把 AUDIT-002 的审核结论声明更正为 DENY", Kind: "record-outcome", Cost: 1},
			recordID: "AUDIT-002", direct: true,
			mutate: func(c *Case) { setRecorded(c, "AUDIT-002", "DENY") },
		},
		{
			action:   CorrectionAction{ID: "K_LOG3", Title: "把 AUDIT-003 的审核结论声明更正为 DENY", Kind: "record-outcome", Cost: 1},
			recordID: "AUDIT-003", direct: true,
			mutate: func(c *Case) { setRecorded(c, "AUDIT-003", "DENY") },
		},
		{
			action:   CorrectionAction{ID: "K_LOG4", Title: "把 AUDIT-004 的审核结论声明更正为 DENY", Kind: "record-outcome", Cost: 1},
			recordID: "AUDIT-004", direct: true,
			mutate: func(c *Case) { setRecorded(c, "AUDIT-004", "DENY") },
		},
		{
			action:   CorrectionAction{ID: "K_IL", Title: "更正令牌完整性声明：REQ-AUDIT-001 的 IL 由 Low 改为 Medium", Kind: "token-il", Cost: 1, RootCause: true},
			recordID: "AUDIT-001",
			mutate: func(c *Case) {
				if r := findRecord(c, "AUDIT-001"); r != nil {
					r.Request.Token.Integrity = ILMedium
				}
			},
		},
		{
			action:   CorrectionAction{ID: "K_MASK2", Title: "更正 AUDIT-002 请求掩码声明：Delete(0x8) 实为 Write(0x2)", Kind: "request-mask", Cost: 1, RootCause: true},
			recordID: "AUDIT-002",
			mutate: func(c *Case) {
				if r := findRecord(c, "AUDIT-002"); r != nil {
					r.Request.Mask = PermWrite
				}
			},
		},
		{
			action:   CorrectionAction{ID: "K_RS4", Title: "更正受限 SID 集声明：AUDIT-004 的 restricted 由 GR 改为 G", Kind: "restricted-set", Cost: 1, RootCause: true},
			recordID: "AUDIT-004",
			mutate: func(c *Case) {
				if r := findRecord(c, "AUDIT-004"); r != nil {
					r.Request.Token.Restricted = []SID{SIDGroup}
				}
			},
		},
		{
			action:   CorrectionAction{ID: "K_LABEL1", Title: "更正对象标签声明：fdir-0001 在 seq50 世代的标签实为 Low", Kind: "object-label", Cost: 2, RootCause: true},
			recordID: "AUDIT-001",
			mutate: func(c *Case) {
				c.Events = append(c.Events, &Event{
					Seq: 50, Arrival: 0, Kind: EvSetLabel, ObjectID: "fdir-0001",
					Label: ILLow, NoWriteUp: true,
					Note: "声明纠正：该旧世代对象完整性标签应为 Low（与 Low 令牌同级）",
				})
			},
		},
		{
			action:   CorrectionAction{ID: "K_CACL2", Title: "更正 ACL 声明：child-explicit 在 seq80 另有显式 Delete 允许 ACE", Kind: "acl", Cost: 2, RootCause: true},
			recordID: "AUDIT-002",
			mutate: func(c *Case) {
				c.Events = append(c.Events, &Event{
					Seq: 80, Arrival: 0, Kind: EvUpdateACE, ObjectID: "child-explicit",
					ACL:  []*ACE{ace("ace-c-allow-delete-g", ACEAllow, SIDGroup, PermDelete, 0)},
					Note: "声明纠正：补认子对象显式 Delete 允许",
				})
			},
		},
		{
			action:   CorrectionAction{ID: "K_DO3", Title: "更正组属性声明：GD 实为普通组（deny-only 标记有误）", Kind: "deny-only", Cost: 2, RootCause: true},
			recordID: "AUDIT-003",
			mutate: func(c *Case) {
				if r := findRecord(c, "AUDIT-003"); r != nil {
					r.Request.Token.DenyOnly = nil
					r.Request.Token.Groups = append(r.Request.Token.Groups, SIDDenyOnly)
				}
			},
		},
		{
			action: CorrectionAction{ID: "K_BATCH", Title: "撤回批次声明 CLAIM-BATCH-OK（整批写入确认作废）", Kind: "batch-attest", Cost: 4},
			batch:  true,
			mutate: func(c *Case) {
				for _, cl := range c.Claims {
					if cl.ID == "CLAIM-BATCH-OK" {
						cl.Asserted = "RETRACTED"
						cl.Note = "批次总体放行声明被撤回"
					}
				}
			},
		},
	}
}

// verifySpecCover 在克隆案例上试应用单个纠正，返回其经验证可消除的误放 ID。
func verifySpecCover(sp correctionSpec, clone *Case) []string {
	switch {
	case sp.batch:
		var ids []string
		for _, r := range clone.Records {
			if r.Recorded == "ALLOW" {
				ids = append(ids, discrepancyID(r.ID))
			}
		}
		sort.Strings(ids)
		return ids
	case sp.direct:
		return []string{discrepancyID(sp.recordID)}
	default:
		r := findRecord(clone, sp.recordID)
		if r == nil {
			return nil
		}
		d, err := clone.AdjudicateRecord(r)
		if err != nil || d == nil {
			return nil
		}
		if d.FullAllow {
			return []string{discrepancyID(sp.recordID)}
		}
		return nil
	}
}

// applySolutionToClone 在同一克隆案例上依次应用方案中各动作的变更，并逐条复验记录。
func applySolutionToClone(orig *Case, specs []correctionSpec, solution *Solution) *PostCheck {
	pc := &PostCheck{Applied: append([]string(nil), solution.Actions...)}
	byID := map[string]correctionSpec{}
	for _, sp := range specs {
		byID[sp.action.ID] = sp
	}
	clone := CloneCase(orig)
	batch := false
	for _, id := range solution.Actions {
		sp, ok := byID[id]
		if !ok {
			continue
		}
		if sp.batch {
			batch = true
		}
		sp.mutate(clone)
	}
	for _, r := range clone.Records {
		d, err := clone.AdjudicateRecord(r)
		pr := RecordPost{RecordID: r.ID, Recorded: r.Recorded}
		if err == nil && d != nil {
			pr.Final = d.FullAllowString()
			pr.FullAllow = d.FullAllow
		}
		switch {
		case batch:
			pr.Resolved = true
			pr.Note = "批次声明撤回，误放项随批次结论作废"
		case r.Recorded != "ALLOW":
			pr.Resolved = true
			pr.Note = "审核结论声明已更正，与重算结果对齐"
		case d != nil && d.FullAllow:
			pr.Resolved = true
			pr.Note = "纠正后的声明集合使记录请求被裁定为完全允许，与原记录一致"
		default:
			pr.Resolved = false
			pr.Note = "纠正后仍不能复现记录声称的写入"
		}
		pc.Details = append(pc.Details, pr)
		if pr.Resolved {
			pc.Resolved = append(pc.Resolved, discrepancyID(r.ID))
		} else {
			pc.Remaining = append(pc.Remaining, discrepancyID(r.ID))
		}
	}
	sort.Strings(pc.Resolved)
	sort.Strings(pc.Remaining)
	pc.AllResolved = len(pc.Remaining) == 0
	return pc
}

// FullAllowString 返回便于报告的裁定结果字符串。
func (d *Decision) FullAllowString() string {
	if d.FullAllow {
		return "Allow"
	}
	for _, br := range d.Bits {
		if br.Final == VerdictDeny {
			return "Deny"
		}
	}
	return "Unresolved"
}

// RunIncident 端到端运行 canonical 事故：封存 → 晚到更正追加差异 → 诊断 → 枚举 → 回验。
func RunIncident() (*IncidentReport, error) {
	c := BuildCanonical()
	rep := &IncidentReport{Name: c.Name, Ledger: NewLedger()}

	// 阶段 A：首次封存（仅 Arrival<=13 的已知事件 + 记录自身生效序号约束）。
	for _, r := range c.Records {
		dA, err := c.AdjudicateRecordArrival(r, PhaseAArrival)
		if err != nil {
			return nil, fmt.Errorf("phaseA %s: %w", r.ID, err)
		}
		rep.Ledger.Seal(r.ID, dA, PhaseAArrival,
			"首次封存：晚到批次（Arrival=1000 的 seq40 ACL 替换）尚未到达")
	}

	// 阶段 B：晚到日志按生效序号进入流，权威重算并对每条封存追加差异。
	var results []*RecordResult
	for _, r := range c.Records {
		d, err := c.AdjudicateRecord(r)
		if err != nil {
			return nil, fmt.Errorf("authoritative %s: %w", r.ID, err)
		}
		sealed := rep.Ledger.FindSealed(r.ID)
		rep.Ledger.CompareAndAppend(sealed, d,
			fmt.Sprintf("晚到批次到达（Arrival=%d）：seq=40 的 deny-parent ACL 替换按生效序号并入，重算 seq=%d 快照",
				LateBatchArrival, r.EffectiveSeq), LateBatchArrival)
		results = append(results, &RecordResult{Record: r, Decision: d, Discrepancy: diagnoseRecord(r, d)})
	}
	rep.Results = results
	for _, rr := range results {
		if rr.Discrepancy != nil {
			rep.Discrepancies = append(rep.Discrepancies, rr.Discrepancy)
		}
	}

	// 候选纠正目录：逐个在克隆案例上试应用，经验证填充 Covers。
	specs := buildCorrectionSpecs()
	var actions []CorrectionAction
	for _, sp := range specs {
		clone := CloneCase(c)
		sp.mutate(clone)
		covers := verifySpecCover(sp, clone)
		a := sp.action
		a.Covers = covers
		note := "试应用复验通过：可消除 " + joinIDs(covers)
		if len(covers) == 0 {
			note = "试应用后不能消除任何误放"
		}
		rep.Candidates = append(rep.Candidates, &CorrectionCandidate{Action: a, Verified: len(covers) > 0, Note: note})
		actions = append(actions, a)
	}
	// 误放项以诊断结果为准（去重排序）。
	itemSet := map[string]bool{}
	for _, dp := range rep.Discrepancies {
		itemSet[dp.ID] = true
	}
	var items []string
	for id := range itemSet {
		items = append(items, id)
	}
	sort.Strings(items)

	rep.Enumeration = EnumerateCovers(items, actions)
	rep.PostCheck = applySolutionToClone(c, specs, rep.Enumeration.Recommended)

	// 人类可读要点。
	rep.Highlights = []string{
		fmt.Sprintf("审核记录 %d 条；诊断误放 %d 项（%s）", len(c.Records), len(rep.Discrepancies), joinDiscrepancyCauses(rep.Discrepancies)),
		fmt.Sprintf("台账封存 %d 条、追加差异 %d 条（其中实质位差异 %d 条、再确认 %d 条）",
			len(rep.Ledger.Sealed), len(rep.Ledger.Deltas), countChangedDeltas(rep.Ledger), countReconfirmed(rep.Ledger)),
		fmt.Sprintf("候选纠正 %d 个；枚举充分组合 %d 个；最小总成本 %d；最小成本解 %d 个",
			len(actions), rep.Enumeration.FeasibleCount, rep.Enumeration.MinCost, len(rep.Enumeration.MinCostSolutions)),
		fmt.Sprintf("推荐最小纠正集：%s（成本 %d，%d 个动作）",
			joinIDs(rep.Enumeration.Recommended.Actions), rep.Enumeration.Recommended.Cost, rep.Enumeration.Recommended.Size),
		fmt.Sprintf("推荐集闭环复验：%s（消除 %d/%d 项）",
			boolCN(rep.PostCheck.AllResolved, "全部误放已移除", "仍有残留"),
			len(rep.PostCheck.Resolved), len(rep.Discrepancies)),
	}
	return rep, nil
}

func joinIDs(ids []string) string {
	if len(ids) == 0 {
		return "∅"
	}
	out := ""
	for i, id := range ids {
		if i > 0 {
			out += ", "
		}
		out += id
	}
	return out
}

func joinDiscrepancyCauses(ds []*Discrepancy) string {
	var parts []string
	for _, d := range ds {
		parts = append(parts, fmt.Sprintf("%s=%s/%s", d.ID, d.Cause, d.Adjudicated))
	}
	return joinIDs(parts)
}

func countChangedDeltas(l *Ledger) int {
	n := 0
	for _, d := range l.Deltas {
		if !d.Reconfirmed && d.ChangedCount() > 0 {
			n++
		}
	}
	return n
}

func countReconfirmed(l *Ledger) int {
	n := 0
	for _, d := range l.Deltas {
		if d.Reconfirmed {
			n++
		}
	}
	return n
}

func boolCN(b bool, yes, no string) string {
	if b {
		return yes
	}
	return no
}
