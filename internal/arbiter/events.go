package arbiter

import (
	"fmt"
	"sort"
)

// EventKind 是树上的状态变更类型。
type EventKind string

const (
	EvCreate       EventKind = "create"        // 创建对象（含初始 ACL/标签/父级）
	EvRemount      EventKind = "reparent"      // 原子事务重挂：更换父对象
	EvBreakInherit EventKind = "break-inherit" // 断开继承：置 Protected
	EvReplaceACL   EventKind = "replace-acl"   // 整体替换某对象父/自身 ACL
	EvSetLabel     EventKind = "set-label"     // 更正完整性标签
	EvUpdateACE    EventKind = "update-ace"    // 增删改单条 ACE
)

// Event 是一条带生效序号与到达顺序的合成变更事件。
//
// Seq 是“生效序号”：状态折叠与历史裁定只按 Seq 排序，与日志到达顺序无关；
// Arrival 是验收流水线中的到达次序，用于模拟晚到日志（Arrival 大但 Seq 可能小）。
// Txn 标识原子事务（同 Txn 的变更作为一次提交可见；本实现中重挂本身即单事件原子提交）。
type Event struct {
	Seq      int64     `json:"seq"`
	Arrival  int64     `json:"arrival"`
	Txn      string    `json:"txn,omitempty"`
	Kind     EventKind `json:"kind"`
	ObjectID string    `json:"objectId"`
	Note     string    `json:"note,omitempty"`

	// Create / Remount 负载
	Ord       int    `json:"ord,omitempty"`
	Kind2     Kind   `json:"objKind,omitempty"`
	NewParent string `json:"newParent,omitempty"`

	// BreakInherit 负载
	Protected bool `json:"protected,omitempty"`

	// ReplaceACL / Create 负载（ReplaceACL 时为新的完整 DACL）
	ACL []*ACE `json:"acl,omitempty"`

	// SetLabel 负载
	Label     IL   `json:"label,omitempty"`
	NoWriteUp bool `json:"noWriteUp,omitempty"`
}

// AuditRecord 是一条旧审核日志（请求 + 记录的观测结果），全部合成。
type AuditRecord struct {
	ID           string  `json:"id"`
	ObjectID     string  `json:"objectId"`
	EffectiveSeq int64   `json:"effectiveSeq"` // 日志所指状态的生效序号
	Arrival      int64   `json:"arrival"`      // 到达验收流水线的顺序
	Request      Request `json:"request"`
	Recorded     string  `json:"recorded"` // "ALLOW" | "DENY"（审核记录声称的结果）
	Note         string  `json:"note,omitempty"`
}

// Case 是一个完整合成案例：基准树 + 事件流 + 审核记录 + 声明/纠正目录。
type Case struct {
	Name    string         `json:"name"`
	Base    *Tree          `json:"-"`
	Events  []*Event       `json:"events"`
	Records []*AuditRecord `json:"records"`
	// Claims 是验收中出现的声明（可被纠正），由 reconcile 模块填充。
	Claims []*Claim `json:"claims,omitempty"`
}

// SortEventsBySeq 返回按生效序号（再按到达顺序）排序的事件副本。
func SortEventsBySeq(evs []*Event) []*Event {
	out := append([]*Event(nil), evs...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Seq != out[j].Seq {
			return out[i].Seq < out[j].Seq
		}
		return out[i].Arrival < out[j].Arrival
	})
	return out
}

// ApplyEvent 把单个事件应用到树（原地修改），并按影响递增对象世代。
func ApplyEvent(t *Tree, e *Event) error {
	switch e.Kind {
	case EvCreate:
		o := &Object{
			ID:        e.ObjectID,
			Ord:       e.Ord,
			Gen:       1,
			Kind:      e.Kind2,
			Parent:    e.NewParent,
			Protected: e.Protected,
			Label:     e.Label,
			NoWriteUp: e.NoWriteUp,
			ACL:       cloneACEs(e.ACL),
			MountSeq:  e.Seq,
		}
		if o.Label == 0 {
			o.Label = ILMedium // 合成对象默认中等完整性标签
		}
		o.NoWriteUp = true // 本案例所有合成对象默认启用 NoWriteUp；穷举测试可直接构造对象关闭
		return t.AddObject(o)

	case EvRemount:
		o, err := t.Get(e.ObjectID)
		if err != nil {
			return err
		}
		o.Parent = e.NewParent // 原子切换父挂载点
		o.MountSeq = e.Seq
		o.Gen++ // 重挂产生新世代；旧审核记录仍引用旧 Seq/旧 Gen
		return nil

	case EvBreakInherit:
		o, err := t.Get(e.ObjectID)
		if err != nil {
			return err
		}
		o.Protected = e.Protected
		o.Gen++
		return nil

	case EvReplaceACL:
		o, err := t.Get(e.ObjectID)
		if err != nil {
			return err
		}
		o.ACL = cloneACEs(e.ACL)
		renumberACEs(o.ACL)
		o.Gen++
		return nil

	case EvSetLabel:
		o, err := t.Get(e.ObjectID)
		if err != nil {
			return err
		}
		o.Label = e.Label
		o.NoWriteUp = e.NoWriteUp
		o.Gen++
		return nil

	case EvUpdateACE:
		o, err := t.Get(e.ObjectID)
		if err != nil {
			return err
		}
		// 简化的更新语义：Note=="remove" 且 ACL 给出按 ID 删除；否则追加/替换同 ID。
		if e.Note == "remove" {
			keep := o.ACL[:0]
			for _, a := range o.ACL {
				if a.ID != (e.ACL[0].ID) {
					keep = append(keep, a)
				}
			}
			o.ACL = keep
		} else {
			for _, na := range e.ACL {
				found := false
				for i, a := range o.ACL {
					if a.ID == na.ID {
						o.ACL[i] = cloneACE(na)
						found = true
						break
					}
				}
				if !found {
					o.ACL = append(o.ACL, cloneACE(na))
				}
			}
			renumberACEs(o.ACL)
		}
		o.Gen++
		return nil

	default:
		return fmt.Errorf("unknown event kind %q", e.Kind)
	}
}

func (e *Event) hasLabel() bool          { return e.Label != 0 }
func (e *Event) explicitNoWriteUp() bool { return e.NoWriteUp }

func cloneACEs(in []*ACE) []*ACE {
	out := make([]*ACE, 0, len(in))
	for _, a := range in {
		out = append(out, cloneACE(a))
	}
	return out
}

func cloneACE(a *ACE) *ACE {
	if a == nil {
		return nil
	}
	ca := *a
	return &ca
}

func renumberACEs(acs []*ACE) {
	for i, a := range acs {
		if a != nil {
			a.Order = i
		}
	}
}

// SnapshotAt 折叠所有 Seq<=seq 的事件（按生效序号排序），返回该时刻的树快照。
// 事件流可以包含晚到事件：只要其 Seq<=seq 就会参与折叠——这就是“按生效序号更正”。
func (c *Case) SnapshotAt(seq int64) (*Tree, error) {
	t := c.Base.Clone()
	for _, e := range SortEventsBySeq(c.Events) {
		if e.Seq > seq {
			continue
		}
		if err := ApplyEvent(t, e); err != nil {
			return nil, fmt.Errorf("apply seq=%d kind=%s: %w", e.Seq, e.Kind, err)
		}
	}
	return t, nil
}

// SnapshotArrivalAt 模拟“在 arrival 到达边界上、逻辑生效序号 seq 时刻”的快照：
// 只采用 Arrival<=arrival 的事件（晚到事件尚未进入流水线），且只折叠 Seq<=seq
// （历史裁定按生效序号还原当时状态）；折叠顺序仍按 Seq。
func (c *Case) SnapshotArrivalAt(arrival, seq int64) (*Tree, error) {
	t := c.Base.Clone()
	var known []*Event
	for _, e := range c.Events {
		if e.Arrival <= arrival && e.Seq <= seq {
			known = append(known, e)
		}
	}
	for _, e := range SortEventsBySeq(known) {
		if err := ApplyEvent(t, e); err != nil {
			return nil, fmt.Errorf("apply arrival=%d seq=%d: %w", arrival, e.Seq, err)
		}
	}
	return t, nil
}

// AdjudicateRecord 在记录的生效序号快照上裁定其请求。
func (c *Case) AdjudicateRecord(r *AuditRecord) (*Decision, error) {
	t, err := c.SnapshotAt(r.EffectiveSeq)
	if err != nil {
		return nil, err
	}
	return Evaluate(r.Request, t, r.EffectiveSeq)
}

// AdjudicateRecordArrival 在指定到达边界的已知流上裁定记录（首次封存用）：
// 状态同时受到达边界与记录 EffectiveSeq 约束。
func (c *Case) AdjudicateRecordArrival(r *AuditRecord, arrival int64) (*Decision, error) {
	t, err := c.SnapshotArrivalAt(arrival, r.EffectiveSeq)
	if err != nil {
		return nil, err
	}
	return Evaluate(r.Request, t, r.EffectiveSeq)
}
