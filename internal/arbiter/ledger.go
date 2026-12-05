package arbiter

import (
	"fmt"
	"sort"
	"time"
)

// EntryRef 是台账中对决定条目的精简引用（可 JSON 序列化、可比对）。
type EntryRef struct {
	Stage     string `json:"stage"`
	ACEID     string `json:"aceId,omitempty"`
	ObjectID  string `json:"objectId,omitempty"`
	ObjectGen int    `json:"objectGen,omitempty"`
	Inherited bool   `json:"inherited,omitempty"`
	MatchKind string `json:"matchKind,omitempty"`
}

// RefOf 从 BitResult 的最终 Deciding 提取引用；无决定条目返回 nil。
func RefOf(br *BitResult) *EntryRef { return TraceRef(br.Deciding) }

// TraceRef 从一条决定痕迹提取可比对的精简引用。
func TraceRef(t *EntryTrace) *EntryRef {
	if t == nil {
		return nil
	}
	r := &EntryRef{Stage: t.Stage, MatchKind: t.MatchKind}
	if t.ACE != nil {
		r.ACEID = t.ACE.ID
	}
	if t.Source != nil {
		r.ObjectID = t.Source.ObjectID
		r.ObjectGen = t.Source.ObjectGen
		r.Inherited = t.Source.Inherited
	}
	return r
}

// BitSnapshot 是一个权限位在某次裁定中的封存快照。
type BitSnapshot struct {
	Bit          Perm      `json:"bit"`
	BitName      string    `json:"bitName"`
	Final        Verdict   `json:"final"`
	Allowed      bool      `json:"allowed"`
	FirstDecider *EntryRef `json:"firstDecider,omitempty"` // 有序求值首个 ACE 决定条目
	Deciding     *EntryRef `json:"deciding,omitempty"`     // 最终裁定条目（含完整性门槛）
}

// SnapshotDecision 把完整 Decision 压缩为可封存/可比对的位快照。
func SnapshotDecision(d *Decision) []BitSnapshot {
	out := make([]BitSnapshot, 0, len(d.Bits))
	for _, br := range d.Bits {
		out = append(out, BitSnapshot{
			Bit:          br.Bit,
			BitName:      br.BitName,
			Final:        br.Final,
			Allowed:      br.Final == VerdictAllow,
			FirstDecider: TraceRef(br.FirstDecider),
			Deciding:     TraceRef(br.Deciding),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Bit < out[j].Bit })
	return out
}

// SealedDecision 是已经封存的判定记录；一旦写入不可修改。
type SealedDecision struct {
	SealID          string        `json:"sealId"`
	RecordID        string        `json:"recordId"`
	ObjectID        string        `json:"objectId"`
	EffectiveSeq    int64         `json:"effectiveSeq"`
	SealedAtArrival int64         `json:"sealedAtArrival"`
	At              time.Time     `json:"at"`
	AllowedMask     Perm          `json:"allowedMask"`
	FullAllow       bool          `json:"fullAllow"`
	Bits            []BitSnapshot `json:"bits"`
	Note            string        `json:"note,omitempty"`
}

// Delta 是对已封存判定的追加差异（封存记录本身永不改写）。
type Delta struct {
	DeltaID        string      `json:"deltaId"`
	SealID         string      `json:"sealId"`
	RecordID       string      `json:"recordId"`
	Reason         string      `json:"reason"` // 触发更正的晚到事件/日志说明
	AtArrival      int64       `json:"atArrival"`
	At             time.Time   `json:"at"`
	OldAllowedMask Perm        `json:"oldAllowedMask"`
	NewAllowedMask Perm        `json:"newAllowedMask"`
	ChangedBits    []BitChange `json:"changedBits"`
	Reconfirmed    bool        `json:"reconfirmed,omitempty"` // 无实质变化时的再确认
}

// BitChange 描述单个权限位的前后差异。
type BitChange struct {
	Bit         Perm      `json:"bit"`
	BitName     string    `json:"bitName"`
	OldFinal    Verdict   `json:"oldFinal"`
	NewFinal    Verdict   `json:"newFinal"`
	OldFirstDec *EntryRef `json:"oldFirstDecider,omitempty"`
	NewFirstDec *EntryRef `json:"newFirstDecider,omitempty"`
	OldDecider  *EntryRef `json:"oldDecider,omitempty"`
	NewDecider  *EntryRef `json:"newDecider,omitempty"`
	Changed     bool      `json:"changed"`
}

// Ledger 是只追加的判定台账。
type Ledger struct {
	Sealed []*SealedDecision `json:"sealed"`
	Deltas []*Delta          `json:"deltas"`
	seq    int
}

// NewLedger 创建空台账。
func NewLedger() *Ledger { return &Ledger{} }

// Seal 封存一条判定（复制快照，后续任何重算都不会改动它）。
func (l *Ledger) Seal(recordID string, d *Decision, arrival int64, note string) *SealedDecision {
	l.seq++
	s := &SealedDecision{
		SealID:          fmt.Sprintf("SEAL-%04d", l.seq),
		RecordID:        recordID,
		ObjectID:        d.Target,
		EffectiveSeq:    d.Seq,
		SealedAtArrival: arrival,
		At:              time.Now().UTC(),
		AllowedMask:     d.AllowedMask,
		FullAllow:       d.FullAllow,
		Bits:            SnapshotDecision(d),
		Note:            note,
	}
	l.Sealed = append(l.Sealed, s)
	return s
}

// FindSealed 按审核记录 ID 找最近一次封存。
func (l *Ledger) FindSealed(recordID string) *SealedDecision {
	for i := len(l.Sealed) - 1; i >= 0; i-- {
		if l.Sealed[i].RecordID == recordID {
			return l.Sealed[i]
		}
	}
	return nil
}

// CompareAndAppend 把重算结果与封存快照比对：有差异则追加 Delta，无差异则追加一条
// Reconfirmed 标记（仍为追加，不修改封存）。
func (l *Ledger) CompareAndAppend(s *SealedDecision, newD *Decision, reason string, arrival int64) *Delta {
	oldBits := map[Perm]BitSnapshot{}
	for _, b := range s.Bits {
		oldBits[b.Bit] = b
	}
	var changes []BitChange
	anyChange := false
	for _, br := range newD.Bits {
		ob := oldBits[br.Bit]
		newFinalRef := TraceRef(br.Deciding)
		newFirstRef := TraceRef(br.FirstDecider)
		nc := BitChange{
			Bit:         br.Bit,
			BitName:     br.BitName,
			OldFinal:    ob.Final,
			NewFinal:    br.Final,
			OldFirstDec: ob.FirstDecider,
			NewFirstDec: newFirstRef,
			OldDecider:  ob.Deciding,
			NewDecider:  newFinalRef,
		}
		if ob.Final != br.Final || !entryEqual(ob.Deciding, newFinalRef) || !entryEqual(ob.FirstDecider, newFirstRef) {
			nc.Changed = true
			anyChange = true
		}
		changes = append(changes, nc)
	}
	l.seq++
	d := &Delta{
		DeltaID:        fmt.Sprintf("DELTA-%04d", l.seq),
		SealID:         s.SealID,
		RecordID:       s.RecordID,
		Reason:         reason,
		AtArrival:      arrival,
		At:             time.Now().UTC(),
		OldAllowedMask: s.AllowedMask,
		NewAllowedMask: newD.AllowedMask,
		ChangedBits:    changes,
		Reconfirmed:    !anyChange,
	}
	l.Deltas = append(l.Deltas, d)
	return d
}

func entryEqual(a, b *EntryRef) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.Stage == b.Stage && a.ACEID == b.ACEID && a.ObjectID == b.ObjectID &&
		a.ObjectGen == b.ObjectGen && a.Inherited == b.Inherited && a.MatchKind == b.MatchKind
}

// ChangedCount 返回差异中真正变化的位条数。
func (d *Delta) ChangedCount() int {
	n := 0
	for _, c := range d.ChangedBits {
		if c.Changed {
			n++
		}
	}
	return n
}
