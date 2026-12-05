package arbiter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// ScaleReaderSID 是规模场景中仅继承读允许规则的受托组。
const ScaleReaderSID SID = "G-READER"

// ScaleRuleACEID 是被修改的“仅继承”规则 ID。
const ScaleRuleACEID = "ace-scale-io-read"

// ScaleHolderIndex 是规则挂载节点的下标（node-000001，root 的第一个孩子）。
const ScaleHolderIndex = 1

// ScaleChangeSeq 是规则变更的生效序号。
const ScaleChangeSeq int64 = 200001

// ScaleRow 是单个节点前后语义指纹与差异。
type ScaleRow struct {
	ID            string `json:"id"`
	BeforeSig     string `json:"beforeSig"`
	AfterSig      string `json:"afterSig"`
	Changed       bool   `json:"changed"`
	BeforeFinal   string `json:"beforeFinal"`
	AfterFinal    string `json:"afterFinal"`
	BeforeDecider string `json:"beforeDecider,omitempty"`
	AfterDecider  string `json:"afterDecider,omitempty"`
}

// ScaleReport 是十万节点变更实验的完整结果。
type ScaleReport struct {
	N              int        `json:"n"`
	Generator      string     `json:"generator"`
	HolderID       string     `json:"holderId"`
	RuleACEID      string     `json:"ruleAceId"`
	BeforeFlags    string     `json:"beforeFlags"`
	AfterFlags     string     `json:"afterFlags"`
	ChangeSeq      int64      `json:"changeSeq"`
	Recomputed     int        `json:"recomputed"`
	ChangedCount   int        `json:"changedCount"`
	ChangedIDs     []string   `json:"changedIds"`
	ChangedRange   [2]string  `json:"changedRange"`
	BeforeHash     string     `json:"beforeHash"`
	AfterHash      string     `json:"afterHash"`
	DiffHash       string     `json:"diffHash"`
	OracleMatch    bool       `json:"oracleMatch"`
	OracleMismatch []string   `json:"oracleMismatch,omitempty"`
	Rows           []ScaleRow `json:"-"`
}

// ScaleNodeID 返回下标 i 的稳定节点 ID。
func ScaleNodeID(i int) string { return fmt.Sprintf("node-%06d", i) }

// BuildScaleTree 构造恰好 n 个节点的确定性 10 叉堆式树：
// 节点 i>0 的父节点为 floor((i-1)/10)；有孩子的节点为容器，否则为叶子。
// 规则：node-000001 上一条 IO|OI|CI 的 Allow Read 给 G-READER（仅继承，不作用于持有者）。
func BuildScaleTree(n int) *Tree {
	t := NewTree(fmt.Sprintf("scale-%d", n))
	ruleFlagsBefore := FlagOI | FlagCI | FlagIO
	for i := 0; i < n; i++ {
		id := ScaleNodeID(i)
		parent := ""
		if i > 0 {
			parent = ScaleNodeID((i - 1) / 10)
		}
		hasChild := 10*i+1 < n
		kind := KindLeaf
		if hasChild {
			kind = KindContainer
		}
		o := &Object{
			ID: id, Ord: i + 1, Gen: 1, Kind: kind, Parent: parent,
			Protected: false, Label: ILMedium, NoWriteUp: true, ACL: []*ACE{},
		}
		if i == ScaleHolderIndex && n > ScaleHolderIndex {
			o.ACL = append(o.ACL, &ACE{
				ID: ScaleRuleACEID, Type: ACEAllow, Trustee: ScaleReaderSID,
				Mask: PermRead, Flags: ruleFlagsBefore, Order: 0,
			})
		}
		if err := t.AddObject(o); err != nil {
			panic(err)
		}
	}
	return t
}

// scaleRequest 构造规模实验的固定请求（Medium 完整性、读位、单一常规集）。
func scaleRequest(target string) Request {
	return Request{
		ID:     "SCALE-READ",
		Target: target,
		Mask:   PermRead,
		Token:  Token{User: SIDUser, Groups: []SID{ScaleReaderSID}, Integrity: ILMedium},
	}
}

// semanticSig 提取与世代号无关的决策语义指纹（位裁定 + 首决 ACE + 来源对象/深度）。
func semanticSig(d *Decision) (sig, final, decider string) {
	br := d.Bit(PermRead)
	if br == nil {
		return "none", "Unresolved", ""
	}
	final = br.Final.String()
	var parts []string
	for _, b := range d.Bits {
		fd := "-"
		if b.FirstDecider != nil && b.FirstDecider.ACE != nil {
			src := b.FirstDecider.Source
			fd = fmt.Sprintf("%s@%s/d%d", b.FirstDecider.ACE.ID, src.ObjectID, src.Depth)
		}
		parts = append(parts, fmt.Sprintf("%s=%s:%s", b.BitName, b.Final, fd))
		if b.Bit == PermRead && b.FirstDecider != nil && b.FirstDecider.ACE != nil {
			decider = b.FirstDecider.ACE.ID
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ";"), final, decider
}

// ApplyScaleRuleChange 返回把仅继承规则从 OI|CI|IO 改为 CI|IO（去掉 OI）的事件。
func ScaleRuleChangeEvent() *Event {
	return &Event{
		Seq: ScaleChangeSeq, Arrival: ScaleChangeSeq, Kind: EvUpdateACE,
		ObjectID: ScaleNodeID(ScaleHolderIndex),
		ACL:      []*ACE{ace(ScaleRuleACEID, ACEAllow, ScaleReaderSID, PermRead, FlagCI|FlagIO)},
		Note:     "修改仅继承规则：去掉 OBJECT_INHERIT(OI)，仅保留 CONTAINER_INHERIT(CI)+INHERIT_ONLY(IO)",
	}
}

// RunScale 执行规模实验：构建 → 全量重算基线 → 应用规则变更 → 全量重算 → 差异与哈希。
// 同时用独立 Oracle 复核每个节点的前后裁定，保证生产求值器与独立实现一致。
func RunScale(n int) (*ScaleReport, error) {
	if n <= ScaleHolderIndex {
		return nil, fmt.Errorf("scale n=%d 过小", n)
	}
	before := BuildScaleTree(n)
	after := before.Clone()
	if err := ApplyEvent(after, ScaleRuleChangeEvent()); err != nil {
		return nil, err
	}

	rep := &ScaleReport{
		N: n, Generator: "deterministic-10ary-heap-tree-v1",
		HolderID: ScaleNodeID(ScaleHolderIndex), RuleACEID: ScaleRuleACEID,
		BeforeFlags: (FlagOI | FlagCI | FlagIO).String(),
		AfterFlags:  (FlagCI | FlagIO).String(),
		ChangeSeq:   ScaleChangeSeq, Recomputed: n,
	}

	beforeLines := make([]string, 0, n)
	afterLines := make([]string, 0, n)
	var changed []string
	var mismatches []string
	oracleOK := true

	for i := 0; i < n; i++ {
		id := ScaleNodeID(i)
		reqB := scaleRequest(id)
		dB, err := Evaluate(reqB, before, 1)
		if err != nil {
			return nil, err
		}
		dA, err := Evaluate(reqB, after, ScaleChangeSeq)
		if err != nil {
			return nil, err
		}
		sigB, finB, decB := semanticSig(dB)
		sigA, finA, decA := semanticSig(dA)

		// 独立 Oracle 对照（前后各一次）。
		oB := OracleEvaluate(reqB, before)
		oA := OracleEvaluate(reqB, after)
		if !oracleMatchNode(dB, oB) || !oracleMatchNode(dA, oA) {
			oracleOK = false
			mismatches = append(mismatches, id)
		}

		row := ScaleRow{
			ID: id, BeforeSig: sigB, AfterSig: sigA,
			BeforeFinal: finB, AfterFinal: finA, BeforeDecider: decB, AfterDecider: decA,
			Changed: sigB != sigA,
		}
		rep.Rows = append(rep.Rows, row)
		beforeLines = append(beforeLines, id+"\t"+sigB)
		afterLines = append(afterLines, id+"\t"+sigA)
		if row.Changed {
			changed = append(changed, id)
		}
	}

	rep.ChangedCount = len(changed)
	rep.ChangedIDs = changed
	if len(changed) > 0 {
		rep.ChangedRange = [2]string{changed[0], changed[len(changed)-1]}
	}
	rep.BeforeHash = sha256Lines(beforeLines)
	rep.AfterHash = sha256Lines(afterLines)
	diffPayload := struct {
		N            int      `json:"n"`
		HolderID     string   `json:"holderId"`
		RuleACEID    string   `json:"ruleAceId"`
		BeforeFlags  string   `json:"beforeFlags"`
		AfterFlags   string   `json:"afterFlags"`
		ChangedCount int      `json:"changedCount"`
		ChangedIDs   []string `json:"changedIds"`
		BeforeHash   string   `json:"beforeHash"`
		AfterHash    string   `json:"afterHash"`
	}{
		N: n, HolderID: rep.HolderID, RuleACEID: rep.RuleACEID,
		BeforeFlags: rep.BeforeFlags, AfterFlags: rep.AfterFlags,
		ChangedCount: len(changed), ChangedIDs: changed,
		BeforeHash: rep.BeforeHash, AfterHash: rep.AfterHash,
	}
	diffBytes, _ := json.Marshal(diffPayload)
	sum := sha256.Sum256(diffBytes)
	rep.DiffHash = hex.EncodeToString(sum[:])
	rep.OracleMatch = oracleOK
	rep.OracleMismatch = mismatches
	return rep, nil
}

// oracleMatchNode 比较生产 Decision 与 OracleResult 的位裁定/首决 ACE。
func oracleMatchNode(d *Decision, o *OracleResult) bool {
	for _, br := range d.Bits {
		ob := o.Bits[br.Bit]
		if ob == nil {
			return false
		}
		if br.Final != ob.Final {
			return false
		}
		prodACE := ""
		if br.FirstDecider != nil && br.FirstDecider.ACE != nil {
			prodACE = br.FirstDecider.ACE.ID
		}
		if prodACE != ob.FirstACEID {
			return false
		}
		prodSrc := ""
		if br.FirstDecider != nil && br.FirstDecider.Source != nil {
			prodSrc = br.FirstDecider.Source.ObjectID
		}
		if prodSrc != ob.FirstSourceObject {
			return false
		}
	}
	return true
}

func sha256Lines(lines []string) string {
	h := sha256.New()
	for _, l := range lines {
		h.Write([]byte(l))
		h.Write([]byte("\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// CanonicalDiffJSON 返回差异摘要的规范 JSON 字节（供写文件与 --check 复验）。
func (r *ScaleReport) CanonicalDiffJSON() ([]byte, error) {
	payload := struct {
		N              int       `json:"n"`
		Generator      string    `json:"generator"`
		HolderID       string    `json:"holderId"`
		RuleACEID      string    `json:"ruleAceId"`
		BeforeFlags    string    `json:"beforeFlags"`
		AfterFlags     string    `json:"afterFlags"`
		ChangeSeq      int64     `json:"changeSeq"`
		Recomputed     int       `json:"recomputed"`
		ChangedCount   int       `json:"changedCount"`
		ChangedIDs     []string  `json:"changedIds"`
		ChangedRange   [2]string `json:"changedRange"`
		BeforeHash     string    `json:"beforeHash"`
		AfterHash      string    `json:"afterHash"`
		DiffHash       string    `json:"diffHash"`
		OracleMatch    bool      `json:"oracleMatch"`
		OracleMismatch []string  `json:"oracleMismatch,omitempty"`
	}{
		N: r.N, Generator: r.Generator, HolderID: r.HolderID, RuleACEID: r.RuleACEID,
		BeforeFlags: r.BeforeFlags, AfterFlags: r.AfterFlags, ChangeSeq: r.ChangeSeq,
		Recomputed: r.Recomputed, ChangedCount: r.ChangedCount, ChangedIDs: r.ChangedIDs,
		ChangedRange: r.ChangedRange, BeforeHash: r.BeforeHash, AfterHash: r.AfterHash,
		DiffHash: r.DiffHash, OracleMatch: r.OracleMatch, OracleMismatch: r.OracleMismatch,
	}
	return json.MarshalIndent(payload, "", "  ")
}
