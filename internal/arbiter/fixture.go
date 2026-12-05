package arbiter

import (
	"encoding/json"
	"fmt"
	"os"
)

// CompactFixture 是 task/restricted-acl-reparent.json 的紧凑元组格式。
//
//	objects: [id, 世代编号]
//	acl:     [对象ID, "Allow"|"Deny", 受托SID, 权限掩码, "inherit"|"explicit"]
//	token:   {groups, denyOnly, restricted, integrity}
//	events:  ["reparent", 对象ID, 新父ID, 生效序号]
type CompactFixture struct {
	Objects [][]json.RawMessage `json:"objects"`
	ACL     [][]json.RawMessage `json:"acl"`
	Token   struct {
		Groups     []string `json:"groups"`
		DenyOnly   []string `json:"denyOnly"`
		Restricted []string `json:"restricted"`
		Integrity  string   `json:"integrity"`
	} `json:"token"`
	Events [][]json.RawMessage `json:"events"`
}

// LoadCompactFixtureFile 读取并解析紧凑夹具文件。
func LoadCompactFixtureFile(path string) (*CompactFixture, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f CompactFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &f, nil
}

func statFile(p string) (os.FileInfo, error) { return os.Stat(p) }

func rawString(r json.RawMessage) (string, error) {
	var s string
	if err := json.Unmarshal(r, &s); err == nil {
		return s, nil
	}
	var n float64
	if err := json.Unmarshal(r, &n); err != nil {
		return "", err
	}
	return fmt.Sprintf("%v", n), nil
}

func rawInt(r json.RawMessage) (int, error) {
	var n int
	if err := json.Unmarshal(r, &n); err == nil {
		return n, nil
	}
	var f float64
	if err := json.Unmarshal(r, &f); err != nil {
		return 0, err
	}
	return int(f), nil
}

// BuildCase 把紧凑夹具转换为可裁定的 Case。
//
// 约定（合成夹具的符号词汇）：令牌用户 SID 固定为 "U"（ACL 中 child 的 Allow 主体）；
// token.groups 与 token.denyOnly 的交集按“deny-only 属性”处理——交集中的组只进入
// 拒绝匹配集，不进入常规允许集。ACL 第 5 字段 "inherit" 映射 OI|CI（可继承层级），
// "explicit" 映射无继承标志（仅作用于该对象自身）。
func (f *CompactFixture) BuildCase(name string) (*Case, error) {
	c := &Case{Name: name, Base: NewTree(name + "-base")}

	for i, row := range f.Objects {
		if len(row) < 2 {
			return nil, fmt.Errorf("objects[%d] 需要 [id, generation]", i)
		}
		id, err := rawString(row[0])
		if err != nil {
			return nil, err
		}
		ord, err := rawInt(row[1])
		if err != nil {
			return nil, err
		}
		o := &Object{
			ID: id, Ord: ord, Gen: 1, Kind: KindContainer,
			Label: ILMedium, NoWriteUp: true, ACL: []*ACE{},
		}
		if err := c.Base.AddObject(o); err != nil {
			return nil, err
		}
	}

	// 令牌：groups \ denyOnly 为普通组；denyOnly 全部为仅拒绝组。
	denySet := map[string]bool{}
	for _, g := range f.Token.DenyOnly {
		denySet[g] = true
	}
	tok := Token{
		User:       SIDUser,
		Restricted: make([]SID, 0, len(f.Token.Restricted)),
	}
	for _, g := range f.Token.Groups {
		if denySet[g] {
			tok.DenyOnly = append(tok.DenyOnly, SID(g))
		} else {
			tok.Groups = append(tok.Groups, SID(g))
		}
	}
	for _, g := range f.Token.DenyOnly {
		if !containsSID(tok.DenyOnly, SID(g)) {
			tok.DenyOnly = append(tok.DenyOnly, SID(g))
		}
	}
	for _, r := range f.Token.Restricted {
		tok.Restricted = append(tok.Restricted, SID(r))
	}
	if il, ok := ParseIL(f.Token.Integrity); ok {
		tok.Integrity = il
	} else {
		tok.Integrity = ILLow
	}

	for i, row := range f.ACL {
		if len(row) < 5 {
			return nil, fmt.Errorf("acl[%d] 需要 5 个字段", i)
		}
		objID, _ := rawString(row[0])
		typeStr, _ := rawString(row[1])
		trustee, _ := rawString(row[2])
		maskN, err := rawInt(row[3])
		if err != nil {
			return nil, err
		}
		inh, _ := rawString(row[4])
		typ, ok := ParseACEType(typeStr)
		if !ok {
			return nil, fmt.Errorf("acl[%d] 未知类型 %q", i, typeStr)
		}
		var flags ACEFlag
		switch inh {
		case "inherit":
			flags = FlagOI | FlagCI
		case "explicit":
			flags = 0
		default:
			return nil, fmt.Errorf("acl[%d] 未知继承描述 %q", i, inh)
		}
		o, err := c.Base.Get(objID)
		if err != nil {
			return nil, err
		}
		o.ACL = append(o.ACL, &ACE{
			ID:      fmt.Sprintf("fx-acl-%d", i),
			Type:    typ,
			Trustee: SID(trustee),
			Mask:    Perm(maskN),
			Flags:   flags,
			Order:   len(o.ACL),
		})
	}

	for i, row := range f.Events {
		if len(row) < 4 {
			return nil, fmt.Errorf("events[%d] 需要 [op, object, target, seq]", i)
		}
		op, _ := rawString(row[0])
		objID, _ := rawString(row[1])
		target, _ := rawString(row[2])
		seq, err := rawInt(row[3])
		if err != nil {
			return nil, err
		}
		switch op {
		case "reparent", "remount":
			c.Events = append(c.Events, &Event{
				Seq: int64(seq), Arrival: int64(seq), Txn: fmt.Sprintf("FX-TXN-%d", i),
				Kind: EvRemount, ObjectID: objID, NewParent: target,
				Note: "紧凑夹具：原子重挂",
			})
		default:
			return nil, fmt.Errorf("events[%d] 未知操作 %q", i, op)
		}
	}

	// 附带一个由夹具令牌派生的标准请求（读+写掩码 0x3，覆盖 ACL 中出现的位）。
	c.Records = []*AuditRecord{{
		ID: "FX-REQUEST", ObjectID: "child", EffectiveSeq: fixturePostSeq(f),
		Request: Request{
			ID: "FX-REQ", Target: "child", Token: tok, Mask: PermRead | PermWrite,
			Note: "由 restricted-acl-reparent.json 派生的合成请求（Read|Write）",
		},
		Recorded: "ALLOW",
		Note:     "夹具自带场景的裁定请求",
	}}
	return c, nil
}

// fixturePostSeq 返回最后一个事件的生效序号（无事件时为 0）。
func fixturePostSeq(f *CompactFixture) int64 {
	seq := int64(0)
	for _, row := range f.Events {
		if len(row) >= 4 {
			if n, err := rawInt(row[3]); err == nil && int64(n) > seq {
				seq = int64(n)
			}
		}
	}
	return seq
}

// FixtureAdjudication 同时给出重挂前（Base 原状）与重挂后（按事件序号折叠）的裁定。
func FixtureAdjudication(c *Case) (before, after *Decision, err error) {
	before, err = Evaluate(c.Records[0].Request, c.Base, 0)
	if err != nil {
		return nil, nil, err
	}
	after, err = c.AdjudicateRecord(c.Records[0])
	if err != nil {
		return before, nil, err
	}
	return before, after, nil
}
