package arbiter

import "sort"

// OracleBit 是独立参考实现对单个权限位的裁定。
type OracleBit struct {
	Final             Verdict
	FirstACEID        string
	FirstSourceObject string
	FirstDepth        int
	NormalVerdict     Verdict
	RestrictedVerdict Verdict
	IntegrityDenied   bool
}

// OracleResult 是 OracleEvaluate 的结果。
type OracleResult struct {
	Bits    map[Perm]*OracleBit
	Allowed Perm
}

// oracleEntry 是参考序列中的一条条目。
type oracleEntry struct {
	ace   *ACE
	srcID string
	depth int
	order int
}

// oracleKindMatch 用独立写法判定继承层级与节点种类。
func oracleKindMatch(a *ACE, k Kind) bool {
	if k == KindLeaf {
		return a.Flags&FlagOI != 0
	}
	return a.Flags&FlagCI != 0
}

// oracleChain 返回 target 到根的对象链（target 在前）。
func oracleChain(t *Tree, targetID string) []*Object {
	var chain []*Object
	cur := t.Objects[targetID]
	for cur != nil {
		chain = append(chain, cur)
		if cur.Parent == "" {
			break
		}
		cur = t.Objects[cur.Parent]
	}
	return chain
}

// oraclePropagates 以“从源对象沿链向下逐跳模拟”的独立方式判定 ACE 是否到达目标。
// chain[0]=目标，chain[d]=ACE 源；返回是否应进入目标的有效序列。
func oraclePropagates(a *ACE, chain []*Object, d int) bool {
	if d == 0 {
		return a.Flags&FlagIO == 0
	}
	if a.Flags&FlagOI == 0 && a.Flags&FlagCI == 0 {
		return false
	}
	if a.Flags&FlagNP != 0 && d != 1 {
		return false
	}
	// 从源的直接子级 chain[d-1] 一路检查到目标 chain[0]。
	for hop := d - 1; hop >= 0; hop-- {
		if !oracleKindMatch(a, chain[hop].Kind) {
			return false
		}
		if chain[hop].Protected && hop != d {
			// 传播途经受保护节点：继承链在此截断（源自身在 d 位置，不受此限）。
			return false
		}
	}
	return true
}

// oracleSequenceWalk 是快速参考序列构造：沿祖先链逐源收集（与生产 EffectiveSequence
// 代码结构不同：这里用逐跳下传模拟 + 显式保护途经检查）。
func oracleSequenceWalk(t *Tree, targetID string) []oracleEntry {
	chain := oracleChain(t, targetID)
	var entries []oracleEntry
	for d, obj := range chain {
		for i, a := range obj.ACL {
			if a == nil {
				continue
			}
			if !oraclePropagates(a, chain, d) {
				continue
			}
			entries = append(entries, oracleEntry{ace: a, srcID: obj.ID, depth: d, order: i})
		}
		if obj.Protected {
			break
		}
	}
	return entries
}

// childrenIndex 构造父→子索引。
func childrenIndex(t *Tree) map[string][]*Object {
	idx := map[string][]*Object{}
	for _, id := range t.Order {
		o := t.Objects[id]
		if o.Parent != "" {
			idx[o.Parent] = append(idx[o.Parent], o)
		}
	}
	return idx
}

// oracleSequenceBFS 是第二个独立实现：从每条 ACE 源对象向下 BFS 传播，
// 与上行链构造完全不同的可达性算法（仅在小树穷举与交叉实现测试中使用）。
func oracleSequenceBFS(t *Tree, targetID string) []oracleEntry {
	kids := childrenIndex(t)
	target := t.Objects[targetID]
	var entries []oracleEntry
	for i, a := range target.ACL {
		if a == nil || a.Flags&FlagIO != 0 {
			continue
		}
		entries = append(entries, oracleEntry{ace: a, srcID: targetID, depth: 0, order: i})
	}
	type bfsNode struct {
		id    string
		depth int
	}
	for _, srcID := range t.Order {
		src := t.Objects[srcID]
		for ai, a := range src.ACL {
			if a == nil || (a.Flags&FlagOI == 0 && a.Flags&FlagCI == 0) {
				continue
			}
			queue := []bfsNode{{id: srcID, depth: 0}}
			seen := map[string]bool{srcID: true}
			for len(queue) > 0 {
				cur := queue[0]
				queue = queue[1:]
				for _, child := range kids[cur.id] {
					if !oracleKindMatch(a, child.Kind) || child.Protected {
						continue
					}
					d := cur.depth + 1
					if a.Flags&FlagNP != 0 && d != 1 {
						continue
					}
					if child.ID == targetID {
						entries = append(entries, oracleEntry{ace: a, srcID: srcID, depth: d, order: ai})
					}
					if !seen[child.ID] {
						seen[child.ID] = true
						queue = append(queue, bfsNode{id: child.ID, depth: d})
					}
				}
			}
		}
	}
	var self, inherited []oracleEntry
	for _, e := range entries {
		if e.depth == 0 && e.srcID == targetID {
			self = append(self, e)
		} else {
			inherited = append(inherited, e)
		}
	}
	sort.SliceStable(inherited, func(i, j int) bool {
		if inherited[i].depth != inherited[j].depth {
			return inherited[i].depth < inherited[j].depth
		}
		if inherited[i].order != inherited[j].order {
			return inherited[i].order < inherited[j].order
		}
		return inherited[i].srcID < inherited[j].srcID
	})
	return append(self, inherited...)
}

func oracleAllowSet(tok Token) map[SID]bool {
	m := map[SID]bool{}
	if tok.User != "" {
		m[tok.User] = true
	}
	for _, g := range tok.Groups {
		m[g] = true
	}
	return m
}

func oracleDenySet(tok Token) map[SID]bool {
	m := oracleAllowSet(tok)
	for _, g := range tok.DenyOnly {
		m[g] = true
	}
	return m
}

// oraclePass 是单遍掩码的朴素首决。
func oraclePass(es []oracleEntry, req Request, restricted bool) map[Perm]*StageResult {
	out := map[Perm]*StageResult{}
	allow := oracleAllowSet(req.Token)
	deny := oracleDenySet(req.Token)
	if restricted {
		allow = map[SID]bool{}
		for _, s := range req.Token.Restricted {
			allow[s] = true
		}
		deny = allow
	}
	for _, b := range req.Mask.Bits() {
		var res *StageResult
		for _, e := range es {
			a := e.ace
			if a.Mask&b == 0 {
				continue
			}
			if a.Type == ACEAllow && allow[a.Trustee] {
				res = &StageResult{Verdict: VerdictAllow, Decider: &EntryTrace{
					Stage: "oracle", ACE: a,
					Source:    &SourceRef{ObjectID: e.srcID, Depth: e.depth, Inherited: e.depth > 0},
					MatchKind: "allow",
				}}
				break
			}
			if a.Type == ACEDeny && deny[a.Trustee] {
				res = &StageResult{Verdict: VerdictDeny, Decider: &EntryTrace{
					Stage: "oracle", ACE: a,
					Source:    &SourceRef{ObjectID: e.srcID, Depth: e.depth, Inherited: e.depth > 0},
					MatchKind: "deny",
				}}
				break
			}
		}
		if res == nil {
			res = &StageResult{Verdict: VerdictUnresolved}
		}
		out[b] = res
	}
	return out
}

// oracleEvaluateWith 使用指定序列构造器执行参考裁定。
func oracleEvaluateWith(req Request, t *Tree, seqFn func(*Tree, string) []oracleEntry) *OracleResult {
	if req.Mask == 0 {
		req.Mask = PermAll
	}
	es := seqFn(t, req.Target)
	normal := oraclePass(es, req, false)
	dual := len(req.Token.Restricted) > 0
	var restricted map[Perm]*StageResult
	if dual {
		restricted = oraclePass(es, req, true)
	}
	target := t.Objects[req.Target]
	res := &OracleResult{Bits: map[Perm]*OracleBit{}}
	for _, b := range req.Mask.Bits() {
		ob := &OracleBit{NormalVerdict: normal[b].Verdict}
		nv, rv := normal[b].Verdict, VerdictUnresolved
		if dual {
			rv = restricted[b].Verdict
			ob.RestrictedVerdict = rv
		}
		final := VerdictUnresolved
		var first *EntryTrace
		if normal[b].Decider != nil {
			first = normal[b].Decider
		} else if dual && restricted[b].Decider != nil {
			first = restricted[b].Decider
		}
		if first != nil && first.ACE != nil {
			ob.FirstACEID = first.ACE.ID
			ob.FirstSourceObject = first.Source.ObjectID
			ob.FirstDepth = first.Source.Depth
		}
		switch {
		case nv == VerdictDeny:
			final = VerdictDeny
		case dual && rv == VerdictDeny:
			final = VerdictDeny
		case nv == VerdictAllow && (!dual || rv == VerdictAllow):
			final = VerdictAllow
		default:
			final = VerdictUnresolved
		}
		if IsWriteBit(b) && target.NoWriteUp && req.Token.Integrity < target.Label {
			ob.IntegrityDenied = true
			final = VerdictDeny
		}
		ob.Final = final
		if final == VerdictAllow {
			res.Allowed |= b
		}
		res.Bits[b] = ob
	}
	return res
}

// OracleEvaluate 是与 Evaluate 同规范、独立实现的参考裁定器（快速上行序列）。
func OracleEvaluate(req Request, t *Tree) *OracleResult {
	return oracleEvaluateWith(req, t, oracleSequenceWalk)
}

// OracleEvaluateBFS 是使用向下 BFS 序列的第二独立参考裁定器。
func OracleEvaluateBFS(req Request, t *Tree) *OracleResult {
	return oracleEvaluateWith(req, t, oracleSequenceBFS)
}
