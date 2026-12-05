package arbiter

import (
	"fmt"
	"sort"
)

// passMatcher 是一次掩码阶段的主体匹配器。
type passMatcher struct {
	allow    map[SID]bool // 可匹配 Allow 与 Deny
	denyOnly map[SID]bool // 仅可匹配 Deny
}

func (m passMatcher) matchAllow(t SID) bool { return m.allow[t] }
func (m passMatcher) matchDeny(t SID) bool {
	return m.allow[t] || m.denyOnly[t]
}

// evaluatePass 在有效序列上对请求掩码的每个位执行“按序首决”。
// 返回每个位的阶段结果与带匹配痕迹的序列副本。
func evaluatePass(seq []ScopedACE, req Request, m passMatcher, stage string) (map[Perm]*StageResult, []*TraceACE) {
	results := map[Perm]*StageResult{}
	traces := make([]*TraceACE, 0, len(seq))
	for _, sc := range seq {
		a := sc.ACE
		tr := &TraceACE{
			ACE: a,
			Source: SourceRef{
				ObjectID:  sc.Source.ID,
				ObjectGen: sc.Source.Gen,
				ACEID:     a.ID,
				Inherited: sc.Inherited,
				Depth:     sc.Depth,
			},
			Included:   true,
			MatchAllow: a.Type == ACEAllow && m.matchAllow(a.Trustee),
			MatchDeny:  a.Type == ACEDeny && m.matchDeny(a.Trustee),
		}
		for _, b := range req.Mask.Bits() {
			if a.Mask&b == 0 {
				continue
			}
			tr.CoveredBits = append(tr.CoveredBits, b)
			if _, decided := results[b]; decided {
				continue // 该位已有更早的决定条目
			}
			if a.Type == ACEAllow && tr.MatchAllow {
				results[b] = &StageResult{Verdict: VerdictAllow, Decider: &EntryTrace{
					Stage: stage, ACE: a, Source: &tr.Source, MatchKind: "allow",
				}}
				tr.DecidedBits = append(tr.DecidedBits, b)
			} else if a.Type == ACEDeny && tr.MatchDeny {
				results[b] = &StageResult{Verdict: VerdictDeny, Decider: &EntryTrace{
					Stage: stage, ACE: a, Source: &tr.Source, MatchKind: "deny",
				}}
				tr.DecidedBits = append(tr.DecidedBits, b)
			}
		}
		traces = append(traces, tr)
	}
	for _, b := range req.Mask.Bits() {
		if _, ok := results[b]; !ok {
			results[b] = &StageResult{Verdict: VerdictUnresolved}
		}
	}
	return results, traces
}

// Evaluate 在给定树状态上裁定请求。seq 为该状态对应的生效序号（仅用于记录）。
func Evaluate(req Request, tree *Tree, seq int64) (*Decision, error) {
	target, err := tree.Get(req.Target)
	if err != nil {
		return nil, err
	}
	if req.Mask == 0 {
		req.Mask = PermAll
	}
	seqACE, err := tree.EffectiveSequence(req.Target)
	if err != nil {
		return nil, err
	}

	normalMatcher := passMatcher{allow: req.Token.NormalAllowSet(), denyOnly: indexSID(req.Token.DenyOnly)}
	normal, normalTraces := evaluatePass(seqACE, req, normalMatcher, "normal")

	dual := len(req.Token.Restricted) > 0
	var restricted map[Perm]*StageResult
	var restrictedTraces []*TraceACE
	if dual {
		rm := passMatcher{allow: req.Token.RestrictedSet()}
		restricted, restrictedTraces = evaluatePass(seqACE, req, rm, "restricted")
	}

	// 序列痕迹以常规阶段为主表；存在受限遍时把受限匹配/首决痕迹合并到同一批 ACE。
	traces := normalTraces
	if dual {
		for i, tr := range traces {
			if i < len(restrictedTraces) {
				rt := restrictedTraces[i]
				tr.RMatchAllow = rt.MatchAllow
				tr.RMatchDeny = rt.MatchDeny
				tr.RDecided = append(tr.RDecided, rt.DecidedBits...)
			}
		}
	}

	dec := &Decision{
		RequestID:     req.ID,
		Target:        req.Target,
		Seq:           seq,
		TargetGen:     target.Gen,
		RequestedMask: req.Mask,
		DualPass:      dual,
		Sequence:      traces,
	}

	for _, b := range req.Mask.Bits() {
		br := &BitResult{Bit: b, BitName: PermName(b), Normal: normal[b]}
		if dual {
			br.Restricted = restricted[b]
		}
		// 有序 ACE 求值的“首个决定条目”：常规阶段优先（它先求值），
		// 常规阶段无决定时取受限阶段首决。
		if normal[b].Decider != nil {
			br.FirstDecider = normal[b].Decider
		} else if dual && restricted[b].Decider != nil {
			br.FirstDecider = restricted[b].Decider
		}

		// ---- 掩码阶段合并：两遍都显式 Allow 才 Allow；任一 Deny 即 Deny；否则 Unresolved。
		final := VerdictUnresolved
		var deciding *EntryTrace
		nv := normal[b].Verdict
		rv := VerdictUnresolved
		if dual {
			rv = restricted[b].Verdict
		}
		switch {
		case nv == VerdictDeny:
			final = VerdictDeny
			deciding = normal[b].Decider
		case dual && rv == VerdictDeny:
			final = VerdictDeny
			deciding = restricted[b].Decider
		case nv == VerdictAllow && (!dual || rv == VerdictAllow):
			final = VerdictAllow
			deciding = normal[b].Decider // 以常规阶段首决条目为主决定条目
			if dual && restricted[b].Decider != nil {
				br.Reasons = append(br.Reasons, fmt.Sprintf("restricted pass also allowed by %s", restricted[b].Decider.ACE.ID))
			}
		case nv == VerdictAllow && dual && rv != VerdictAllow:
			final = VerdictUnresolved
			br.Reasons = append(br.Reasons, "常规集允许但受限 SID 集未授予该位（双重检查交集为空）")
		default:
			final = VerdictUnresolved
			br.Reasons = append(br.Reasons, "无匹配 ACE 作出决定（默认拒绝）")
		}
		if nv == VerdictAllow {
			dec.NormalGrantMask |= b
		}
		if dual && rv == VerdictAllow {
			dec.RestrictedGrant |= b
		}

		// ---- 完整性门槛（在掩码之后）：写类位且令牌 IL < 对象标签 IL（NoWriteUp）→ 拒绝。
		if IsWriteBit(b) {
			id := &IntegrityDecision{
				Checked:   true,
				TokenIL:   req.Token.Integrity,
				ObjectIL:  target.Label,
				NoWriteUp: target.NoWriteUp,
				Bit:       b,
				Source:    &SourceRef{ObjectID: target.ID, ObjectGen: target.Gen, ACEID: "", Inherited: false, Depth: 0},
			}
			if target.NoWriteUp && req.Token.Integrity < target.Label {
				id.Passed = false
				id.Reason = fmt.Sprintf("NoWriteUp: token IL %s < object label %s，写位 %s 被完整性门槛拒绝",
					req.Token.Integrity, target.Label, PermName(b))
				br.Integrity = id
				br.IntegrityHit = true
				final = VerdictDeny
				// 完整性门槛成为最终裁定的决定来源（ACE 首决仍保留在 Normal/Restricted 阶段链中）。
				deciding = &EntryTrace{
					Stage:     "integrity",
					Source:    id.Source,
					MatchKind: "il-gate",
				}
				br.Reasons = append(br.Reasons, id.Reason)
			} else {
				id.Passed = true
				id.Reason = "完整性门槛通过"
				br.Integrity = id
			}
		}

		br.Final = final
		br.Deciding = deciding
		if final == VerdictAllow {
			dec.AllowedMask |= b
		}
		dec.Bits = append(dec.Bits, br)
	}

	dec.FullAllow = dec.AllowedMask == req.Mask
	return dec, nil
}

func indexSID(ss []SID) map[SID]bool {
	m := make(map[SID]bool, len(ss))
	for _, s := range ss {
		m[s] = true
	}
	return m
}

// DecisionFingerprint 返回裁定的稳定指纹（用于差异比对与复验哈希）。
func DecisionFingerprint(d *Decision) string {
	brs := make([]string, 0, len(d.Bits))
	for _, br := range d.Bits {
		dec := "-"
		if br.Deciding != nil {
			if br.Deciding.ACE != nil {
				dec = br.Deciding.ACE.ID + "@" + br.Deciding.Stage
			} else if br.IntegrityHit {
				dec = "IL:" + br.Integrity.ObjectIL.String()
			}
		}
		first := "-"
		if br.FirstDecider != nil && br.FirstDecider.ACE != nil {
			first = br.FirstDecider.ACE.ID + "@" + br.FirstDecider.Stage
		}
		brs = append(brs, fmt.Sprintf("%s:%s:first=%s:final=%s", br.BitName, br.Final, first, dec))
	}
	sort.Strings(brs)
	return fmt.Sprintf("target=%s gen=%d allowed=0x%x|%s", d.Target, d.TargetGen, uint32(d.AllowedMask), joinPipe(brs))
}

func joinPipe(ss []string) string {
	out := ""
	for i, s := range ss {
		if i > 0 {
			out += ";"
		}
		out += s
	}
	return out
}
