package arbiter

import (
	"sort"
	"strings"
)

// Claim 是验收中出现的一条声明（审核结论、令牌属性、ACL 状态、批次 attestation 等）。
type Claim struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`     // record-outcome | token-il | request-mask | deny-only | restricted-set | object-label | acl | batch-attest
	Subject  string `json:"subject"`  // 关联记录/对象/令牌
	Asserted string `json:"asserted"` // 声明的取值
	Note     string `json:"note,omitempty"`
}

// Discrepancy 是一条“误放”：审核记录声称的结果与裁定器按生效序号重算的结果不一致。
type Discrepancy struct {
	ID           string `json:"id"`
	RecordID     string `json:"recordId"`
	ObjectID     string `json:"objectId"`
	EffectiveSeq int64  `json:"effectiveSeq"`
	Recorded     string `json:"recorded"`    // ALLOW / DENY
	Adjudicated  string `json:"adjudicated"` // Allow / Deny / Unresolved
	Cause        string `json:"cause"`       // acl-deny | no-grant | restricted-mask | integrity | deny-only
	Detail       string `json:"detail"`
}

// CorrectionAction 是一个候选“声明纠正”动作及其可消除的误放集合（覆盖由试应用复验得到）。
type CorrectionAction struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Kind      string   `json:"kind"`
	Cost      int      `json:"cost"`      // 合成纠正成本（复核工作量权重，>=1）
	Covers    []string `json:"covers"`    // 该纠正经重算复验可消除的 Discrepancy ID
	RootCause bool     `json:"rootCause"` // 是否纠正底层声明（而非仅改写审核结论）
}

// Solution 是一组纠正动作构成的覆盖方案。
type Solution struct {
	Actions []string `json:"actions"`
	Cost    int      `json:"cost"`
	Size    int      `json:"size"`
	Covered []string `json:"covered"`
}

// EnumerationResult 是全部充分组合的枚举结果。
type EnumerationResult struct {
	Items            []string    `json:"items"`
	ActionCount      int         `json:"actionCount"`
	FeasibleCount    int         `json:"feasibleCount"`
	MinCost          int         `json:"minCost"`
	MinCostSolutions []*Solution `json:"minCostSolutions"` // 全部达到最小成本的方案（含推荐与同成本替代）
	InclusionMinimal []*Solution `json:"inclusionMinimal"` // 所有包含极小覆盖（删任一条即不再充分）
	Recommended      *Solution   `json:"recommended"`      // 最小成本中优先根因、其次条目少、再字典序
	AllFeasible      []*Solution `json:"allFeasible,omitempty"`
}

// EnumerateCovers 枚举所有足以覆盖全部 items 的纠正组合。
//
// 动作数在合成场景中很小（<=24），直接做 2^m 子集枚举，保证“全部组合”可复验；
// 每个方案计算覆盖并集、总成本；随后筛出最小成本解与包含极小解。
func EnumerateCovers(items []string, actions []CorrectionAction) *EnumerationResult {
	want := make(map[string]bool, len(items))
	for _, it := range items {
		want[it] = true
	}
	itemList := append([]string(nil), items...)
	sort.Strings(itemList)

	res := &EnumerationResult{Items: itemList, ActionCount: len(actions)}
	var feasible []*Solution

	m := len(actions)
	for mask := 0; mask < 1<<m; mask++ {
		cover := map[string]bool{}
		var ids []string
		cost := 0
		for i, a := range actions {
			if mask&(1<<i) != 0 {
				ids = append(ids, a.ID)
				cost += a.Cost
				for _, c := range a.Covers {
					cover[c] = true
				}
			}
		}
		if !coversAll(cover, want) {
			continue
		}
		sort.Strings(ids)
		cov := make([]string, 0, len(cover))
		for c := range cover {
			if want[c] {
				cov = append(cov, c)
			}
		}
		sort.Strings(cov)
		feasible = append(feasible, &Solution{Actions: ids, Cost: cost, Size: len(ids), Covered: cov})
	}

	res.FeasibleCount = len(feasible)
	res.AllFeasible = feasible

	if len(feasible) == 0 {
		return res
	}

	minCost := feasible[0].Cost
	for _, s := range feasible {
		if s.Cost < minCost {
			minCost = s.Cost
		}
	}
	res.MinCost = minCost
	for _, s := range feasible {
		if s.Cost == minCost {
			res.MinCostSolutions = append(res.MinCostSolutions, s)
		}
	}
	// 稳定排序：条目数升序、动作 ID 字典序。
	sortSolutions(res.MinCostSolutions)
	res.Recommended = chooseRecommended(res.MinCostSolutions, actions)

	// 包含极小覆盖：方案中任一动作被移除后不再覆盖全部。
	for _, s := range feasible {
		if isInclusionMinimal(s, actions, want) {
			res.InclusionMinimal = append(res.InclusionMinimal, s)
		}
	}
	sortSolutions(res.InclusionMinimal)
	return res
}

func coversAll(cover, want map[string]bool) bool {
	for it := range want {
		if !cover[it] {
			return false
		}
	}
	return true
}

func isInclusionMinimal(s *Solution, actions []CorrectionAction, want map[string]bool) bool {
	byID := map[string]CorrectionAction{}
	for _, a := range actions {
		byID[a.ID] = a
	}
	for _, removed := range s.Actions {
		cover := map[string]bool{}
		for _, id := range s.Actions {
			if id == removed {
				continue
			}
			for _, c := range byID[id].Covers {
				cover[c] = true
			}
		}
		if coversAll(cover, want) {
			return false // 移除该动作仍充分 → 不是包含极小
		}
	}
	return true
}

func sortSolutions(ss []*Solution) {
	sort.Slice(ss, func(i, j int) bool {
		if ss[i].Cost != ss[j].Cost {
			return ss[i].Cost < ss[j].Cost
		}
		if ss[i].Size != ss[j].Size {
			return ss[i].Size < ss[j].Size
		}
		return strings.Join(ss[i].Actions, ",") < strings.Join(ss[j].Actions, ",")
	})
}

// chooseRecommended 在同成本解中优先选择含根因纠正比例高、条目少、字典序小的方案。
func chooseRecommended(sols []*Solution, actions []CorrectionAction) *Solution {
	root := map[string]bool{}
	for _, a := range actions {
		if a.RootCause {
			root[a.ID] = true
		}
	}
	best := sols[0]
	bestScore := rootCount(best, root) // 越高越好
	for _, s := range sols[1:] {
		rc := rootCount(s, root)
		if rc > bestScore || (rc == bestScore && (s.Size < best.Size ||
			(s.Size == best.Size && strings.Join(s.Actions, ",") < strings.Join(best.Actions, ",")))) {
			best, bestScore = s, rc
		}
	}
	return best
}

func rootCount(s *Solution, root map[string]bool) int {
	n := 0
	for _, id := range s.Actions {
		if root[id] {
			n++
		}
	}
	return n
}

// SameCostAlternatives 返回除推荐方案外、与推荐同成本的全部替代方案。
func (r *EnumerationResult) SameCostAlternatives() []*Solution {
	if r.Recommended == nil {
		return nil
	}
	var out []*Solution
	recKey := strings.Join(r.Recommended.Actions, ",")
	for _, s := range r.MinCostSolutions {
		if strings.Join(s.Actions, ",") != recKey {
			out = append(out, s)
		}
	}
	return out
}
