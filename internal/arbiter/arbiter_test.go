package arbiter_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.invalid/annot-47753/internal/arbiter"
)

// TestVerifySuite 运行与 `arbiter verify` 相同的完整独立穷举验证。
func TestVerifySuite(t *testing.T) {
	rep := arbiter.RunVerification("")
	for _, c := range rep.Checks {
		t.Logf("CHECK %-38s cases=%-6d passed=%-6d ok=%v", c.Name, c.Cases, c.Passed, c.OK)
		for _, f := range c.Failures {
			t.Logf("  FAIL: %s", f)
		}
	}
	if !rep.OK {
		t.Fatalf("验证套件存在失败项（总用例 %d）", rep.TotalCases)
	}
	if rep.TotalCases < 1000 {
		t.Fatalf("穷举用例数过少: %d", rep.TotalCases)
	}
}

// TestEnumerateCoversTieAndAlternatives 用最小手工实例验证枚举器：
// {D1,D2}；A 覆盖 D1 成本 1，B 覆盖 D2 成本 1，C 同时覆盖两者成本 2。
// 最小成本=2 且有两个同成本解 {A,B} 与 {C}；推荐按条目少选 {C}，替代为 {A,B}。
func TestEnumerateCoversTieAndAlternatives(t *testing.T) {
	items := []string{"D1", "D2"}
	actions := []arbiter.CorrectionAction{
		{ID: "A", Cost: 1, Covers: []string{"D1"}},
		{ID: "B", Cost: 1, Covers: []string{"D2"}},
		{ID: "C", Cost: 2, Covers: []string{"D1", "D2"}},
	}
	res := arbiter.EnumerateCovers(items, actions)
	if res.MinCost != 2 {
		t.Fatalf("MinCost=%d want 2", res.MinCost)
	}
	if len(res.MinCostSolutions) != 2 {
		t.Fatalf("MinCostSolutions=%d want 2: %+v", len(res.MinCostSolutions), res.MinCostSolutions)
	}
	if got := strings.Join(res.Recommended.Actions, ","); got != "C" {
		t.Fatalf("Recommended=%s want C（同成本下条目最少）", got)
	}
	alts := res.SameCostAlternatives()
	if len(alts) != 1 || strings.Join(alts[0].Actions, ",") != "A,B" {
		t.Fatalf("alternatives=%+v want [A,B]", alts)
	}
	// 包含极小覆盖应包含 {A,B} 与 {C}，且不含冗余超集。
	if len(res.InclusionMinimal) != 2 {
		t.Fatalf("InclusionMinimal=%d want 2", len(res.InclusionMinimal))
	}
	// 无解场景。
	none := arbiter.EnumerateCovers([]string{"X"}, []arbiter.CorrectionAction{{ID: "A", Cost: 1, Covers: []string{"D1"}}})
	if none.FeasibleCount != 0 || none.Recommended != nil {
		t.Fatalf("应无可行解，实际 %+v", none)
	}
}

// TestCanonicalIncidentEnumeration 直接核对事故运行的关键枚举结论。
func TestCanonicalIncidentEnumeration(t *testing.T) {
	rep, err := arbiter.RunIncident()
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Discrepancies) != 4 {
		t.Fatalf("discrepancies=%d want 4", len(rep.Discrepancies))
	}
	causes := map[string]bool{}
	for _, d := range rep.Discrepancies {
		causes[d.Cause] = true
	}
	for _, want := range []string{"integrity", "no-grant", "deny-only", "restricted-mask"} {
		if !causes[want] {
			t.Errorf("缺少误放主因 %s；got %v", want, causes)
		}
	}
	en := rep.Enumeration
	if en.MinCost != 4 || len(en.MinCostSolutions) != 9 {
		t.Fatalf("枚举结论异常 minCost=%d minSols=%d", en.MinCost, len(en.MinCostSolutions))
	}
	if strings.Join(en.Recommended.Actions, ",") != "K_IL,K_LOG3,K_MASK2,K_RS4" {
		t.Fatalf("推荐集=%v", en.Recommended.Actions)
	}
	if len(en.SameCostAlternatives()) != 8 {
		t.Fatalf("同成本替代数=%d want 8", len(en.SameCostAlternatives()))
	}
	if !rep.PostCheck.AllResolved {
		t.Fatalf("推荐集回验未全消除: remaining=%v", rep.PostCheck.Remaining)
	}
	// 台账只追加：4 封存 + 4 追加；AUDIT-001/002 实质差异，003/004 再确认。
	if len(rep.Ledger.Sealed) != 4 || len(rep.Ledger.Deltas) != 4 {
		t.Fatalf("ledger sealed=%d deltas=%d", len(rep.Ledger.Sealed), len(rep.Ledger.Deltas))
	}
	changed, reconf := 0, 0
	for _, d := range rep.Ledger.Deltas {
		if d.Reconfirmed {
			reconf++
		} else if d.ChangedCount() > 0 {
			changed++
		}
	}
	if changed != 2 || reconf != 2 {
		t.Fatalf("delta changed=%d reconfirmed=%d want 2/2", changed, reconf)
	}
	// 封存记录不可变：Sealed 快照中的首决引用仍指向首次封存时的旧 ACE。
	s1 := rep.Ledger.FindSealed("AUDIT-001")
	var writeSnap *arbiter.BitSnapshot
	for i := range s1.Bits {
		if s1.Bits[i].Bit == arbiter.PermWrite {
			writeSnap = &s1.Bits[i]
		}
	}
	if writeSnap == nil || writeSnap.FirstDecider == nil || writeSnap.FirstDecider.ACEID != "ace-p-deny-write-g" {
		t.Fatalf("封存的 AUDIT-001 Write 首决应保持旧父拒绝 ace-p-deny-write-g: %+v", writeSnap)
	}
}

// TestScale100kExactDiff 验证十万节点实验的实际重算对象与精确差异集合、哈希确定性、Oracle 一致。
func TestScale100kExactDiff(t *testing.T) {
	rep, err := arbiter.RunScale(100000)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OracleMatch {
		t.Fatalf("Oracle 对照不一致: %v", rep.OracleMismatch[:min10(len(rep.OracleMismatch))])
	}
	if rep.Recomputed != 100000 {
		t.Fatalf("recomputed=%d want 100000", rep.Recomputed)
	}
	if rep.ChangedCount != 10000 {
		t.Fatalf("changed=%d want 10000", rep.ChangedCount)
	}
	wantFirst := arbiter.ScaleNodeID(11111)
	wantLast := arbiter.ScaleNodeID(21110)
	if rep.ChangedRange[0] != wantFirst || rep.ChangedRange[1] != wantLast {
		t.Fatalf("changed range=%v want [%s,%s]", rep.ChangedRange, wantFirst, wantLast)
	}
	if len(rep.ChangedIDs) != 10000 || rep.ChangedIDs[0] != wantFirst || rep.ChangedIDs[9999] != wantLast {
		t.Fatalf("ChangedIDs 边界异常 len=%d first=%s last=%s", len(rep.ChangedIDs), rep.ChangedIDs[0], rep.ChangedIDs[len(rep.ChangedIDs)-1])
	}
	// 每个变化行：before Read=Allow 且首决为规模规则；after=Unresolved 且无首决。
	changedRows := 0
	for _, row := range rep.Rows {
		if !row.Changed {
			continue
		}
		changedRows++
		if row.BeforeFinal != "Allow" || row.BeforeDecider != arbiter.ScaleRuleACEID {
			t.Fatalf("行 %s 基线异常: final=%s dec=%s", row.ID, row.BeforeFinal, row.BeforeDecider)
		}
		if row.AfterFinal != "Unresolved" || row.AfterDecider != "" {
			t.Fatalf("行 %s 变更后异常: final=%s dec=%s", row.ID, row.AfterFinal, row.AfterDecider)
		}
	}
	if changedRows != 10000 {
		t.Fatalf("变化行数=%d", changedRows)
	}
	// 未变化的容器后代（如 node-001111，rel3 容器）仍由 CI 继承该规则。
	var row1111 *arbiter.ScaleRow
	for i := range rep.Rows {
		if rep.Rows[i].ID == "node-001111" {
			row1111 = &rep.Rows[i]
		}
	}
	if row1111 == nil || row1111.Changed || row1111.AfterFinal != "Allow" {
		t.Fatalf("容器后代 node-001111 应保持 Allow: %+v", row1111)
	}
	// 确定性：再跑一次，三个哈希必须完全一致（可复验）。
	rep2, err := arbiter.RunScale(100000)
	if err != nil {
		t.Fatal(err)
	}
	if rep2.BeforeHash != rep.BeforeHash || rep2.AfterHash != rep.AfterHash || rep2.DiffHash != rep.DiffHash {
		t.Fatalf("规模结果不确定:\n1: %s %s %s\n2: %s %s %s",
			rep.BeforeHash, rep.AfterHash, rep.DiffHash, rep2.BeforeHash, rep2.AfterHash, rep2.DiffHash)
	}
	// 差异摘要 JSON 可序列化且含完整清单。
	b, err := rep.CanonicalDiffJSON()
	if err != nil {
		t.Fatal(err)
	}
	var probe struct {
		ChangedIDs []string `json:"changedIds"`
		DiffHash   string   `json:"diffHash"`
	}
	if err := json.Unmarshal(b, &probe); err != nil {
		t.Fatal(err)
	}
	if len(probe.ChangedIDs) != 10000 || probe.DiffHash != rep.DiffHash {
		t.Fatalf("diff JSON 内容异常")
	}
}

func min10(n int) int {
	if n < 10 {
		return n
	}
	return 10
}

// TestOracleImplementationsAgree 让两套独立 Oracle 序列构造（上行链 vs 向下 BFS）
// 在小树、canonical 快照与小规模规模树上对同一请求给出一致结论。
func TestOracleImplementationsAgree(t *testing.T) {
	// 小树：deny-only 与父子树若干请求。
	trees := map[string]*arbiter.Tree{}
	dt := arbiter.NewTree("o-do")
	_ = dt.MustAdd(&arbiter.Object{ID: "O", Gen: 1, Kind: arbiter.KindContainer, Label: arbiter.ILMedium, NoWriteUp: true,
		ACL: []*arbiter.ACE{
			{ID: "a", Type: arbiter.ACEAllow, Trustee: "X", Mask: arbiter.PermWrite, Flags: 0},
			{ID: "d", Type: arbiter.ACEDeny, Trustee: "X", Mask: arbiter.PermWrite, Flags: 0},
		}})
	trees["do"] = dt
	// 规模小树（n=300）的 after 状态。
	st := arbiter.BuildScaleTree(300)
	after := st.Clone()
	if err := arbiter.ApplyEvent(after, arbiter.ScaleRuleChangeEvent()); err != nil {
		t.Fatal(err)
	}
	trees["scale-after"] = after

	reqs := []arbiter.Request{
		{ID: "r1", Target: "O", Mask: arbiter.PermWrite, Token: arbiter.Token{User: "U", DenyOnly: []arbiter.SID{"X"}, Integrity: arbiter.ILMedium}},
		{ID: "r2", Target: "O", Mask: arbiter.PermWrite, Token: arbiter.Token{User: "U", Groups: []arbiter.SID{"X"}, Integrity: arbiter.ILLow}},
		{ID: "rs", Target: "node-000011", Mask: arbiter.PermRead, Token: arbiter.Token{User: "U", Groups: []arbiter.SID{arbiter.ScaleReaderSID}, Integrity: arbiter.ILMedium}},
		{ID: "rs-leaf", Target: "node-000111", Mask: arbiter.PermRead, Token: arbiter.Token{User: "U", Groups: []arbiter.SID{arbiter.ScaleReaderSID}, Integrity: arbiter.ILMedium}},
	}
	for name, tr := range trees {
		for _, req := range reqs {
			if _, err := tr.Get(req.Target); err != nil {
				continue
			}
			a := arbiter.OracleEvaluate(req, tr)
			b := arbiter.OracleEvaluateBFS(req, tr)
			for bit, ob := range a.Bits {
				pb := b.Bits[bit]
				if pb == nil || ob.Final != pb.Final || ob.FirstACEID != pb.FirstACEID || ob.FirstSourceObject != pb.FirstSourceObject {
					t.Fatalf("Oracle 实现不一致 tree=%s req=%s bit=%s: walk=%+v bfs=%+v", name, req.ID, arbiter.PermName(bit), ob, pb)
				}
			}
		}
	}
}

// TestTaskCompactFixture 显式核对任务自带 JSON 夹具的加载与裁定。
func TestTaskCompactFixture(t *testing.T) {
	paths := []string{
		filepath.Join("..", "..", "task", "restricted-acl-reparent.json"),
		filepath.Join("task", "restricted-acl-reparent.json"),
	}
	var path string
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			path = p
			break
		}
	}
	if path == "" {
		t.Skip("task/restricted-acl-reparent.json 不可达")
	}
	f, err := arbiter.LoadCompactFixtureFile(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := f.BuildCase("task-fixture-test")
	if err != nil {
		t.Fatal(err)
	}
	before, after, err := arbiter.FixtureAdjudication(c)
	if err != nil {
		t.Fatal(err)
	}
	if after.Bit(arbiter.PermWrite).Final != arbiter.VerdictDeny || !after.Bit(arbiter.PermWrite).IntegrityHit {
		t.Fatalf("夹具 Write 应被 Low IL 拒绝: %+v", after.Bit(arbiter.PermWrite))
	}
	if after.Bit(arbiter.PermRead).Final != arbiter.VerdictUnresolved {
		t.Fatalf("夹具 Read 应因受限集交集 Unresolved: %s", after.Bit(arbiter.PermRead).Final)
	}
	if got := after.Bit(arbiter.PermWrite).FirstDecider.ACE.ID; got != "fx-acl-1" {
		t.Fatalf("Write 首决应为 child 显式 Allow fx-acl-1，got %s", got)
	}
	// 重挂前 root 拒绝不在 child 序列。
	for _, tr := range before.Sequence {
		if tr.ACE.ID == "fx-acl-0" {
			t.Fatal("重挂前 root 拒绝不应出现在 child 序列")
		}
	}
}
