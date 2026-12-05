// Command arbiter 是离线 Windows ACL 权限裁定器的命令行入口。
//
// 子命令：
//
//	verify     运行小树独立穷举验证（四大场景 + 独立 Oracle 对照 + canonical 端到端）
//	fixture    裁定 task/restricted-acl-reparent.json 紧凑夹具（重挂前/后）
//	reconcile  运行虚构目录批次事故：封存台账、晚到差异、纠正组合枚举与回验
//	scale      十万节点改仅继承规则：全量重算、差异清单与可复验哈希
//	all        依次运行以上全部并写出 out/ 产物（不带参数时等价于 all）
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"example.invalid/annot-47753/internal/arbiter"
)

func main() {
	if len(os.Args) < 2 {
		runAll(nil)
		return
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	var err error
	switch cmd {
	case "verify":
		err = cmdVerify(args)
	case "fixture":
		err = cmdFixture(args)
	case "reconcile":
		err = cmdReconcile(args)
	case "scale":
		err = cmdScale(args)
	case "all", "--all":
		err = runAll(args)
	case "-h", "--help", "help":
		printHelp()
	default:
		fmt.Fprintf(os.Stderr, "未知子命令 %q\n\n", cmd)
		printHelp()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(1)
	}
}

func printHelp() {
	fmt.Println(`arbiter — 离线权限裁定器（全部记录为合成数据）

用法:
  go run . verify [--json out/verify.json] [--fixture <path>]
  go run . fixture [path] [--json out/fixture.json]
  go run . reconcile [--out out]
  go run . scale [--nodes 100000] [--out out] [--check]
  go run . all [--out out]

产物默认写入 ./out/。`)
}

func ensureDir(p string) error { return os.MkdirAll(p, 0o755) }

func writeJSON(path string, v any) error {
	if err := ensureDir(filepath.Dir(path)); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	jsonOut := fs.String("json", filepath.Join("out", "verify.json"), "验证报告 JSON 输出路径")
	fixturePath := fs.String("fixture", "", "紧凑夹具路径（默认自动查找 task/）")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rep := arbiter.RunVerification(*fixturePath)
	printVerify(rep)
	if *jsonOut != "" {
		if err := writeJSON(*jsonOut, rep); err != nil {
			return err
		}
		fmt.Printf("\n[verify] 报告已写入 %s\n", *jsonOut)
	}
	if !rep.OK {
		return fmt.Errorf("穷举验证存在失败项（见上）")
	}
	return nil
}

func printVerify(rep *arbiter.VerifyReport) {
	fmt.Println("================ 独立穷举验证 ================")
	for _, c := range rep.Checks {
		status := "PASS"
		if !c.OK {
			status = "FAIL"
		}
		fmt.Printf("[%s] %-38s 用例=%-5d 通过=%-5d\n", status, c.Name, c.Cases, c.Passed)
		if c.Detail != "" {
			fmt.Printf("        %s\n", c.Detail)
		}
		for _, f := range c.Failures {
			fmt.Printf("        ✗ %s\n", f)
		}
	}
	fmt.Printf("------------------------------------------------\n")
	fmt.Printf("合计用例 %d；总体结论: %s\n", rep.TotalCases, map[bool]string{true: "全部通过", false: "存在失败"}[rep.OK])
}

func cmdFixture(args []string) error {
	fs := flag.NewFlagSet("fixture", flag.ContinueOnError)
	jsonOut := fs.String("json", filepath.Join("out", "fixture.json"), "裁定 JSON 输出路径")
	if err := fs.Parse(args); err != nil {
		return err
	}
	path := fs.Arg(0)
	if path == "" {
		path = arbiter.FindTaskFixturePathExported()
	}
	if path == "" {
		return fmt.Errorf("找不到 restricted-acl-reparent.json（可用参数指定路径）")
	}
	f, err := arbiter.LoadCompactFixtureFile(path)
	if err != nil {
		return err
	}
	c, err := f.BuildCase("task-fixture")
	if err != nil {
		return err
	}
	before, after, err := arbiter.FixtureAdjudication(c)
	if err != nil {
		return err
	}
	printFixtureRich(path, c, before, after)
	if *jsonOut != "" {
		out := map[string]any{
			"fixturePath": path,
			"token":       c.Records[0].Request.Token,
			"before":      before,
			"after":       after,
		}
		if err := writeJSON(*jsonOut, out); err != nil {
			return err
		}
		fmt.Printf("\n[fixture] 裁定已写入 %s\n", *jsonOut)
	}
	return nil
}

func cmdReconcile(args []string) error {
	fs := flag.NewFlagSet("reconcile", flag.ContinueOnError)
	outDir := fs.String("out", "out", "产物目录")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rep, err := arbiter.RunIncident()
	if err != nil {
		return err
	}
	printIncident(rep)
	if err := ensureDir(*outDir); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(*outDir, "reconcile.json"), rep); err != nil {
		return err
	}
	fmt.Printf("\n[reconcile] 完整报告已写入 %s\n", filepath.Join(*outDir, "reconcile.json"))
	if !rep.PostCheck.AllResolved {
		return fmt.Errorf("推荐纠正集未能移除全部误放")
	}
	return nil
}

func printIncident(rep *arbiter.IncidentReport) {
	fmt.Println("================ 事故核对与纠正枚举 ================")
	for _, h := range rep.Highlights {
		fmt.Println(" • " + h)
	}
	fmt.Println("\n-- 权威重算的误放项 --")
	for _, d := range rep.Discrepancies {
		fmt.Printf(" %s [%s] record=%s object=%s seq=%d recorded=%s adjudicated=%s\n",
			d.ID, d.Cause, d.RecordID, d.ObjectID, d.EffectiveSeq, d.Recorded, d.Adjudicated)
		fmt.Printf("     %s\n", d.Detail)
	}
	fmt.Println("\n-- 封存台账（只追加）--")
	for _, s := range rep.Ledger.Sealed {
		fmt.Printf(" 封存 %s record=%s seq=%d allowed=0x%x full=%v\n", s.SealID, s.RecordID, s.EffectiveSeq, uint32(s.AllowedMask), s.FullAllow)
	}
	for _, d := range rep.Ledger.Deltas {
		tag := "差异"
		if d.Reconfirmed {
			tag = "再确认"
		}
		fmt.Printf(" 追加 %s -> %s [%s] 变化位=%d 原因: %s\n", d.DeltaID, d.SealID, tag, d.ChangedCount(), d.Reason)
		for _, c := range d.ChangedBits {
			if c.Changed {
				fmt.Printf("     · %s: %s(%s) -> %s(%s) 首决 %s -> %s\n",
					c.BitName, c.OldFinal, refStr(c.OldFirstDec), c.NewFinal, refStr(c.NewFirstDec),
					refStr(c.OldFirstDec), refStr(c.NewFirstDec))
			}
		}
	}
	fmt.Println("\n-- 候选声明纠正（覆盖经试应用复验）--")
	for _, c := range rep.Candidates {
		cover := strings.Join(c.Action.Covers, ",")
		if cover == "" {
			cover = "∅"
		}
		flag := "根因"
		if !c.Action.RootCause {
			flag = "结论"
		}
		fmt.Printf(" %-10s cost=%d [%s] covers=%-28s %s\n", c.Action.ID, c.Action.Cost, flag, cover, c.Action.Title)
	}
	en := rep.Enumeration
	fmt.Printf("\n-- 枚举结果：充分组合 %d 个；最小成本 %d；最小成本解 %d 个 --\n",
		en.FeasibleCount, en.MinCost, len(en.MinCostSolutions))
	fmt.Printf(" 推荐最小纠正集: %s (cost=%d)\n", strings.Join(en.Recommended.Actions, " + "), en.Recommended.Cost)
	fmt.Println(" 同成本替代:")
	for i, s := range en.SameCostAlternatives() {
		fmt.Printf("   %d) %s [cost=%d size=%d]\n", i+1, strings.Join(s.Actions, " + "), s.Cost, s.Size)
	}
	fmt.Println("\n-- 推荐集闭环复验 --")
	for _, p := range rep.PostCheck.Details {
		status := "已消除"
		if !p.Resolved {
			status = "残留"
		}
		fmt.Printf(" %s %s final=%s fullAllow=%v recorded=%s — %s\n", p.RecordID, status, p.Final, p.FullAllow, p.Recorded, p.Note)
	}
}

func refStr(r *arbiter.EntryRef) string {
	if r == nil {
		return "-"
	}
	if r.ACEID != "" {
		return fmt.Sprintf("%s@%s/g%d", r.ACEID, r.ObjectID, r.ObjectGen)
	}
	return r.Stage
}

func cmdScale(args []string) error {
	fs := flag.NewFlagSet("scale", flag.ContinueOnError)
	n := fs.Int("nodes", 100000, "节点总数")
	outDir := fs.String("out", "out", "产物目录")
	check := fs.Bool("check", false, "重新生成并与已写出的 scale-diff.json 哈希比对")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rep, err := arbiter.RunScale(*n)
	if err != nil {
		return err
	}
	printScale(rep)
	if err := ensureDir(*outDir); err != nil {
		return err
	}
	diffPath := filepath.Join(*outDir, "scale-diff.json")
	if *check {
		old, err := os.ReadFile(diffPath)
		if err != nil {
			return fmt.Errorf("--check 需要已有 %s: %w", diffPath, err)
		}
		var oldSum struct {
			DiffHash     string `json:"diffHash"`
			BeforeHash   string `json:"beforeHash"`
			AfterHash    string `json:"afterHash"`
			ChangedCount int    `json:"changedCount"`
		}
		if err := json.Unmarshal(old, &oldSum); err != nil {
			return err
		}
		if oldSum.DiffHash != rep.DiffHash || oldSum.BeforeHash != rep.BeforeHash || oldSum.AfterHash != rep.AfterHash || oldSum.ChangedCount != rep.ChangedCount {
			return fmt.Errorf("复验不一致: old(diff=%s changed=%d) new(diff=%s changed=%d)",
				oldSum.DiffHash, oldSum.ChangedCount, rep.DiffHash, rep.ChangedCount)
		}
		fmt.Println("\n[scale] --check 复验通过：哈希与差异计数完全一致（可复验）")
		return nil
	}
	b, err := rep.CanonicalDiffJSON()
	if err != nil {
		return err
	}
	if err := os.WriteFile(diffPath, b, 0o644); err != nil {
		return err
	}
	rowsPath := filepath.Join(*outDir, "scale-rows.jsonl")
	f, err := os.Create(rowsPath)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	for _, row := range rep.Rows {
		if err := enc.Encode(row); err != nil {
			f.Close()
			return err
		}
	}
	w.Flush()
	f.Close()
	fmt.Printf("\n[scale] 差异摘要: %s\n", diffPath)
	fmt.Printf("[scale] 逐节点前后指纹（%d 行）: %s\n", len(rep.Rows), rowsPath)
	if !rep.OracleMatch {
		return fmt.Errorf("规模实验中 Oracle 对照不一致节点: %v", rep.OracleMismatch[:min(10, len(rep.OracleMismatch))])
	}
	return nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func printScale(rep *arbiter.ScaleReport) {
	fmt.Println("================ 十万节点仅继承规则变更 ================")
	fmt.Printf("节点总数 N=%d（确定性 10 叉堆式树）\n", rep.N)
	fmt.Printf("规则: %s on %s trustee=%s mask=Read\n", rep.RuleACEID, rep.HolderID, arbiter.ScaleReaderSID)
	fmt.Printf("变更: flags %s -> %s（去掉 OI，保留 CI+IO），seq=%d\n", rep.BeforeFlags, rep.AfterFlags, rep.ChangeSeq)
	fmt.Printf("实际全量重算对象数: %d（before+after 各一遍，且每节点经独立 Oracle 对照）\n", rep.Recomputed)
	fmt.Printf("决策发生变化的对象数: %d\n", rep.ChangedCount)
	if rep.ChangedCount > 0 {
		fmt.Printf("变化对象区间（连续）: %s .. %s\n", rep.ChangedRange[0], rep.ChangedRange[1])
		fmt.Println("变化内容: Read 首决由 ace-scale-io-read@node-000001（继承来源）变为无决定（Unresolved）")
	}
	fmt.Printf("before 指纹 sha256: %s\n", rep.BeforeHash)
	fmt.Printf("after  指纹 sha256: %s\n", rep.AfterHash)
	fmt.Printf("diff   载荷 sha256: %s\n", rep.DiffHash)
	fmt.Printf("独立 Oracle 逐节点对照: %s\n", map[bool]string{true: "全部一致", false: "存在不一致"}[rep.OracleMatch])
}

func runAll(args []string) error {
	outDir := "out"
	fs := flag.NewFlagSet("all", flag.ContinueOnError)
	out := fs.String("out", "out", "产物目录")
	if err := fs.Parse(args); err != nil {
		return err
	}
	outDir = *out
	if err := ensureDir(outDir); err != nil {
		return err
	}

	// 1) 穷举验证
	rep := arbiter.RunVerification("")
	printVerify(rep)
	if err := writeJSON(filepath.Join(outDir, "verify.json"), rep); err != nil {
		return err
	}

	// 2) 任务夹具
	fxPath := arbiter.FindTaskFixturePathExported()
	if fxPath != "" {
		f, err := arbiter.LoadCompactFixtureFile(fxPath)
		if err != nil {
			return err
		}
		c, err := f.BuildCase("task-fixture")
		if err != nil {
			return err
		}
		before, after, err := arbiter.FixtureAdjudication(c)
		if err != nil {
			return err
		}
		printFixtureRich(fxPath, c, before, after)
		if err := writeJSON(filepath.Join(outDir, "fixture.json"), map[string]any{
			"fixturePath": fxPath, "token": c.Records[0].Request.Token,
			"before": before, "after": after,
		}); err != nil {
			return err
		}
	}

	// 3) 事故核对
	inc, err := arbiter.RunIncident()
	if err != nil {
		return err
	}
	printIncident(inc)
	if err := writeJSON(filepath.Join(outDir, "reconcile.json"), inc); err != nil {
		return err
	}

	// 4) 规模实验
	sc, err := arbiter.RunScale(100000)
	if err != nil {
		return err
	}
	printScale(sc)
	diffBytes, err := sc.CanonicalDiffJSON()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "scale-diff.json"), diffBytes, 0o644); err != nil {
		return err
	}
	rowsPath := filepath.Join(outDir, "scale-rows.jsonl")
	rf, err := os.Create(rowsPath)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(rf)
	enc := json.NewEncoder(w)
	for _, row := range sc.Rows {
		if err := enc.Encode(row); err != nil {
			rf.Close()
			return err
		}
	}
	w.Flush()
	rf.Close()

	fmt.Printf("\n全部产物已写入 %s/（verify.json, fixture.json, reconcile.json, scale-diff.json, scale-rows.jsonl）\n", outDir)
	if !rep.OK {
		return fmt.Errorf("验证未全部通过")
	}
	if !inc.PostCheck.AllResolved {
		return fmt.Errorf("纠正集回验未全消除")
	}
	if !sc.OracleMatch {
		return fmt.Errorf("规模 Oracle 对照不一致")
	}
	return nil
}

func printFixtureRich(path string, c *arbiter.Case, before, after *arbiter.Decision) {
	fmt.Println("================ 紧凑夹具裁定 ================")
	fmt.Printf("文件: %s\n", path)
	tok := c.Records[0].Request.Token
	fmt.Printf("令牌: User=%s Groups=%v DenyOnly=%v Restricted=%v IL=%s\n", tok.User, tok.Groups, tok.DenyOnly, tok.Restricted, tok.Integrity)
	printDecisionBits("重挂前(child 尚未挂 root)", before)
	printDecisionBits("重挂后(seq=4, child→root)", after)
	fmt.Println("有效序列（重挂后）:")
	for _, tr := range after.Sequence {
		fmt.Printf("  - %s %s trustee=%s mask=0x%x flags=%s 来源=%s@Gen%d depth=%d inherited=%v matchAllow=%v matchDeny=%v rMatchAllow=%v rMatchDeny=%v decided=%v\n",
			tr.ACE.ID, tr.ACE.Type, tr.ACE.Trustee, uint32(tr.ACE.Mask), tr.ACE.Flags,
			tr.Source.ObjectID, tr.Source.ObjectGen, tr.Source.Depth, tr.Source.Inherited,
			tr.MatchAllow, tr.MatchDeny, tr.RMatchAllow, tr.RMatchDeny, tr.DecidedBits)
	}
}

func printDecisionBits(label string, d *arbiter.Decision) {
	fmt.Printf("-- %s (target=%s gen=%d dualPass=%v allowed=0x%x full=%v)\n", label, d.Target, d.TargetGen, d.DualPass, uint32(d.AllowedMask), d.FullAllow)
	for _, br := range d.Bits {
		first := "-"
		if br.FirstDecider != nil && br.FirstDecider.ACE != nil {
			s := br.FirstDecider.Source
			first = fmt.Sprintf("%s(%s@%s/g%d/d%d)", br.FirstDecider.ACE.ID, br.FirstDecider.ACE.Type, s.ObjectID, s.ObjectGen, s.Depth)
		}
		il := ""
		if br.Integrity != nil {
			il = fmt.Sprintf(" IL[tok=%s obj=%s hit=%v]", br.Integrity.TokenIL, br.Integrity.ObjectIL, br.IntegrityHit)
		}
		fmt.Printf("   %-8s final=%-10s firstDecider=%s%s\n", br.BitName, br.Final, first, il)
	}
}
