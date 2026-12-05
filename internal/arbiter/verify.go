package arbiter

import (
	"fmt"
	"path/filepath"
	"strings"
)

// CheckResult 是一个验证项的结果。
type CheckResult struct {
	Name     string   `json:"name"`
	Cases    int      `json:"cases"`
	Passed   int      `json:"passed"`
	OK       bool     `json:"ok"`
	Detail   string   `json:"detail"`
	Failures []string `json:"failures,omitempty"`
}

// VerifyReport 是 `arbiter verify` 与 go test 共用的穷举验证报告。
type VerifyReport struct {
	OK         bool           `json:"ok"`
	TotalCases int            `json:"totalCases"`
	Checks     []*CheckResult `json:"checks"`
}

// crossCheck 在同一树上比较生产 Evaluate 与独立 OracleEvaluate 的逐位结论。
// 返回首个不一致的描述；一致返回 ""。
func crossCheck(req Request, t *Tree) string {
	d, err := Evaluate(req, t, 0)
	if err != nil {
		return "Evaluate error: " + err.Error()
	}
	o := OracleEvaluate(req, t)
	for _, br := range d.Bits {
		ob := o.Bits[br.Bit]
		if ob == nil {
			return fmt.Sprintf("bit %s missing in oracle", br.BitName)
		}
		if br.Final != ob.Final {
			return fmt.Sprintf("bit %s final mismatch: engine=%s oracle=%s", br.BitName, br.Final, ob.Final)
		}
		prodACE, prodSrc := "", ""
		prodDepth := 0
		if br.FirstDecider != nil && br.FirstDecider.ACE != nil {
			prodACE = br.FirstDecider.ACE.ID
			if br.FirstDecider.Source != nil {
				prodSrc = br.FirstDecider.Source.ObjectID
				prodDepth = br.FirstDecider.Source.Depth
			}
		}
		if prodACE != ob.FirstACEID || prodSrc != ob.FirstSourceObject {
			return fmt.Sprintf("bit %s first-decider mismatch: engine=%s@%s/d%d oracle=%s@%s/d%d",
				br.BitName, prodACE, prodSrc, prodDepth, ob.FirstACEID, ob.FirstSourceObject, ob.FirstDepth)
		}
		// 双方都无 ACE 首决（Unresolved）时深度无意义；有首决时才核对代数深度。
		if prodACE != "" && prodDepth != ob.FirstDepth {
			return fmt.Sprintf("bit %s decider depth mismatch: engine d%d oracle d%d", br.BitName, prodDepth, ob.FirstDepth)
		}
	}
	return ""
}

func newCheck(name string) *CheckResult { return &CheckResult{Name: name, OK: true} }

func (c *CheckResult) record(failure string) {
	c.Cases++
	if failure == "" {
		c.Passed++
		return
	}
	c.OK = false
	if len(c.Failures) < 20 {
		c.Failures = append(c.Failures, failure)
	}
}

// RunVerification 运行全部独立穷举验证。
func RunVerification(taskFixturePath string) *VerifyReport {
	rep := &VerifyReport{OK: true}

	rep.Checks = append(rep.Checks, checkDenyOnlyExhaustive())
	rep.Checks = append(rep.Checks, checkParentDenyChildAllow())
	rep.Checks = append(rep.Checks, checkReparentOldGeneration())
	rep.Checks = append(rep.Checks, checkLowIntegrityExhaustive())
	rep.Checks = append(rep.Checks, checkTaskFixture(taskFixturePath))
	rep.Checks = append(rep.Checks, checkCanonicalReconcile())

	for _, c := range rep.Checks {
		rep.TotalCases += c.Cases
		if !c.OK {
			rep.OK = false
		}
	}
	return rep
}

// ---------- 支柱 1：deny-only 组穷举 ----------

func checkDenyOnlyExhaustive() *CheckResult {
	chk := newCheck("pillar-deny-only")
	x := SID("X")
	// 目标对象上两条 ACE 的全部有序子序列（5 种）× X 的三种令牌成员模式 × Allow ACE 是否 IO。
	seqs := [][]*ACE{
		nil,
		{ace("do-allow", ACEAllow, x, PermWrite, 0)},
		{ace("do-deny", ACEDeny, x, PermWrite, 0)},
		{ace("do-allow", ACEAllow, x, PermWrite, 0), ace("do-deny", ACEDeny, x, PermWrite, 0)},
		{ace("do-deny", ACEDeny, x, PermWrite, 0), ace("do-allow", ACEAllow, x, PermWrite, 0)},
	}
	modes := []string{"absent", "normal", "denyOnly"}
	for _, ioAllow := range []bool{false, true} {
		for mi, mode := range modes {
			for si, seq := range seqs {
				t := NewTree("denyonly-small")
				var acl []*ACE
				for _, a := range seq {
					ca := *a
					if ioAllow && ca.ID == "do-allow" {
						ca.Flags |= FlagIO
					}
					acl = append(acl, &ca)
				}
				_ = t.MustAdd(&Object{ID: "O", Ord: 1, Gen: 1, Kind: KindContainer, Label: ILMedium, NoWriteUp: true, ACL: acl})
				tok := Token{User: SIDUser, Integrity: ILMedium}
				switch mi {
				case 1:
					tok.Groups = []SID{x}
				case 2:
					tok.DenyOnly = []SID{x}
				}
				req := Request{ID: "do", Target: "O", Token: tok, Mask: PermWrite}
				fail := crossCheck(req, t)
				chk.record(fail)
				if fail != "" {
					continue
				}
				d, _ := Evaluate(req, t, 0)
				br := d.Bit(PermWrite)
				// 领域不变量。
				var wantFinal Verdict
				var wantDecider string
				switch mode {
				case "absent":
					wantFinal, wantDecider = VerdictUnresolved, ""
				case "denyOnly":
					hasDeny := false
					for _, a := range seq {
						if a.ID == "do-deny" {
							hasDeny = true
						}
					}
					if hasDeny {
						wantFinal, wantDecider = VerdictDeny, "do-deny"
					} else {
						wantFinal, wantDecider = VerdictUnresolved, ""
					}
				case "normal":
					// 第一个覆盖 Write 且匹配 X 的 ACE（X 普通组对 Allow/Deny 都匹配）。
					wantFinal, wantDecider = VerdictUnresolved, ""
					for _, a := range seq {
						if ioAllow && a.ID == "do-allow" {
							continue // IO ACE 不作用于持有者
						}
						if a.Mask&PermWrite == 0 {
							continue
						}
						wantDecider = a.ID
						if a.Type == ACEDeny {
							wantFinal = VerdictDeny
						} else {
							wantFinal = VerdictAllow
						}
						break
					}
				}
				gotDecider := ""
				if br.FirstDecider != nil && br.FirstDecider.ACE != nil {
					gotDecider = br.FirstDecider.ACE.ID
				}
				if br.Final != wantFinal || gotDecider != wantDecider {
					chk.record(fmt.Sprintf("mode=%s ioAllow=%v seq=%d: got final=%s dec=%s want final=%s dec=%s",
						mode, ioAllow, si, br.Final, gotDecider, wantFinal, wantDecider))
				} else {
					chk.record("")
				}
			}
		}
	}
	chk.Detail = fmt.Sprintf("枚举 %d 个令牌模式×ACE序列×IO 组合，生产器与独立 Oracle 逐位一致且 deny-only 不变量成立", chk.Cases)
	return chk
}

// ---------- 支柱 2：父拒绝 vs 子显式允许（64 掩码 × 8 状态）----------

func buildParentChildTree(pDeny, cAllowWrite, cProtected bool) *Tree {
	t := NewTree("parent-child")
	pACL := []*ACE{}
	if pDeny {
		pACL = append(pACL, ace("pc-p-deny-write-g", ACEDeny, SIDGroup, PermWrite|PermDelete, FlagOI|FlagCI))
	}
	cACL := []*ACE{
		ace("pc-c-allow-read-g", ACEAllow, SIDGroup, PermRead, 0),
	}
	if cAllowWrite {
		cACL = append(cACL, ace("pc-c-allow-write-g", ACEAllow, SIDGroup, PermWrite, 0))
	}
	cACL = append(cACL, ace("pc-c-allow-exec-u", ACEAllow, SIDUser, PermExecute, 0))
	_ = t.MustAdd(&Object{ID: "P", Ord: 2, Gen: 1, Kind: KindContainer, Parent: "R", Label: ILMedium, NoWriteUp: true, ACL: pACL})
	_ = t.MustAdd(&Object{ID: "R", Ord: 1, Gen: 1, Kind: KindContainer, Label: ILMedium, NoWriteUp: true})
	_ = t.MustAdd(&Object{ID: "C", Ord: 3, Gen: 1, Kind: KindContainer, Parent: "P", Protected: cProtected, Label: ILMedium, NoWriteUp: true, ACL: cACL})
	return t
}

func checkParentDenyChildAllow() *CheckResult {
	chk := newCheck("pillar-parent-deny-vs-child-allow")
	tok := Token{User: SIDUser, Groups: []SID{SIDGroup}, Integrity: ILMedium}
	stateCount := 0
	for _, pDeny := range []bool{false, true} {
		for _, cAllow := range []bool{false, true} {
			for _, protected := range []bool{false, true} {
				stateCount++
				t := buildParentChildTree(pDeny, cAllow, protected)
				// 全 64 个请求掩码枚举：与 Oracle 对照。
				for m := Perm(0); m < Perm(1<<len(AllPermBits)); m++ {
					mask := Perm(0)
					for i, b := range AllPermBits {
						if m&(1<<i) != 0 {
							mask |= b
						}
					}
					if mask == 0 {
						continue
					}
					req := Request{ID: "pc", Target: "C", Token: tok, Mask: mask}
					chk.record(crossCheck(req, t))
				}
				// 关键不变量：Write|Delete。
				req := Request{ID: "pc-key", Target: "C", Token: tok, Mask: PermWrite | PermDelete}
				fail := crossCheck(req, t)
				chk.record(fail)
				if fail != "" {
					continue
				}
				d, _ := Evaluate(req, t, 0)
				w := d.Bit(PermWrite)
				if cAllow {
					if w.Final != VerdictAllow || w.FirstDecider.ACE.ID != "pc-c-allow-write-g" {
						chk.record(fmt.Sprintf("Write 应被子显式允许首决: pDeny=%v prot=%v got %s/%s", pDeny, protected, w.Final, aceID(w)))
					} else {
						chk.record("")
					}
				} else {
					// 子无 Write 允许；父拒绝在链上时首决为父拒绝。
					if pDeny && !protected {
						if w.Final != VerdictDeny || w.FirstDecider.ACE.ID != "pc-p-deny-write-g" || !w.FirstDecider.Source.Inherited {
							chk.record(fmt.Sprintf("Write 应被父继承拒绝首决: got %s/%s", w.Final, aceID(w)))
						} else {
							chk.record("")
						}
					} else {
						if w.Final != VerdictUnresolved {
							chk.record(fmt.Sprintf("无任何 Write 决定时应 Unresolved: got %s", w.Final))
						} else {
							chk.record("")
						}
					}
				}
				dl := d.Bit(PermDelete)
				switch {
				case pDeny && !protected:
					if dl.Final != VerdictDeny || dl.FirstDecider.ACE.ID != "pc-p-deny-write-g" {
						chk.record(fmt.Sprintf("Delete 应由父拒绝首决: got %s/%s", dl.Final, aceID(dl)))
					} else {
						chk.record("")
					}
				default:
					if dl.Final != VerdictUnresolved {
						chk.record(fmt.Sprintf("Delete 无匹配时应 Unresolved: got %s", dl.Final))
					} else {
						chk.record("")
					}
				}
			}
		}
	}
	chk.Detail = fmt.Sprintf("8 种树状态 × 63 个非空掩码 + Write/Delete 关键断言（共 %d 状态），父拒绝/子显式允许的顺序首决与继承来源均经 Oracle 复核", stateCount)
	return chk
}

func aceID(br *BitResult) string {
	if br != nil && br.FirstDecider != nil && br.FirstDecider.ACE != nil {
		return br.FirstDecider.ACE.ID
	}
	return "-"
}

// ---------- 支柱 3：重挂后旧世代 ----------

func buildReparentCase() *Case {
	c := &Case{Name: "pillar-reparent", Base: NewTree("rp-base")}
	c.Events = append(c.Events,
		&Event{Seq: 1, Arrival: 1, Kind: EvCreate, ObjectID: "R", Ord: 1, Kind2: KindContainer, Label: ILMedium},
		&Event{Seq: 2, Arrival: 2, Kind: EvCreate, ObjectID: "P", Ord: 2, Kind2: KindContainer, NewParent: "R", Label: ILMedium,
			ACL: []*ACE{ace("rp-p-deny-g-write", ACEDeny, SIDGroup, PermWrite, FlagOI|FlagCI)}},
		&Event{Seq: 3, Arrival: 3, Kind: EvCreate, ObjectID: "Q", Ord: 3, Kind2: KindContainer, NewParent: "R", Label: ILMedium,
			ACL: []*ACE{ace("rp-q-allow-g-write", ACEAllow, SIDGroup, PermRead|PermWrite, FlagOI|FlagCI)}},
		&Event{Seq: 4, Arrival: 4, Kind: EvCreate, ObjectID: "M", Ord: 4, Kind2: KindContainer, NewParent: "P", Label: ILMedium,
			ACL: []*ACE{ace("rp-m-allow-read-g", ACEAllow, SIDGroup, PermRead, 0)}},
		&Event{Seq: 10, Arrival: 5, Txn: "RP-TXN", Kind: EvRemount, ObjectID: "M", NewParent: "Q"},
	)
	return c
}

func checkReparentOldGeneration() *CheckResult {
	chk := newCheck("pillar-reparent-old-generation")
	c := buildReparentCase()
	tokens := map[string]Token{
		"medium": {User: SIDUser, Groups: []SID{SIDGroup}, Integrity: ILMedium},
		"low":    {User: SIDUser, Groups: []SID{SIDGroup}, Integrity: ILLow},
	}
	masks := []Perm{PermRead, PermWrite, PermRead | PermWrite | PermDelete}
	for tname, tok := range tokens {
		for _, mask := range masks {
			// 旧世代 seq=4（重挂事件 seq=10 尚未生效）。
			tOld, err := c.SnapshotAt(4)
			if err != nil {
				chk.record(err.Error())
				continue
			}
			mOld := tOld.Objects["M"]
			if mOld.Gen != 1 || mOld.Parent != "P" {
				chk.record(fmt.Sprintf("旧世代状态错误 gen=%d parent=%s", mOld.Gen, mOld.Parent))
			} else {
				chk.record("")
			}
			reqOld := Request{ID: "rp-old", Target: "M", Token: tok, Mask: mask}
			chk.record(crossCheck(reqOld, tOld))
			dOld, _ := Evaluate(reqOld, tOld, 4)
			// 新世代 seq=10。
			tNew, _ := c.SnapshotAt(10)
			mNew := tNew.Objects["M"]
			if mNew.Gen != 2 || mNew.Parent != "Q" {
				chk.record(fmt.Sprintf("新世代状态错误 gen=%d parent=%s", mNew.Gen, mNew.Parent))
			} else {
				chk.record("")
			}
			reqNew := Request{ID: "rp-new", Target: "M", Token: tok, Mask: mask}
			chk.record(crossCheck(reqNew, tNew))
			dNew, _ := Evaluate(reqNew, tNew, 10)

			if mask&PermWrite != 0 {
				wo := dOld.Bit(PermWrite)
				wn := dNew.Bit(PermWrite)
				// 旧世代：父 P 的拒绝是 Write 首个 ACE 决定条目（M 自身只有读允许）。
				if wo.FirstDecider == nil || wo.FirstDecider.ACE == nil || wo.FirstDecider.ACE.ID != "rp-p-deny-g-write" ||
					wo.FirstDecider.Source.ObjectID != "P" || !wo.FirstDecider.Source.Inherited {
					chk.record(fmt.Sprintf("[%s] 旧世代 Write 首决应来自 P 的拒绝: %s", tname, summarizeBit(wo)))
				} else {
					chk.record("")
				}
				// 新世代：P 已不在祖先链；Q 的继承允许成为首决。
				if wn.FirstDecider == nil || wn.FirstDecider.ACE == nil || wn.FirstDecider.ACE.ID != "rp-q-allow-g-write" ||
					wn.FirstDecider.Source.ObjectID != "Q" {
					chk.record(fmt.Sprintf("[%s] 新世代 Write 首决应来自 Q 的允许: %s", tname, summarizeBit(wn)))
				} else {
					chk.record("")
				}
				if tname == "medium" {
					if wo.Final != VerdictDeny || wn.Final != VerdictAllow {
						chk.record(fmt.Sprintf("Medium 令牌：旧应 Deny(P拒绝) 新应 Allow(Q允许): old=%s new=%s", wo.Final, wn.Final))
					} else {
						chk.record("")
					}
				} else {
					// 低完整性：两世代写位都被完整性门槛拒；但首决 ACE 来源分别是旧 P 拒绝 / 新 Q 允许。
					if !wo.IntegrityHit || wo.Final != VerdictDeny || !wn.IntegrityHit || wn.Final != VerdictDeny {
						chk.record(fmt.Sprintf("Low 令牌两世代 Write 均应被 IL 门槛拒绝: old(hit=%v,%s) new(hit=%v,%s)",
							wo.IntegrityHit, wo.Final, wn.IntegrityHit, wn.Final))
					} else {
						chk.record("")
					}
				}
			}
			if mask&PermRead != 0 {
				ro := dOld.Bit(PermRead)
				if ro.Final != VerdictAllow || aceID(ro) != "rp-m-allow-read-g" {
					chk.record(fmt.Sprintf("Read 应由 M 自身显式读允许首决: %s", summarizeBit(ro)))
				} else {
					chk.record("")
				}
			}
		}
	}
	chk.Detail = "2 种完整性令牌 × 3 种掩码 × 旧/新两个世代快照；验证重挂改变父链与世代号，旧世代裁定保留 P 拒绝来源"
	return chk
}

func summarizeBit(br *BitResult) string {
	if br == nil {
		return "nil"
	}
	return fmt.Sprintf("final=%s first=%s ilHit=%v", br.Final, aceID(br), br.IntegrityHit)
}

// ---------- 支柱 4：低完整性写入穷举 ----------

func checkLowIntegrityExhaustive() *CheckResult {
	chk := newCheck("pillar-low-integrity-write")
	levels := []IL{ILUntrusted, ILLow, ILMedium, ILHigh, ILSystem}
	bits := []Perm{PermRead, PermWrite, PermDelete, PermWriteACL}
	for _, noWriteUp := range []bool{true, false} {
		for _, tokIL := range levels {
			for _, objIL := range levels {
				for _, b := range bits {
					t := NewTree("il-small")
					// 一条覆盖全部位的显式允许，确保 ACL 阶段放行，隔离完整性门槛。
					_ = t.MustAdd(&Object{ID: "O", Ord: 1, Gen: 1, Kind: KindContainer, Label: objIL, NoWriteUp: noWriteUp,
						ACL: []*ACE{ace("il-allow-all-g", ACEAllow, SIDGroup, PermAll, 0)}})
					req := Request{ID: "il", Target: "O", Mask: b, Token: Token{User: SIDUser, Groups: []SID{SIDGroup}, Integrity: tokIL}}
					chk.record(crossCheck(req, t))
					d, _ := Evaluate(req, t, 0)
					br := d.Bit(b)
					wantDenied := IsWriteBit(b) && noWriteUp && tokIL < objIL
					if wantDenied {
						if br.Final != VerdictDeny || !br.IntegrityHit || br.Deciding == nil || br.Deciding.Stage != "integrity" {
							chk.record(fmt.Sprintf("b=%s tok=%s obj=%s nwu=%v 应被 IL 门槛拒绝: final=%s hit=%v",
								PermName(b), tokIL, objIL, noWriteUp, br.Final, br.IntegrityHit))
						} else {
							chk.record("")
						}
					} else {
						if br.Final != VerdictAllow || br.IntegrityHit {
							chk.record(fmt.Sprintf("b=%s tok=%s obj=%s nwu=%v 应 ACL 允许且不过 IL 拒绝: final=%s hit=%v",
								PermName(b), tokIL, objIL, noWriteUp, br.Final, br.IntegrityHit))
						} else {
							chk.record("")
						}
					}
				}
			}
		}
	}
	chk.Detail = "2×5×5×4=200 组 IL/策略/位组合全枚举；写位仅在 NoWriteUp 且令牌 IL<对象 IL 时被门槛拒绝，读位不受影响"
	return chk
}

// ---------- 任务自带紧凑夹具 ----------

func findTaskFixturePath(explicit string) string {
	candidates := []string{}
	if explicit != "" {
		candidates = append(candidates, explicit)
	}
	candidates = append(candidates,
		filepath.Join("task", "restricted-acl-reparent.json"),
		filepath.Join("..", "..", "task", "restricted-acl-reparent.json"),
	)
	for _, p := range candidates {
		if _, err := statFile(p); err == nil {
			return p
		}
	}
	return ""
}

// FindTaskFixturePathExported 供 CLI 查找任务自带紧凑夹具。
func FindTaskFixturePathExported() string { return findTaskFixturePath("") }

func checkTaskFixture(path string) *CheckResult {
	chk := newCheck("task-fixture-restricted-acl-reparent")
	p := findTaskFixturePath(path)
	if p == "" {
		chk.Detail = "未找到 task/restricted-acl-reparent.json，跳过（CLI 从仓库根运行时应存在）"
		return chk
	}
	f, err := LoadCompactFixtureFile(p)
	if err != nil {
		chk.OK = false
		chk.Failures = append(chk.Failures, err.Error())
		chk.Detail = "夹具解析失败"
		return chk
	}
	c, err := f.BuildCase("task-fixture")
	if err != nil {
		chk.OK = false
		chk.Failures = append(chk.Failures, err.Error())
		return chk
	}
	before, after, err := FixtureAdjudication(c)
	if err != nil {
		chk.OK = false
		chk.Failures = append(chk.Failures, err.Error())
		return chk
	}
	chk.Cases++
	if msg := crossCheck(c.Records[0].Request, c.Base); msg != "" {
		chk.OK = false
		chk.Failures = append(chk.Failures, "before: "+msg)
	} else {
		chk.Passed++
	}
	tAfter, _ := c.SnapshotAt(c.Records[0].EffectiveSeq)
	chk.Cases++
	if msg := crossCheck(c.Records[0].Request, tAfter); msg != "" {
		chk.OK = false
		chk.Failures = append(chk.Failures, "after: "+msg)
	} else {
		chk.Passed++
	}

	// 夹具语义断言（重挂后 seq=4 状态）。
	wr := after.Bit(PermWrite)
	rd := after.Bit(PermRead)
	var probs []string
	if wr.Final != VerdictDeny || !wr.IntegrityHit {
		probs = append(probs, fmt.Sprintf("Write 应被 Low<Medium 完整性门槛拒绝: %s", summarizeBit(wr)))
	}
	if wr.FirstDecider == nil || wr.FirstDecider.ACE == nil || wr.FirstDecider.ACE.ID != "fx-acl-1" {
		probs = append(probs, fmt.Sprintf("Write 首个 ACE 决定条目应为 child 显式 Allow U (fx-acl-1): %s", summarizeBit(wr)))
	}
	if rd.Final != VerdictUnresolved {
		probs = append(probs, fmt.Sprintf("Read 因受限集 R 无匹配应交集不通过(Unresolved): got %s", rd.Final))
	}
	// root 拒绝 ACE（fx-acl-0, Deny G, inherit）在常规阶段应命中 deny-only 的 G。
	var rootTrace *TraceACE
	for _, tr := range after.Sequence {
		if tr.ACE.ID == "fx-acl-0" {
			rootTrace = tr
		}
	}
	if rootTrace == nil || !rootTrace.MatchDeny || !rootTrace.Source.Inherited {
		probs = append(probs, fmt.Sprintf("root 继承拒绝应在常规阶段命中 deny-only G 且来源为 root: trace=%+v", rootTrace))
	}
	// 重挂前 child 是根级对象：root 的继承 ACE 不应进入 child 序列。
	beforeHasRootDeny := false
	for _, tr := range before.Sequence {
		if tr.ACE.ID == "fx-acl-0" {
			beforeHasRootDeny = true
		}
	}
	if beforeHasRootDeny {
		probs = append(probs, "重挂前 child 尚未挂到 root，root 拒绝不应在其序列中")
	}
	chk.Cases += len(probs)
	if len(probs) > 0 {
		chk.OK = false
		chk.Failures = append(chk.Failures, probs...)
	} else {
		chk.Passed += len(probs)
	}
	chk.Detail = fmt.Sprintf("加载 %s：重挂前/后双状态与 Oracle 一致；Low 写被 IL 拒、Read 受受限集交集阻断、deny-only G 命中 root 拒绝、重挂后继承链成立", filepath.Base(p))
	return chk
}

// ---------- canonical 事故端到端（含枚举与台账） ----------

func checkCanonicalReconcile() *CheckResult {
	chk := newCheck("canonical-reconcile-enumeration-ledger")
	rep, err := RunIncident()
	if err != nil {
		chk.OK = false
		chk.Failures = append(chk.Failures, err.Error())
		return chk
	}
	expect := func(cond bool, msg string) {
		chk.Cases++
		if cond {
			chk.Passed++
		} else {
			chk.OK = false
			if len(chk.Failures) < 20 {
				chk.Failures = append(chk.Failures, msg)
			}
		}
	}
	expect(len(rep.Discrepancies) == 4, fmt.Sprintf("应有 4 项误放，实际 %d", len(rep.Discrepancies)))
	causes := map[string]bool{}
	for _, d := range rep.Discrepancies {
		causes[d.Cause] = true
	}
	for _, want := range []string{"integrity", "no-grant", "deny-only", "restricted-mask"} {
		expect(causes[want], "缺少误放主因 "+want)
	}
	expect(len(rep.Ledger.Sealed) == 4, "应封存 4 条判定")
	expect(len(rep.Ledger.Deltas) == 4, "应追加 4 条差异/再确认")
	expect(countChangedDeltas(rep.Ledger) == 2, fmt.Sprintf("应有 2 条实质差异（AUDIT-001/002），实际 %d", countChangedDeltas(rep.Ledger)))
	expect(countReconfirmed(rep.Ledger) == 2, fmt.Sprintf("应有 2 条再确认（AUDIT-003/004），实际 %d", countReconfirmed(rep.Ledger)))
	en := rep.Enumeration
	expect(en.MinCost == 4, fmt.Sprintf("最小成本应为 4，实际 %d", en.MinCost))
	expect(len(en.MinCostSolutions) == 9, fmt.Sprintf("最小成本解应为 9 个（8 个逐项组合 + 1 个批次撤回），实际 %d", len(en.MinCostSolutions)))
	expect(rep.PostCheck.AllResolved, "推荐纠正集回验应消除全部误放: remaining="+strings.Join(rep.PostCheck.Remaining, ","))
	// 推荐集应是根因优先的四动作集合。
	rec := strings.Join(en.Recommended.Actions, ",")
	expect(rec == "K_IL,K_LOG3,K_MASK2,K_RS4", "推荐集不符合预期: "+strings.Join(en.Recommended.Actions, ", "))
	// 同成本替代至少包含直接结论四连改与批次撤回。
	alts := en.SameCostAlternatives()
	expect(len(alts) == 8, fmt.Sprintf("同成本替代应为 8 个，实际 %d", len(alts)))
	chk.Detail = fmt.Sprintf("端到端：%d 误放、%d 个充分组合、最小成本 %d、%d 个同成本解、推荐集回验全消除",
		len(rep.Discrepancies), en.FeasibleCount, en.MinCost, len(en.MinCostSolutions))
	return chk
}
