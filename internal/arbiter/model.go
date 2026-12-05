// Package arbiter 是一个离线 Windows ACL 权限裁定器（全部数据均为合成数据）。
//
// 裁定语义（本包自定义的、可独立复验的规范）：
//
//   - 对象构成一棵按世代编号的树；每个对象有稳定 ID、世代 Gen、种类（容器/叶子）、
//     完整性标签与 DACL 保护位（SE_DACL_PROTECTED，断开继承）。
//   - 有效 ACE 序列按“对象自身显式 ACE（存储顺序）→ 最近祖先 → 最远祖先”排列；
//     继承的 ACE 还须通过 OI/CI 种类匹配与 NO_PROPAGATE 距离检查；保护对象截断祖先链。
//   - 求值采用“按序首决（first-decision-wins per bit）”：对每个权限位，序列中第一个
//     覆盖该位且匹配令牌主体的 ACE 即为该位的首个决定条目，其后 ACE 不再改变该位。
//   - 令牌分别在“常规 SID 集”（用户 + 普通组；deny-only 组只参与拒绝匹配）与
//     “受限 SID 集”上各求一次掩码；两位掩码都显式允许时该位才通过掩码阶段
//     （复刻受限令牌双重访问检查的交集语义）。
//   - 掩码之后执行完整性门槛：低完整性令牌写入更高完整性对象（NoWriteUp）时，
//     写类权限位被完整性标签拒绝。
//
// 每个权限位都保留两个掩码阶段与完整性阶段的决定条目及其继承来源，供审计与穷举核对。
package arbiter

import (
	"fmt"
	"sort"
	"strings"
)

// SID 是合成的安全主体标识（如 "U"、"G"、"GD"、"GR"、"EVERYONE"）。
type SID string

// Perm 是权限位掩码。位值与任务夹具的紧凑编码对齐：Read=1、Write=2。
type Perm uint32

const (
	PermRead     Perm = 1 << 0                                                                       // 0x001 读取
	PermWrite    Perm = 1 << 1                                                                       // 0x002 写入
	PermExecute  Perm = 1 << 2                                                                       // 0x004 执行/遍历
	PermDelete   Perm = 1 << 3                                                                       // 0x008 删除
	PermReadACL  Perm = 1 << 4                                                                       // 0x010 READ_CONTROL
	PermWriteACL Perm = 1 << 5                                                                       // 0x020 WRITE_DAC
	PermAll      Perm = PermRead | PermWrite | PermExecute | PermDelete | PermReadACL | PermWriteACL // 0x03F
)

// WriteClass 是受强制完整性策略 NoWriteUp 约束的写类权限位。
const WriteClass Perm = PermWrite | PermDelete | PermWriteACL

// PermName 返回权限位的规范名。
func PermName(p Perm) string {
	switch p {
	case PermRead:
		return "Read"
	case PermWrite:
		return "Write"
	case PermExecute:
		return "Execute"
	case PermDelete:
		return "Delete"
	case PermReadACL:
		return "ReadACL"
	case PermWriteACL:
		return "WriteACL"
	default:
		return fmt.Sprintf("Perm(0x%x)", uint32(p))
	}
}

// AllPermBits 按固定顺序返回所有单权限位。
var AllPermBits = []Perm{PermRead, PermWrite, PermExecute, PermDelete, PermReadACL, PermWriteACL}

// Bits 返回掩码中置位的单权限位（按规范顺序）。
func (p Perm) Bits() []Perm {
	var out []Perm
	for _, b := range AllPermBits {
		if p&b != 0 {
			out = append(out, b)
		}
	}
	return out
}

// Has 报告 p 是否包含 b 的全部位。
func (p Perm) Has(b Perm) bool { return p&b == b }

// IsWriteBit 报告单个权限位是否属于写类。
func IsWriteBit(b Perm) bool { return WriteClass&b != 0 }

// IL 是完整性等级（数值越大完整性越高）。
type IL int

const (
	ILUntrusted IL = 0
	ILLow       IL = 1
	ILMedium    IL = 2
	ILHigh      IL = 3
	ILSystem    IL = 4
)

// ParseIL 解析合成数据中的完整性等级字符串。
func ParseIL(s string) (IL, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "untrusted", "0":
		return ILUntrusted, true
	case "low", "1":
		return ILLow, true
	case "medium", "med", "2":
		return ILMedium, true
	case "high", "3":
		return ILHigh, true
	case "system", "sys", "4":
		return ILSystem, true
	default:
		return ILMedium, false
	}
}

// String 返回完整性等级名。
func (i IL) String() string {
	switch i {
	case ILUntrusted:
		return "Untrusted"
	case ILLow:
		return "Low"
	case ILMedium:
		return "Medium"
	case ILHigh:
		return "High"
	case ILSystem:
		return "System"
	default:
		return fmt.Sprintf("IL(%d)", int(i))
	}
}

// ACEType 是 ACE 的允许/拒绝类型。
type ACEType int

const (
	ACEAllow ACEType = iota // 允许
	ACEDeny                 // 拒绝
)

// String 返回类型名。
func (t ACEType) String() string {
	if t == ACEDeny {
		return "Deny"
	}
	return "Allow"
}

// ParseACEType 解析 "Allow"/"Deny"。
func ParseACEType(s string) (ACEType, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "allow", "a", "0":
		return ACEAllow, true
	case "deny", "d", "1":
		return ACEDeny, true
	default:
		return ACEAllow, false
	}
}

// ACEFlag 是 ACE 的继承/传播标记（位标志）。
type ACEFlag uint16

const (
	FlagOI ACEFlag = 1 << 0 // OBJECT_INHERIT：可继承给叶子对象（文件）
	FlagCI ACEFlag = 1 << 1 // CONTAINER_INHERIT：可继承给容器（目录）
	FlagNP ACEFlag = 1 << 2 // NO_PROPAGATE：只传播到直接子级，不再下传
	FlagIO ACEFlag = 1 << 3 // INHERIT_ONLY：仅继承，不作用于定义它的对象自身
	FlagIA ACEFlag = 1 << 4 // INHERITED：该 ACE 是继承副本（解析时标记用）
)

// Has 报告标志集合是否包含 f。
func (f ACEFlag) Has(x ACEFlag) bool { return f&x != 0 }

// Names 返回标志名列表（稳定顺序）。
func (f ACEFlag) Names() []string {
	var out []string
	if f.Has(FlagOI) {
		out = append(out, "OI")
	}
	if f.Has(FlagCI) {
		out = append(out, "CI")
	}
	if f.Has(FlagNP) {
		out = append(out, "NP")
	}
	if f.Has(FlagIO) {
		out = append(out, "IO")
	}
	if f.Has(FlagIA) {
		out = append(out, "IA")
	}
	return out
}

// String 形如 "OI|CI|IO"；无标志返回 "EXPLICIT"。
func (f ACEFlag) String() string {
	if f == 0 {
		return "EXPLICIT"
	}
	return strings.Join(f.Names(), "|")
}

// Kind 是对象种类：容器（目录）或叶子（文件）。
type Kind int

const (
	KindContainer Kind = iota // 目录
	KindLeaf                  // 文件/叶子对象
)

// String 返回种类名。
func (k Kind) String() string {
	if k == KindLeaf {
		return "Leaf"
	}
	return "Container"
}

// ParseKind 解析种类字符串。
func ParseKind(s string) (Kind, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "container", "dir", "directory", "folder":
		return KindContainer, true
	case "leaf", "file", "object":
		return KindLeaf, true
	default:
		return KindContainer, false
	}
}

// ACE 是树上的一条访问控制项。存储在某个 Object 的 DACL 中，Order 为其存储顺序。
type ACE struct {
	ID      string  `json:"id"`
	Type    ACEType `json:"type"`
	Trustee SID     `json:"trustee"`
	Mask    Perm    `json:"mask"`
	Flags   ACEFlag `json:"flags"`
	Order   int     `json:"order"`
}

// Object 是权限树中的一个对象（虚构目录/文件）。
type Object struct {
	ID        string `json:"id"`
	Ord       int    `json:"ord"`       // 世代编号（种子中的序号，稳定）
	Gen       int    `json:"gen"`       // 当前状态世代：每次影响该对象的提交递增
	Kind      Kind   `json:"kind"`      // 容器/叶子
	Parent    string `json:"parent"`    // 父对象 ID；根为 ""
	Protected bool   `json:"protected"` // SE_DACL_PROTECTED：断开与祖先的继承链
	Label     IL     `json:"label"`     // 强制完整性标签
	NoWriteUp bool   `json:"noWriteUp"` // 标签策略：禁止低完整性写高完整性
	ACL       []*ACE `json:"acl"`       // 显式 DACL，按存储顺序
	MountSeq  int64  `json:"mountSeq"`  // 当前挂载父级生效序号
}

// Token 是请求令牌：普通组、仅拒绝匹配组、受限 SID 集与完整性等级。
type Token struct {
	User       SID   `json:"user"`
	Groups     []SID `json:"groups"`     // 普通组（可匹配允许与拒绝）
	DenyOnly   []SID `json:"denyOnly"`   // 仅供拒绝匹配的组（SE_GROUP_USE_FOR_DENY_ONLY）
	Restricted []SID `json:"restricted"` // 受限 SID 集（第二遍访问检查）
	Integrity  IL    `json:"integrity"`
}

// NormalAllowSet 返回常规遍历时可匹配 Allow 的主体：用户 + 普通组
// （deny-only 组刻意排除；与紧凑夹具中 groups∩denyOnly 的去重语义一致）。
func (t *Token) NormalAllowSet() map[SID]bool {
	m := make(map[SID]bool)
	if t.User != "" {
		m[t.User] = true
	}
	for _, g := range t.Groups {
		m[g] = true
	}
	return m
}

// NormalDenySet 返回常规遍历时可匹配 Deny 的主体：允许集 + deny-only 组。
func (t *Token) NormalDenySet() map[SID]bool {
	m := t.NormalAllowSet()
	for _, g := range t.DenyOnly {
		m[g] = true
	}
	return m
}

// RestrictedSet 返回受限遍历的主体集合。
func (t *Token) RestrictedSet() map[SID]bool {
	m := make(map[SID]bool)
	for _, s := range t.Restricted {
		m[s] = true
	}
	return m
}

// Request 是一次权限裁定请求。
type Request struct {
	ID     string `json:"id"`
	Target string `json:"target"`
	Token  Token  `json:"token"`
	Mask   Perm   `json:"mask"` // 期望访问掩码
	Note   string `json:"note,omitempty"`
}

// Verdict 是单个权限位的最终裁定类别。
type Verdict int

const (
	VerdictUnresolved Verdict = 0 // 无任何匹配决定（默认拒绝）
	VerdictAllow      Verdict = 1
	VerdictDeny       Verdict = 2 // 显式拒绝或完整性门槛拒绝
)

// String 返回裁定名。
func (v Verdict) String() string {
	switch v {
	case VerdictAllow:
		return "Allow"
	case VerdictDeny:
		return "Deny"
	default:
		return "Unresolved"
	}
}

// Allowed 报告该裁定是否放行。
func (v Verdict) Allowed() bool { return v == VerdictAllow }

// SourceRef 记录一条决定条目的继承来源。
type SourceRef struct {
	ObjectID  string `json:"objectId"`
	ObjectGen int    `json:"objectGen"`
	ACEID     string `json:"aceId"`
	Inherited bool   `json:"inherited"`
	Depth     int    `json:"depth"` // 0 = 对象自身；>0 = 向上几代
}

// EntryTrace 是某个阶段中为某权限位作出首决的条目（ACE 或完整性标签）。
type EntryTrace struct {
	Stage     string     `json:"stage"` // "normal" | "restricted"
	ACE       *ACE       `json:"ace,omitempty"`
	Source    *SourceRef `json:"source,omitempty"`
	MatchKind string     `json:"matchKind"` // "allow" | "deny"
}

// StageResult 是一个掩码阶段对单个权限位的首决结果。
type StageResult struct {
	Verdict Verdict     `json:"verdict"`
	Decider *EntryTrace `json:"decider,omitempty"` // 首个决定条目；无匹配时为 nil
}

// IntegrityDecision 是完整性门槛对单个写类位的判定。
type IntegrityDecision struct {
	Checked   bool       `json:"checked"`
	Passed    bool       `json:"passed"`
	TokenIL   IL         `json:"tokenIl"`
	ObjectIL  IL         `json:"objectIl"`
	NoWriteUp bool       `json:"noWriteUp"`
	Bit       Perm       `json:"bit"`
	Source    *SourceRef `json:"source,omitempty"` // 完整性标签来源（对象自身标签）
	Reason    string     `json:"reason"`
}

// BitResult 是单个权限位的完整裁定链。
type BitResult struct {
	Bit          Perm               `json:"bit"`
	BitName      string             `json:"bitName"`
	Normal       *StageResult       `json:"normal"`
	Restricted   *StageResult       `json:"restricted,omitempty"` // 无受限集时为 nil
	Integrity    *IntegrityDecision `json:"integrity,omitempty"`
	Final        Verdict            `json:"final"`
	FirstDecider *EntryTrace        `json:"firstDecider,omitempty"` // 有序 ACE 求值中该位的首个决定条目（含继承来源）
	Deciding     *EntryTrace        `json:"deciding,omitempty"`     // 产生最终裁定的决定条目（完整性门槛可能覆盖）
	IntegrityHit bool               `json:"integrityHit"`
	Reasons      []string           `json:"reasons,omitempty"`
}

// TraceACE 是有效序列中一条 ACE 的求值痕迹（含匹配情况）。
type TraceACE struct {
	ACE         *ACE      `json:"ace"`
	Source      SourceRef `json:"source"`
	Included    bool      `json:"included"`
	MatchAllow  bool      `json:"matchAllow"`  // 常规阶段：ACE 类型为 Allow 且主体命中常规允许集
	MatchDeny   bool      `json:"matchDeny"`   // 常规阶段：ACE 类型为 Deny 且主体命中常规拒绝集（含 deny-only）
	RMatchAllow bool      `json:"rMatchAllow"` // 受限阶段匹配（仅 DualPass）
	RMatchDeny  bool      `json:"rMatchDeny"`
	CoveredBits []Perm    `json:"coveredBits,omitempty"`
	DecidedBits []Perm    `json:"decidedBits,omitempty"`  // 常规阶段首决的位
	RDecided    []Perm    `json:"rDecidedBits,omitempty"` // 受限阶段首决的位
	Skipped     string    `json:"skipped,omitempty"`
}

// Decision 是一次请求的完整裁定结果。
type Decision struct {
	RequestID       string       `json:"requestId"`
	Target          string       `json:"target"`
	Seq             int64        `json:"seq"`
	TargetGen       int          `json:"targetGen"`
	RequestedMask   Perm         `json:"requestedMask"`
	NormalGrantMask Perm         `json:"normalGrantMask"`     // 常规阶段显式允许的位
	RestrictedGrant Perm         `json:"restrictedGrantMask"` // 受限阶段显式允许的位（无受限集时等于 AllPermBits 语义）
	DualPass        bool         `json:"dualPass"`
	AllowedMask     Perm         `json:"allowedMask"` // 最终放行的请求位
	FullAllow       bool         `json:"fullAllow"`   // 请求的所有位最终 Allow
	Bits            []*BitResult `json:"bits"`
	Sequence        []*TraceACE  `json:"sequence"`
	Warnings        []string     `json:"warnings,omitempty"`
}

// Bit 取某权限位的结果。
func (d *Decision) Bit(b Perm) *BitResult {
	for _, br := range d.Bits {
		if br.Bit == b {
			return br
		}
	}
	return nil
}

// Summary 生成一行人类可读摘要。
func (d *Decision) Summary() string {
	var parts []string
	for _, br := range d.Bits {
		dec := "-"
		if br.Deciding != nil && br.Deciding.ACE != nil {
			dec = br.Deciding.ACE.ID
		} else if br.IntegrityHit {
			dec = "IL-GATE"
		}
		parts = append(parts, fmt.Sprintf("%s=%s(%s)", br.BitName, br.Final, dec))
	}
	return fmt.Sprintf("%s -> allowed=0x%x [%s]", d.RequestID, uint32(d.AllowedMask), strings.Join(parts, " "))
}

// sortedSIDs 便于稳定输出。
func sortedSIDs(s []SID) []SID {
	out := append([]SID(nil), s...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
