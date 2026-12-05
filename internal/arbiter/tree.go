package arbiter

import (
	"fmt"
	"sort"
)

// Tree 是某一时刻的权限树状态（对象表 + 稳定顺序）。
// 事件溯源时由 Case.SnapshotAt 折叠事件得到；规模基准直接构建两份 Tree 做前后对比。
type Tree struct {
	Name    string             `json:"name"`
	Objects map[string]*Object `json:"objects"`
	Order   []string           `json:"order"` // 构建顺序，保证输出稳定
}

// NewTree 创建空树。
func NewTree(name string) *Tree {
	return &Tree{Name: name, Objects: map[string]*Object{}}
}

// AddObject 加入对象并按给定顺序登记；重复 ID 报错。
func (t *Tree) AddObject(o *Object) error {
	if o == nil || o.ID == "" {
		return fmt.Errorf("object id empty")
	}
	if _, exists := t.Objects[o.ID]; exists {
		return fmt.Errorf("duplicate object id %q", o.ID)
	}
	if o.ACL == nil {
		o.ACL = []*ACE{}
	}
	for i, a := range o.ACL {
		if a.Order == 0 && a.ID != "" {
			a.Order = i
		}
	}
	t.Objects[o.ID] = o
	t.Order = append(t.Order, o.ID)
	return nil
}

// MustAdd 是 AddObject 的 panic 版本（仅用于合成夹具构建）。
func (t *Tree) MustAdd(o *Object) *Tree {
	if err := t.AddObject(o); err != nil {
		panic(err)
	}
	return t
}

// Get 取对象；不存在返回错误。
func (t *Tree) Get(id string) (*Object, error) {
	o, ok := t.Objects[id]
	if !ok {
		return nil, fmt.Errorf("object %q not found", id)
	}
	return o, nil
}

// Clone 深拷贝树（含 ACL），供事件折叠与纠正试应用使用。
func (t *Tree) Clone() *Tree {
	c := &Tree{Name: t.Name, Objects: make(map[string]*Object, len(t.Objects)), Order: append([]string(nil), t.Order...)}
	for id, o := range t.Objects {
		co := *o
		co.ACL = make([]*ACE, len(o.ACL))
		for i, a := range o.ACL {
			if a == nil {
				continue
			}
			ca := *a
			co.ACL[i] = &ca
		}
		c.Objects[id] = &co
	}
	return c
}

// ScopedACE 是有效序列中的一条 ACE 及其解析出的继承来源。
type ScopedACE struct {
	ACE       *ACE
	Source    *Object // ACE 物理定义所在对象
	Depth     int     // 距目标的代数：0 表示目标自身
	Inherited bool
}

// matchesInheritKind 报告 ACE 的继承层级是否匹配某路径节点的种类。
// OI 对应叶子（文件/对象），CI 对应容器（目录）；两者可同时置位。
func matchesInheritKind(a *ACE, k Kind) bool {
	switch k {
	case KindLeaf:
		return a.Flags.Has(FlagOI)
	case KindContainer:
		return a.Flags.Has(FlagCI)
	default:
		return false
	}
}

// reachesTarget 判定定义在 source（目标的 depth 代祖先）上的 ACE 是否沿路径
// path（path[0]=目标，path[depth]=source）传播到目标。
//
// 规则（本裁定器的合成规范）：
//   - 没有 OI/CI 的 ACE 不可继承（depth>0 时排除）；
//   - 传播路径上每个子节点都必须被 OI/CI 匹配（继承副本携带同样的层级标志逐跳下传）；
//   - NP（NO_PROPAGATE）时只允许到达直接子级（depth==1）。
func aceReachesTarget(a *ACE, path []*Object, depth int) bool {
	if depth == 0 {
		return !a.Flags.Has(FlagIO) // 仅继承 ACE 不作用于持有者自身
	}
	if !a.Flags.Has(FlagOI) && !a.Flags.Has(FlagCI) {
		return false
	}
	if a.Flags.Has(FlagNP) && depth != 1 {
		return false
	}
	// path[0..depth-1] 是从目标到 source 直接子级的全部途经节点。
	for i := 0; i < depth; i++ {
		if !matchesInheritKind(a, path[i].Kind) {
			return false
		}
	}
	return true
}

// EffectiveSequence 构造目标对象的有序有效 ACE 序列：
// 目标自身显式 ACE（存储顺序，过滤 IO）→ 父 → 祖父 …（每祖先内部按存储顺序）。
// 遇到 Protected 对象时，在收录其自身 ACE 后截断更上层的继承链。
func (t *Tree) EffectiveSequence(targetID string) ([]ScopedACE, error) {
	target, err := t.Get(targetID)
	if err != nil {
		return nil, err
	}
	var seq []ScopedACE
	// path[0] = 目标；向上行走时追加，path[d] 为当前祖先。
	path := []*Object{target}
	cur := target
	depth := 0
	for {
		for _, a := range cur.ACL {
			if a == nil {
				continue
			}
			if !aceReachesTarget(a, path, depth) {
				continue
			}
			seq = append(seq, ScopedACE{
				ACE:       a,
				Source:    cur,
				Depth:     depth,
				Inherited: depth > 0,
			})
		}
		// 继承保护：本对象的 DACL 不再从父级继承，链在此截断
		// （本对象自己的显式 ACE 仍可继续向其后代传播）。
		if cur.Protected {
			break
		}
		if cur.Parent == "" {
			break
		}
		parent, ok := t.Objects[cur.Parent]
		if !ok {
			return nil, fmt.Errorf("object %q references missing parent %q", cur.ID, cur.Parent)
		}
		cur = parent
		depth++
		path = append(path, cur)
	}
	return seq, nil
}

// AncestorChain 返回从目标到根的对象链（含目标）。
func (t *Tree) AncestorChain(targetID string) ([]*Object, error) {
	target, err := t.Get(targetID)
	if err != nil {
		return nil, err
	}
	var chain []*Object
	cur := target
	seen := map[string]bool{}
	for cur != nil {
		if seen[cur.ID] {
			return nil, fmt.Errorf("parent cycle at %q", cur.ID)
		}
		seen[cur.ID] = true
		chain = append(chain, cur)
		if cur.Parent == "" {
			break
		}
		p, ok := t.Objects[cur.Parent]
		if !ok {
			return nil, fmt.Errorf("object %q references missing parent %q", cur.ID, cur.Parent)
		}
		cur = p
	}
	return chain, nil
}

// SubtreeIDs 返回以 rootID 为根的子树全部对象 ID（按 Tree.Order 中出现顺序）。
func (t *Tree) SubtreeIDs(rootID string) []string {
	children := map[string][]string{}
	for _, id := range t.Order {
		o := t.Objects[id]
		if o.Parent != "" {
			children[o.Parent] = append(children[o.Parent], id)
		}
	}
	var out []string
	var walk func(string)
	walk = func(id string) {
		out = append(out, id)
		for _, c := range children[id] {
			walk(c)
		}
	}
	walk(rootID)
	return out
}

// SortedIDs 返回排序后的对象 ID（测试与稳定输出用）。
func (t *Tree) SortedIDs() []string {
	out := append([]string(nil), t.Order...)
	sort.Strings(out)
	return out
}
