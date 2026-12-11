package privdrop

import (
	"fmt"
	"sort"
)

// 只降一半边界场景使用的组号段（避开事故组 1001 与 app 组 1000）。
const (
	// HalfKeepBase 是“保留半边”普通服务组的起点：2000, 2001, ...
	HalfKeepBase = 2000
	// HalfRevokeExtraBase 是撤销半边中除事故特权组 1001 外的特权组起点：
	// 3000, 3001, ...
	HalfRevokeExtraBase = 3000
)

// HalfPlan 描述“只降一半”边界上的一次精确分组：2n 个辅助组中，
// 恰好 n 个保留（keep）、n 个撤销（drop），两半无交集且并集为当前集合。
type HalfPlan struct {
	Current []int `json:"current"`
	Keep    []int `json:"keep"`
	Drop    []int `json:"drop"`
}

// HalfSize 返回每半边的组数 n（总组数 2n）。
func (p HalfPlan) HalfSize() int { return len(p.Keep) }

// SplitExactHalf 按 dropSet 把 current 切成保留/撤销两半。
//
// 边界语义（“只降一半”）：current 去重后必须能被二等分，且 dropSet 命中
// 的组恰好占一半；dropSet 中不允许出现 current 之外的 GID。任何不满足
// 恰好 1/2 的输入都返回 ErrNotHalf，而不是默默多删或少删。
// 返回的 keep/drop 均按 current 规范化（升序）后的顺序排列。
func SplitExactHalf(current []int, dropSet map[int]bool) (keep, drop []int, err error) {
	norm := append([]int(nil), current...)
	sort.Ints(norm)
	norm = dedupSorted(norm)

	for g := range dropSet {
		if !containsInt(norm, g) {
			return nil, nil, fmt.Errorf("%w: 撤销集合含当前组之外的 GID %d", ErrNotHalf, g)
		}
	}
	for _, g := range norm {
		if dropSet[g] {
			drop = append(drop, g)
		} else {
			keep = append(keep, g)
		}
	}
	if len(keep) != len(drop) || len(norm)%2 != 0 {
		return nil, nil, fmt.Errorf("%w: 当前 %d 组，保留 %d / 撤销 %d，不是恰好一半",
			ErrNotHalf, len(norm), len(keep), len(drop))
	}
	return keep, drop, nil
}

// BuildHalfScenario 构造“只降一半”边界场景：pairs=n 时共 2n 个辅助组，
// 保留半边为 n 个普通服务组 [2000, 2000+n)；撤销半边为 n 个特权组——
// 首个正是事故机密组 SecretGroupGID(1001)，其余为 [3000, 3000+n-1)。
//
// n=1 即最锋利的边界：只有两个组 [2000, 1001]，恰好撤掉一半（1001）、
// 保留一半（2000）。
func BuildHalfScenario(pairs int) (plan HalfPlan, policy Policy, target Target, files []SecretFile) {
	if pairs <= 0 {
		// 空集的 0/0 对半没有“降一半”的语义，交给 SplitExactHalf 裁决；
		// 这里仍给出空规划便于调用方统一处理。
		return HalfPlan{}, IncidentPolicy(), Target{UID: AppUID, GID: AppGID}, nil
	}
	keep := make([]int, 0, pairs)
	for i := 0; i < pairs; i++ {
		keep = append(keep, HalfKeepBase+i)
	}
	drop := make([]int, 0, pairs)
	drop = append(drop, SecretGroupGID)
	for i := 1; i < pairs; i++ {
		drop = append(drop, HalfRevokeExtraBase+i-1)
	}
	current := append(append([]int(nil), keep...), drop...)
	sort.Ints(current)

	privGroups := map[int]bool{RootGID: true}
	for _, g := range drop {
		privGroups[g] = true
	}
	policy = Policy{RootUID: RootUID, PrivilegedGroups: privGroups}
	target = Target{UID: AppUID, GID: AppGID, Groups: append([]int(nil), keep...)}

	// 两个对照文件：机密组文件（撤销半边，修复后必须拒绝）与
	// 保留普通组文件（root 属主、保留组属组 0640；修复后必须仍可经
	// 保留的辅助组读取——证明恰好减半、没有过度降权）。
	files = []SecretFile{
		{Name: "half-secret.dat", Owner: RootUID, Group: SecretGroupGID, Mode: 0o640},
		{Name: "half-kept-service.dat", Owner: RootUID, Group: keep[0], Mode: 0o640},
	}
	plan = HalfPlan{Current: current, Keep: append([]int(nil), keep...), Drop: append([]int(nil), drop...)}
	return plan, policy, target, files
}

// HalfDrop 从事故初始 root 凭据出发，执行“只降一半”的规范降权：
// setgroups 把辅助组完整替换为保留半边 keep，随后 setgid/setuid。
// 返回执行结果与独立复核结论。
func HalfDrop(pairs int) (*Result, Verification, Policy, Target, []SecretFile) {
	plan, policy, target, files := BuildHalfScenario(pairs)
	c := &Creds{UID: RootUID, GID: RootGID, Groups: append([]int(nil), plan.Current...), Caps: PrivilegedCaps()}
	c.NormalizeGroups()
	res, err := Drop(c, target)
	if err != nil && res == nil {
		res = &Result{OK: false, Err: err.Error()}
	}
	v := Verify(*c, target, policy, NewKernel())
	return res, v, policy, target, files
}

func dedupSorted(xs []int) []int {
	if len(xs) == 0 {
		return xs
	}
	w := 1
	for i := 1; i < len(xs); i++ {
		if xs[i] != xs[w-1] {
			xs[w] = xs[i]
			w++
		}
	}
	return xs[:w]
}

func containsInt(xs []int, v int) bool {
	i := sort.SearchInts(xs, v)
	return i < len(xs) && xs[i] == v
}
