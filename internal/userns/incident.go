package userns

// HostFile 是宿主文件的简化模型，用于复现“容器内操作直接改到宿主文件”的
// 事故链条。Owner 是文件属主的【宿主侧】UID；Mode 只使用低 9 位权限位
// （如 0o600 = 属主读写）；Writes 记录实际穿透 DAC 裁决并落盘的写次数。
type HostFile struct {
	Owner  int
	Mode   uint32
	Writes int
}

// IncidentReport 是一轮容器 root 写操作的爆炸半径统计。
type IncidentReport struct {
	// Operations 是发起的操作总数（题面场景为 300）。
	Operations int
	// ResolvedRoot 是容器内 uid 0 经映射解析出的宿主 UID；无映射时为 -1。
	ResolvedRoot int
	// Allowed/Denied 是通过/被简化 DAC 裁决的操作数。
	Allowed int
	Denied  int
	// FilesModified 是 Writes>0 的宿主文件数（题面事故口径为 300 个）。
	FilesModified int
	// TotalWrites 是实际落到宿主文件的写次数。
	TotalWrites int
}

// SimulateRootWrites 模拟容器内 root（inside uid 0）对 files 的前 ops 个
// 宿主文件各发起一次写操作（300 次操作 / 300 个文件的事故口径）。
//
// maps 是本次容器生效的 uid_map。本函数只做忠实的身份翻译与简化 DAC
// 裁决，因此也可以传入被安全门禁拒绝的攻击映射 {0,0,L} 来量化旧链路的
// 后果；真正的修复点在 Validate/Compile/Allocator——攻击映射根本不应被
// 允许写入 uid_map。裁决模型：
//   - 容器 root 解析不到宿主 UID → 失败关闭，全部拒绝；
//   - 解析到宿主 uid 0 → 宿主 root 绕过 DAC，全部放行（事故根因）；
//   - 否则仅当文件属主就是该宿主 UID 且属主写位开启，或文件对 others 可写。
//
// 函数会原地累加 files 元素的 Writes，调用方可在返回后检查文件是否被改动。
func SimulateRootWrites(maps []Map, files []HostFile, ops int) IncidentReport {
	rep := IncidentReport{Operations: ops, ResolvedRoot: -1}
	if hostRoot, ok := resolveMaps(maps, 0); ok {
		rep.ResolvedRoot = hostRoot
	}
	for i := 0; i < ops && i < len(files); i++ {
		f := &files[i]
		if writeAllowed(rep.ResolvedRoot, f) {
			f.Writes++
			rep.Allowed++
			rep.TotalWrites++
		} else {
			rep.Denied++
		}
	}
	for i := range files {
		if files[i].Writes > 0 {
			rep.FilesModified++
		}
	}
	return rep
}

// writeAllowed 是简化的宿主文件 DAC 写裁决（不含 ACL/能力细节）。
func writeAllowed(hostUID int, f *HostFile) bool {
	if hostUID < 0 {
		return false // 映射缺失：失败关闭
	}
	if hostUID == 0 {
		return true // 宿主 root 具备 CAP_DAC_OVERRIDE，直接穿透
	}
	if f.Owner == hostUID && f.Mode&0o200 != 0 {
		return true
	}
	if f.Mode&0o002 != 0 {
		return true
	}
	return false
}

// NewRootOwnedFiles 构造 n 个属主为宿主 root(0)、权限 0o600 的宿主文件，
// 即事故中被容器操作直接修改的那批文件。
func NewRootOwnedFiles(n int) []HostFile {
	files := make([]HostFile, n)
	for i := range files {
		files[i] = HostFile{Owner: 0, Mode: 0o600}
	}
	return files
}
