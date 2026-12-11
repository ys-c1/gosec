// Package coredump 做核心转储与信息泄露判定。
//
// 事故模型：进程开着核心转储（dumpable=1、RLIMIT_CORE>0），堆里持有密钥材料；
// 每次崩溃内核都把整个地址空间写成 core 文件，一次事故就在磁盘上留下
// 300 份明文密钥。这里把“要不要转储”从调用点的布尔参数收敛成一份
// 不可变策略，并在敏感进程上真正落地内核侧的封堵：
//
//   - 策略判定由 Guard 完成：原子快照，判定 O(1)、零分配；
//   - 敏感进程一律拒绝转储，并关闭 PR_SET_DUMPABLE、RLIMIT_CORE 与
//     coredump_filter，内核不会写出任何含密钥的页；
//   - 转储目录不可写时按失败即关闭处理（拒绝转储），不会退化到
//     其它目录或默认策略；
//   - 策略更新整体原子发布，并发崩溃观测到的永远是完整一致的快照。
package coredump

// Policy 是转储策略。
//
// 字段语义与旧版保持一致，供只想做静态判定的调用方使用；
// 需要真正阻止内核写 core 的调用方请使用 FromPolicy + Guard。
type Policy struct {
	Enabled        bool
	ContainsSecret bool
	Path           string
}

// Leaks 判断是否会泄露敏感数据。
func Leaks(p Policy) bool {
	if !p.Enabled {
		return false
	}
	return p.ContainsSecret
}

// Safe 判断是否需要关闭。
func Safe(p Policy) bool { return !Leaks(p) }
