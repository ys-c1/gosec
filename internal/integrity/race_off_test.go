//go:build !race

package integrity

// raceEnabled 标记测试二进制是否由 -race 构建。
// -race 下子进程的 RSS 主要由竞争检测器的影子内存决定，不能用于内存验收。
const raceEnabled = false
