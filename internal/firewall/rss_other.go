//go:build !linux

package firewall

// RSSBytes 在非 Linux 平台返回 ok=false，内存验收由 Linux 验收命令承担。
func RSSBytes() (rss, hwm uint64, ok bool) {
	return 0, 0, false
}
