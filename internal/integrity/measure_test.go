package integrity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// writeFile 在 dir 下写一个文件，自动建父目录。
func writeFile(t *testing.T, dir, rel string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("建目录失败: %v", err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatalf("写文件失败: %v", err)
	}
	return p
}

// shaOf 独立于被测实现计算期望摘要。
func shaOf(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

// checkContent 把报告里的摘要与实际文件内容逐条对账。
func checkContent(t *testing.T, root string, rep *Report) {
	t.Helper()
	for _, e := range rep.Entries {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(e.Path)))
		if err != nil {
			t.Fatalf("读回 %s 失败: %v", e.Path, err)
		}
		if got, want := e.Hex(), shaOf(data); got != want {
			t.Fatalf("%s 摘要与内容不一致: got %s want %s", e.Path, got, want)
		}
	}
}

// entriesMap 便于按键对账。
func entriesMap(rep *Report) map[string]string {
	m := make(map[string]string, len(rep.Entries))
	for _, e := range rep.Entries {
		m[e.Path] = e.Hex()
	}
	return m
}

// writeFixture 在 root 下建 files 个普通文件，内容由 sources 份不同的源文件
// 硬链接共享。硬链接保证每一条都是真实普通文件、真实读取与摘要，
// 同时把夹具体的创建成本压到亚秒级。
func writeFixture(t *testing.T, root string, files, sources int) {
	t.Helper()
	const (
		perFile = 8 << 10
		dirs    = 120
	)
	srcDir := filepath.Join(root, ".sources")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("建源目录: %v", err)
	}
	srcPaths := make([]string, sources)
	for i := range srcPaths {
		data := make([]byte, perFile)
		for j := range data {
			data[j] = byte(i*31 + j*7)
		}
		srcPaths[i] = writeFile(t, srcDir, fmt.Sprintf("v%03d", i), data)
	}

	perDir := files / dirs
	for d := 0; d < dirs; d++ {
		dp := filepath.Join(root, fmt.Sprintf("d%03d", d))
		if err := os.MkdirAll(dp, 0o755); err != nil {
			t.Fatalf("建目录: %v", err)
		}
		for i := 0; i < perDir; i++ {
			src := srcPaths[(d*perDir+i)%sources]
			if err := os.Link(src, filepath.Join(dp, fmt.Sprintf("f%04d", i))); err != nil {
				t.Fatalf("硬链接失败: %v", err)
			}
		}
	}
}

func TestMeasureDigestMatchesContent(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "empty", nil)
	writeFile(t, root, "one", []byte("x"))
	writeFile(t, root, "text.txt", []byte("hello world\n"))
	writeFile(t, root, "bin/blob.dat", bytes.Repeat([]byte{0x00, 0xff, 0x7f, 0x80}, 4096))
	writeFile(t, root, "large.bin", bytes.Repeat([]byte("0123456789abcdef"), 256*1024))

	rep, err := Measure(root, Options{})
	if err != nil {
		t.Fatalf("Measure: %v", err)
	}
	if !rep.OK() {
		t.Fatalf("不应有错误: %v", rep.Errors)
	}
	if len(rep.Entries) != 5 {
		t.Fatalf("应度量 5 个文件: %d", len(rep.Entries))
	}
	checkContent(t, root, rep)

	m := entriesMap(rep)
	if got := m["empty"]; got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("空文件摘要不对: %s", got)
	}
	if got := m["text.txt"]; got != shaOf([]byte("hello world\n")) {
		t.Fatalf("文本摘要不对: %s", got)
	}
	if got := entriesMap(rep)["text.txt"]; got != "a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447" {
		t.Fatalf("已知向量不对: %s", got)
	}

	// DigestFile 与批量路径必须给出同一答案。
	if got, err := DigestFile(filepath.Join(root, "text.txt")); err != nil || got != m["text.txt"] {
		t.Fatalf("DigestFile 与 Measure 不一致: %s %v", got, err)
	}
}

func TestMeasureSkipsNonRegularFiles(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "real/file", []byte("payload"))

	if err := os.Symlink(filepath.Join(root, "real/file"), filepath.Join(root, "link-to-file")); err != nil {
		t.Fatalf("建符号链接失败: %v", err)
	}
	if err := os.Symlink(root, filepath.Join(root, "real/loop")); err != nil {
		t.Fatalf("建链接环失败: %v", err)
	}
	if err := mkfifo(filepath.Join(root, "pipe"), 0o644); err != nil {
		t.Logf("跳过 FIFO 用例: %v", err)
	}

	rep, err := Measure(root, Options{Workers: 4})
	if err != nil {
		t.Fatalf("Measure: %v", err)
	}
	if len(rep.Entries) != 1 || rep.Entries[0].Path != "real/file" {
		t.Fatalf("只应度量普通文件 real/file: %+v", rep.Entries)
	}
}

func TestMeasureSingleFileBoundary(t *testing.T) {
	root := t.TempDir()
	content := bytes.Repeat([]byte("edge"), 1<<16)
	writeFile(t, root, "only.txt", content)

	// 单文件边界：worker 从 1 到远大于文件数的各种取值都必须给出同一结果，
	// 且不会因为 worker 多于文件而卡住或重复计数。
	want := shaOf(content)
	for _, workers := range []int{0, 1, 2, 8, 64, 1024} {
		rep, err := Measure(root, Options{Workers: workers})
		if err != nil {
			t.Fatalf("Workers=%d: %v", workers, err)
		}
		if rep.Workers != 1 {
			t.Fatalf("Workers=%d 时单文件目录只应启动 1 个 worker，实际 %d", workers, rep.Workers)
		}
		if len(rep.Entries) != 1 || rep.Entries[0].Path != "only.txt" || rep.Entries[0].Hex() != want {
			t.Fatalf("Workers=%d 结果不对: %+v", workers, rep.Entries)
		}
		if rep.Bytes != int64(len(content)) {
			t.Fatalf("Workers=%d 字节数不对: %d", workers, rep.Bytes)
		}
		if len(rep.Errors) != 0 {
			t.Fatalf("Workers=%d 不应有错误: %v", workers, rep.Errors)
		}
	}
}

func TestMeasureDeterministicAcrossConcurrency(t *testing.T) {
	root := t.TempDir()
	// 大小混合、目录嵌套、内容各异，制造真实的调度差异。
	for i := 0; i < 300; i++ {
		n := (i * 37) % 9000
		data := bytes.Repeat([]byte{byte(i), byte(i * 7)}, n/2+1)[:n]
		writeFile(t, root, fmt.Sprintf("d%02d/sub/f%03d.bin", i%17, i), data)
	}

	base, err := Measure(root, Options{Workers: 1})
	if err != nil {
		t.Fatalf("基准度量: %v", err)
	}
	checkContent(t, root, base)

	const rounds = 16
	var wg sync.WaitGroup
	results := make([]*Report, rounds)
	errs := make([]error, rounds)
	for i := 0; i < rounds; i++ {
		workers := 1 + (i*3)%12 // 交替不同并发度
		wg.Add(1)
		go func(i, workers int) {
			defer wg.Done()
			results[i], errs[i] = Measure(root, Options{Workers: workers})
		}(i, workers)
	}
	wg.Wait()

	for i, rep := range results {
		if errs[i] != nil {
			t.Fatalf("第 %d 轮度量失败: %v", i, errs[i])
		}
		if len(rep.Entries) != len(base.Entries) {
			t.Fatalf("第 %d 轮条目数 %d != %d", i, len(rep.Entries), len(base.Entries))
		}
		// 并发观测到的路径与摘要必须与串行基准逐条一致、顺序一致。
		if !reflect.DeepEqual(rep.Entries, base.Entries) {
			t.Fatalf("第 %d 轮结果与串行基准不一致（共 %d 条）", i, len(base.Entries))
		}
		if rep.Bytes != base.Bytes {
			t.Fatalf("第 %d 轮字节数 %d != %d", i, rep.Bytes, base.Bytes)
		}
	}
}

func TestMeasureRecordsUnreadableFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 无视读权限，无法构造读失败")
	}
	root := t.TempDir()
	writeFile(t, root, "good.txt", []byte("ok"))
	bad := writeFile(t, root, "locked.txt", []byte("secret"))
	if err := os.Chmod(bad, 0); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(bad, 0o644) })

	rep, err := Measure(root, Options{})
	if err != nil {
		t.Fatalf("单个文件读失败不应让整轮失败: %v", err)
	}
	if rep.OK() {
		t.Fatal("读失败必须显式记录，不能静默跳过")
	}
	if len(rep.Errors) != 1 || rep.Errors[0].Path != "locked.txt" {
		t.Fatalf("错误记录不对: %v", rep.Errors)
	}
	if len(rep.Entries) != 1 || rep.Entries[0].Path != "good.txt" {
		t.Fatalf("其余文件仍应完成度量: %+v", rep.Entries)
	}
}

// TestMeasureWorkerCap 固定并发上限：单轮启动的 worker 不超过配置值，
// 也不会因文件多而无限增长。
func TestMeasureWorkerCap(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 2000; i++ {
		writeFile(t, root, fmt.Sprintf("f%04d", i), bytes.Repeat([]byte{byte(i)}, 2048))
	}
	for _, max := range []int{1, 3, 7, 32} {
		rep, err := Measure(root, Options{Workers: max})
		if err != nil {
			t.Fatalf("Workers=%d: %v", max, err)
		}
		if rep.Workers > max {
			t.Fatalf("Workers=%d 实际启动 %d 个，超过上限", max, rep.Workers)
		}
		if len(rep.Entries) != 2000 {
			t.Fatalf("Workers=%d 条目数 %d", max, len(rep.Entries))
		}
	}
}

func TestMeasureRejectsNonDirRoot(t *testing.T) {
	root := t.TempDir()
	p := writeFile(t, root, "file", []byte("x"))
	if _, err := Measure(p, Options{}); err == nil {
		t.Fatal("根不是目录应返回错误")
	}
	if _, err := Measure(filepath.Join(root, "missing"), Options{}); err == nil {
		t.Fatal("根不存在应返回错误")
	}
}

// TestMeasure120kUnder10s 是验收主用例：12 万个文件的目录树一轮度量。
//
// 用硬链接共享少量源文件内容，保证 12 万个真实普通文件、真实读取与摘要，
// 同时把磁盘创建时间压到亚秒级；源文件内容各不相同，摘要需逐文件计算。
func TestMeasure120kUnder10s(t *testing.T) {
	if testing.Short() {
		t.Skip("short 模式跳过 12 万文件用例")
	}
	const (
		files   = 120000
		sources = 128
	)
	root := t.TempDir()
	writeFixture(t, root, files, sources)

	rep, err := Measure(root, Options{})
	if err != nil {
		t.Fatalf("Measure: %v", err)
	}
	if len(rep.Entries) != files+sources {
		t.Fatalf("应度量 %d 个文件: %d", files+sources, len(rep.Entries))
	}
	if !rep.OK() {
		t.Fatalf("不应有错误: %v", rep.Errors)
	}
	if rep.Elapsed > 10*time.Second {
		t.Fatalf("12 万文件一轮度量超过 10 秒: %v", rep.Elapsed)
	}
	if rep.Workers < 2 {
		t.Fatalf("12 万文件应启用并行度量，实际 worker=%d", rep.Workers)
	}
	t.Logf("12 万文件（另 %d 个源文件）一轮度量: %v，读取 %d 字节", sources, rep.Elapsed, rep.Bytes)

	// 摘要与实际内容一致：抽验首/中/尾与源文件覆盖的每个内容分组。
	m := entriesMap(rep)
	for _, rel := range []string{"d000/f0000", "d060/f0050", "d119/f0999", ".sources/v000", ".sources/v127"} {
		want, err := DigestFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("DigestFile %s: %v", rel, err)
		}
		if m[rel] != want {
			t.Fatalf("%s 摘要不一致: %s != %s", rel, m[rel], want)
		}
	}

	// 存活堆：保留整份报告（12 万条路径+32 字节摘要）时应在 32MB 内。
	// 报告必须真的活着才能算“常驻”，因此 KeepAlive 放在读堆之后。
	// 进程 RSS 见 TestMeasureResidentMemorySubprocess。
	runtime.GC()
	live := heapAllocBytes()
	runtime.KeepAlive(rep)
	t.Logf("保留完整报告时存活堆: %.2f MiB（GOMAXPROCS=%d）", float64(live)/(1<<20), runtime.GOMAXPROCS(0))
	if live > 32<<20 {
		t.Fatalf("存活堆超过 32MB: %.2f MiB", float64(live)/(1<<20))
	}
}

func heapAllocBytes() uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// procStatusKB 读 /proc/self/status 中的 kB 字段（如 VmRSS、VmHWM）；
// 非 Linux 返回 0。
func procStatusKB(field string) uint64 {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, field+":") {
			var kb uint64
			if _, err := fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(line, field+":")), "%d", &kb); err == nil {
				return kb
			}
		}
	}
	return 0
}

func BenchmarkMeasureSmallTree(b *testing.B) {
	root := b.TempDir()
	for i := 0; i < 200; i++ {
		data := bytes.Repeat([]byte{byte(i)}, 4096)
		p := filepath.Join(root, fmt.Sprintf("f%03d", i))
		if err := os.WriteFile(p, data, 0o644); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Measure(root, Options{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDigestFile(b *testing.B) {
	p := filepath.Join(b.TempDir(), "f")
	if err := os.WriteFile(p, bytes.Repeat([]byte("0123456789abcdef"), 1<<16), 0o644); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(int64(1 << 20))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := DigestFile(p); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkMeasure120k 便于在交付报告里复测一轮耗时；默认不随 go test 运行。
func BenchmarkMeasure120k(b *testing.B) {
	if testing.Short() {
		b.Skip("short 模式跳过")
	}
	root := b.TempDir()
	src := filepath.Join(root, ".src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		b.Fatal(err)
	}
	const sources = 128
	srcs := make([]string, sources)
	for i := range srcs {
		data := make([]byte, 8<<10)
		for j := range data {
			data[j] = byte(i + j)
		}
		p := filepath.Join(src, fmt.Sprintf("v%03d", i))
		if err := os.WriteFile(p, data, 0o644); err != nil {
			b.Fatal(err)
		}
		srcs[i] = p
	}
	const dirs = 120
	for d := 0; d < dirs; d++ {
		dp := filepath.Join(root, fmt.Sprintf("d%03d", d))
		if err := os.MkdirAll(dp, 0o755); err != nil {
			b.Fatal(err)
		}
		for i := 0; i < 1000; i++ {
			if err := os.Link(srcs[(d*1000+i)%sources], filepath.Join(dp, fmt.Sprintf("f%04d", i))); err != nil {
				b.Fatal(err)
			}
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := Measure(root, Options{})
		if err != nil {
			b.Fatal(err)
		}
		if len(rep.Entries) != 120000+sources {
			b.Fatalf("条目数 %d", len(rep.Entries))
		}
	}
}
