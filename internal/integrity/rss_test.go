package integrity

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestMeasureResidentMemorySubprocess 在独立进程里度量 12 万文件，测进程 RSS。
//
// 同进程测试里夹具创建会先把堆撑大，之后 Measure 只是在复用已经 mmap 过的
// 页面，RSS 增量会被夹具噪声污染。这里让父进程建夹具，子进程只做度量，
// 子进程的 RSS 才是本功能真实的常驻内存。
func TestMeasureResidentMemorySubprocess(t *testing.T) {
	if testing.Short() {
		t.Skip("short 模式跳过子进程 RSS 用例")
	}
	if raceEnabled {
		t.Skip("-race 构建下竞争检测器自带约 80MB 影子内存，RSS 口径不适用；请用 go test（不带 -race）跑本用例")
	}
	if os.Getenv("MEMENTO_RSS_CHILD") == "1" {
		t.Skip("子进程模式由父进程驱动")
	}

	root := t.TempDir()
	const (
		files   = 120000
		sources = 128
	)
	writeFixture(t, root, files, sources)

	cmd := exec.Command(os.Args[0], "-test.run=^TestMeasureRSSChild$", "-test.v")
	cmd.Env = append(os.Environ(),
		"MEMENTO_RSS_CHILD=1",
		"MEMENTO_RSS_ROOT="+root,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("子进程失败: %v\n%s", err, out)
	}

	stats := parseChildStats(t, string(out))
	t.Logf("子进程度量: workers=%d 耗时=%s 文件=%d 字节=%d 存活堆=%.2f MiB RSS=%.2f MiB 峰值 RSS=%.2f MiB",
		stats.workers, time.Duration(stats.elapsed).Round(time.Millisecond), stats.entries, stats.bytes,
		stats.heapMiB, float64(stats.rssKB)/1024, float64(stats.hwmKB)/1024)

	if stats.elapsed > 10e9 {
		t.Fatalf("子进程一轮度量超过 10 秒: %v", stats.elapsed)
	}
	if stats.entries != files+sources {
		t.Fatalf("子进程应度量 %d 个文件: %d", files+sources, stats.entries)
	}
	if stats.rssKB > 32*1024 {
		t.Fatalf("子进程 RSS 超过 32MB: %.2f MiB", float64(stats.rssKB)/1024)
	}
	if stats.hwmKB > 32*1024 {
		t.Fatalf("子进程峰值 RSS 超过 32MB: %.2f MiB", float64(stats.hwmKB)/1024)
	}
	if stats.heapMiB > 32 {
		t.Fatalf("子进程存活堆超过 32MB: %.2f MiB", stats.heapMiB)
	}
}

// TestMeasureRSSChild 是子进程入口；只有父进程带上环境变量时才会真正执行。
func TestMeasureRSSChild(t *testing.T) {
	if os.Getenv("MEMENTO_RSS_CHILD") != "1" {
		t.Skip("仅由 TestMeasureResidentMemorySubprocess 以子进程方式调用")
	}
	root := os.Getenv("MEMENTO_RSS_ROOT")
	if root == "" {
		t.Fatal("缺少 MEMENTO_RSS_ROOT")
	}

	runtime.GC()
	debug.FreeOSMemory()
	baseRSS := procStatusKB("VmRSS")

	rep, err := Measure(root, Options{})
	if err != nil {
		t.Fatalf("Measure: %v", err)
	}

	runtime.GC()
	debug.FreeOSMemory()

	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	fmt.Printf("RSSCHILD elapsed_ns=%d entries=%d bytes=%d workers=%d heap_bytes=%d base_rss_kb=%d rss_kb=%d hwm_kb=%d\n",
		rep.Elapsed.Nanoseconds(), len(rep.Entries), rep.Bytes, rep.Workers,
		m.HeapAlloc, baseRSS, procStatusKB("VmRSS"), procStatusKB("VmHWM"))
	runtime.KeepAlive(rep)
}

type childStats struct {
	elapsed int64
	entries int
	bytes   int64
	workers int
	heapMiB float64
	baseRSS uint64
	rssKB   uint64
	hwmKB   uint64
}

func parseChildStats(t *testing.T, out string) childStats {
	t.Helper()
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		i := strings.Index(line, "RSSCHILD ")
		if i < 0 {
			continue
		}
		var s childStats
		var heapBytes uint64
		for _, field := range strings.Fields(line[i+len("RSSCHILD "):]) {
			k, v, ok := strings.Cut(field, "=")
			if !ok {
				continue
			}
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				t.Fatalf("解析子进程字段 %q 失败: %v", field, err)
			}
			switch k {
			case "elapsed_ns":
				s.elapsed = n
			case "entries":
				s.entries = int(n)
			case "bytes":
				s.bytes = n
			case "workers":
				s.workers = int(n)
			case "heap_bytes":
				heapBytes = uint64(n)
			case "base_rss_kb":
				s.baseRSS = uint64(n)
			case "rss_kb":
				s.rssKB = uint64(n)
			case "hwm_kb":
				s.hwmKB = uint64(n)
			}
		}
		s.heapMiB = float64(heapBytes) / (1 << 20)
		if s.entries == 0 || s.rssKB == 0 {
			t.Fatalf("子进程输出不完整: %s", line)
		}
		return s
	}
	t.Fatalf("子进程没有输出 RSSCHILD 行:\n%s", out)
	return childStats{}
}
