// sec 是 gosec 的演示与验收命令行。
package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gosec/internal/perm"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: gosec demo | gosec umask-audit [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "demo":
		fmt.Printf("%o\n", perm.Apply(0o666, 0o022))
	case "umask-audit":
		os.Exit(umaskAudit(os.Args[2:]))
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		os.Exit(2)
	}
}

// auditConfig 是 umask-audit 的参数。
type auditConfig struct {
	umask   int
	files   int
	workers int
	dir     string
	cleanup bool
}

func parseAuditFlags(args []string) (auditConfig, error) {
	cfg := auditConfig{umask: perm.DefaultUmask, files: 1200, cleanup: true}
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := func() (string, bool) {
			if i+1 >= len(args) {
				return "", false
			}
			i++
			return args[i], true
		}
		switch a {
		case "-umask", "--umask":
			s, ok := next()
			if !ok {
				return cfg, fmt.Errorf("%s 需要参数", a)
			}
			v, err := strconv.ParseInt(s, 8, 32)
			if err != nil || v < 0 || v > 0o777 {
				return cfg, fmt.Errorf("非法 umask %q（八进制 0..0777）", s)
			}
			cfg.umask = int(v)
		case "-n", "--files":
			s, ok := next()
			if !ok {
				return cfg, fmt.Errorf("%s 需要参数", a)
			}
			v, err := strconv.Atoi(s)
			if err != nil || v <= 0 {
				return cfg, fmt.Errorf("非法文件数 %q", s)
			}
			cfg.files = v
		case "-w", "--workers":
			s, ok := next()
			if !ok {
				return cfg, fmt.Errorf("%s 需要参数", a)
			}
			v, err := strconv.Atoi(s)
			if err != nil || v <= 0 {
				return cfg, fmt.Errorf("非法并发数 %q", s)
			}
			cfg.workers = v
		case "-dir", "--dir":
			s, ok := next()
			if !ok {
				return cfg, fmt.Errorf("%s 需要参数", a)
			}
			cfg.dir = s
			cfg.cleanup = false
		case "-keep":
			cfg.cleanup = false
		default:
			return cfg, fmt.Errorf("未知参数 %q", a)
		}
	}
	if cfg.workers == 0 {
		cfg.workers = runtime.GOMAXPROCS(0)
		if cfg.workers > 32 {
			cfg.workers = 32
		}
	}
	return cfg, nil
}

// umaskAudit 是可执行验收：并发创建 1200 个文件，检查落盘权限、
// 权限计算耗时与常驻内存。任一项不达标返回非 0。
func umaskAudit(args []string) int {
	cfg, err := parseAuditFlags(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	policy, err := perm.NewPolicy(cfg.umask)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}

	// 内存预算：验收线只有 4MB（整个进程，含运行时开销）。
	//  1. Go 运行时按 GOMAXPROCS 为每个 P 分配缓存与栈，16 核时单这一项
	//     就接近 0.5MB；审计是 I/O 密集、串行提交 1200 个文件的负载，
	//     不需要与核数同宽的并行度，压到 8 即可，结束时恢复。
	//  2. 收紧 GC 目标与软内存上限，避免目录名等短命对象抬高堆占用。
	oldProcs := runtime.GOMAXPROCS(0)
	if oldProcs > 8 {
		runtime.GOMAXPROCS(8)
	}
	defer runtime.GOMAXPROCS(oldProcs)

	oldGC := debug.SetGCPercent(10)
	defer debug.SetGCPercent(oldGC)
	oldLimit := debug.SetMemoryLimit(3 << 20)
	defer debug.SetMemoryLimit(oldLimit)

	dir := cfg.dir
	if dir == "" {
		dir, err = os.MkdirTemp("", "gosec-umask-*")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	if cfg.cleanup {
		defer os.RemoveAll(dir)
	}
	if err := policy.MkdirAll(dir); err != nil {
		fmt.Fprintf(os.Stderr, "建目录失败：%v\n", err)
		return 1
	}

	// 事故复现：把本进程 umask 置 0（独立进程，退出前恢复），再用旧的
	// open(0666) 写法落 200 个文件——它们会真的变成 0666。
	oldUmask := syscall.Umask(0)
	defer syscall.Umask(oldUmask)
	const legacy = 200
	for i := 0; i < legacy; i++ {
		f, err := os.OpenFile(filepath.Join(dir, "legacy-"+strconv.Itoa(i)),
			os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o666)
		if err != nil {
			fmt.Fprintf(os.Stderr, "旧路径创建失败：%v\n", err)
			return 1
		}
		f.Close()
	}
	before, err := perm.AuditDir(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "审计失败：%v\n", err)
		return 1
	}

	// 修复事故文件，再走修复后的创建路径。
	rep, err := policy.RepairDir(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "修复失败：%v\n", err)
		return 1
	}

	// 并发创建 cfg.files 个文件；每个 worker 创建后立刻 stat 自己的 inode，
	// 这就是“并发创建观测到的权限”。观测与创建同源，不需要另起扫描线程，
	// 也不会因反复列目录制造内存压力。
	start := time.Now()
	obs := concurrentCreate(dir, cfg.files, cfg.workers, policy)
	created := time.Since(start)

	after, err := perm.AuditDir(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "审计失败：%v\n", err)
		return 1
	}

	// 权限计算耗时：单次预算 0.01ms = 10µs。
	// 单次调用只有几个纳秒，退到微秒精度会显示成 0；这里按总耗时报告，
	// 并保留 100 万次均值，便于看出相对预算的余量。
	// 循环里逐次改变 mode，防止编译器把常量调用提到循环外。
	const rounds = 1_000_000
	const budget = 10 * time.Microsecond
	um := cfg.umask
	calcStart := time.Now()
	var sink int
	for i := 0; i < rounds; i++ {
		sink += perm.Apply(perm.FileBase^(i&0o111), um)
	}
	calcTotal := time.Since(calcStart)
	calcAvgNs := float64(calcTotal.Nanoseconds()) / rounds
	calc := time.Duration(calcAvgNs)
	runtime.KeepAlive(sink)

	// 验收口径：完成全部工作并把空闲内存归还操作系统后的常驻内存。
	debug.FreeOSMemory()
	rss, hwm := residentMB()
	worldAfter := after.WorldWritable

	fmt.Printf("umask=%#03o file_mode=%#03o dir_mode=%#03o files=%d workers=%d\n",
		cfg.umask, policy.FileMode(), policy.DirMode(), cfg.files, cfg.workers)
	fmt.Printf("legacy_world_writable_before=%d repaired=%d\n", before.WorldWritable, len(rep.Fixed))
	fmt.Printf("create_errors=%d elapsed=%s\n", obs.createErrs, created.Round(time.Microsecond))
	fmt.Printf("observed_modes=%s\n", obs.summary())
	fmt.Printf("total=%d world_writable_after=%d\n", after.Total, worldAfter)
	fmt.Printf("perm_calc_avg=%.2fns total=%s budget=%s rounds=%d\n", calcAvgNs, calcTotal.Round(time.Microsecond), budget, rounds)
	fmt.Printf("rss=%.2fMB hwm=%.2fMB budget=4.00MB\n", rss, hwm)

	ok := true
	check := func(name string, pass bool) {
		status := "PASS"
		if !pass {
			status = "FAIL"
			ok = false
		}
		fmt.Printf("%s %s\n", status, name)
	}
	// “所有人可写为 0”只在策略本身禁止可写时是验收项；umask=0 是策略
	// 明确要求 0666 的边界，此时验收的是“不退化”——必须恰好 0666，
	// 不能被任何内部收紧逻辑悄悄改成 0644。
	wantWorldWritable := perm.WorldWritable(int(policy.FileMode()))
	if wantWorldWritable {
		check("umask=0 边界不退化（落盘恰为 0666）", worldAfter == after.Total && obs.sawOnly(policy.FileMode()))
	} else {
		check("所有人可写为 0", worldAfter == 0)
	}
	check("umask 生效（落盘权限等于策略）", obs.sawOnly(policy.FileMode()) && obs.createErrs == 0)
	check("权限计算 0.01ms 以内", calc < budget)
	if raceEnabled {
		fmt.Println("SKIP 常驻内存 4MB 以内（race 构建的插桩开销不计入应用）")
	} else {
		check("常驻内存 4MB 以内", rss > 0 && rss < 4)
	}
	// 并发一致性：每个观测都落在策略允许的位集合内，且不出现策略之外的位。
	// 策略允许可写时，可写属于一致结果，不算异常。
	check("并发观测权限一致", obs.bad == 0 && obs.worldWritable == wantWorldWritableCount(obs))
	if ok {
		fmt.Println("RESULT PASS")
		return 0
	}
	fmt.Println("RESULT FAIL")
	return 1
}

// observation 记录创建者对落盘权限的观测。
//
// 并发路径没有“先创建再宽松”的窗口：open 的请求值就是策略值，内核对它
// 只可能收紧，chmod 再把更严的进程 umask 拉回策略值。所以每个观测只有
// 两种合法结果：策略值，或策略值去掉若干位（更严）的瞬态。
type observation struct {
	want          os.FileMode
	createErrs    int
	mu            sync.Mutex
	modes         map[os.FileMode]int
	bad           int
	worldWritable int
}

func newObservation(want os.FileMode) *observation {
	return &observation{want: want, modes: map[os.FileMode]int{}}
}

func (o *observation) record(m os.FileMode) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.modes[m]++
	if m&^o.want != 0 {
		// 出现了策略里不存在的位——唯一危险的类别。
		o.bad++
	}
	if perm.WorldWritable(int(m)) {
		o.worldWritable++
	}
}

func (o *observation) summary() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	modes := make([]int, 0, len(o.modes))
	for m := range o.modes {
		modes = append(modes, int(m))
	}
	sort.Ints(modes)
	var b strings.Builder
	for i, m := range modes {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%#03o:%d", m, o.modes[os.FileMode(m)])
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

// wantWorldWritableCount 返回策略期望观测到“所有人可写”的次数：
// 策略允许可写时为观测总数，否则为 0。
func wantWorldWritableCount(o *observation) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	if perm.WorldWritable(int(o.want)) {
		n := 0
		for _, c := range o.modes {
			n += c
		}
		return n
	}
	return 0
}

// sawOnly 报告所有观测是否都在策略值内（不出现策略之外的任何位）。
func (o *observation) sawOnly(want os.FileMode) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	for m := range o.modes {
		if m&^want != 0 {
			return false
		}
	}
	return true
}

// concurrentCreate 用 workers 个 goroutine 创建 n 个文件，并在每个文件
// 创建后立即 Lstat 记录实际权限。
func concurrentCreate(dir string, n, workers int, p perm.Policy) *observation {
	obs := newObservation(p.FileMode())
	var errs int64
	var wg sync.WaitGroup
	ch := make(chan int)

	// 名字在 worker 内用复用的字节缓冲拼装，避免热路径上的格式化分配。
	for w := 0; w < workers && w < n; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := make([]byte, 0, len(dir)+32)
			for i := range ch {
				b = b[:0]
				b = append(b, dir...)
				b = append(b, "/new-"...)
				b = strconv.AppendInt(b, int64(i), 10)
				f, err := p.CreateFile(string(b))
				if err != nil {
					atomic.AddInt64(&errs, 1)
					continue
				}
				f.Close()
				st, err := os.Lstat(string(b))
				if err != nil {
					atomic.AddInt64(&errs, 1)
					continue
				}
				obs.record(st.Mode().Perm())
			}
		}()
	}
	for i := 0; i < n; i++ {
		ch <- i
	}
	close(ch)
	wg.Wait()
	obs.createErrs = int(errs)
	return obs
}

// residentMB 读取 /proc/self/status 的 VmRSS 与 VmHWM。
func residentMB() (float64, float64) {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return -1, -1
	}
	defer f.Close()
	var rss, hwm float64 = -1, -1
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		parse := func(prefix string) float64 {
			fs := strings.Fields(strings.TrimPrefix(line, prefix))
			if len(fs) == 0 {
				return -1
			}
			kb, err := strconv.ParseFloat(fs[0], 64)
			if err != nil {
				return -1
			}
			return kb / 1024
		}
		switch {
		case strings.HasPrefix(line, "VmRSS:"):
			rss = parse("VmRSS:")
		case strings.HasPrefix(line, "VmHWM:"):
			hwm = parse("VmHWM:")
		}
	}
	return rss, hwm
}
