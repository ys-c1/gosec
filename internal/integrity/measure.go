package integrity

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"
)

// DigestSize 是 SHA-256 摘要的字节数。
const DigestSize = sha256.Size

const (
	// 默认每 worker 的读缓冲；64KiB 在小文件为主的目录树上能把 read 系统调用
	// 控制在每文件一次左右，同时 32 个 worker 也只占 2MiB。
	defaultBufferSize = 64 << 10
	minBufferSize     = 4 << 10
	maxBufferSize     = 4 << 20

	// 默认 worker 上限：启动度量是 I/O 与摘要混合负载，超过 32 路后
	// 收益主要来自磁盘，继续加只会放大内存与调度开销。
	defaultMaxWorkers = 32
	// 调用方显式指定 worker 数时的硬上限，防止把文件描述符与内存打爆。
	maxWorkers = 1024

	// 每个 worker 攒够这么多结果再合并到共享切片，避免每文件一把锁，
	// 同时把临时切片的峰值控制在 worker 数 × chunkSize × sizeof(Entry)。
	chunkSize = 256
)

// Entry 是一次成功度量的结果。
//
// Path 是相对度量根的 slash 分隔路径（与 fs.WalkDir 的遍历路径一致），
// 这样 12 万条结果的路径部分不会被根目录前缀重复放大约 6 倍，
// 也便于不同机器上的基准清单直接对账。
// Digest 保存原始 32 字节摘要；需要文本时用 Hex 方法按需编码，
// 避免为每条结果常驻一份 64 字节的十六进制字符串。
type Entry struct {
	Path   string
	Digest [DigestSize]byte
}

// Hex 返回小写十六进制摘要，与 sha256sum 的输出一致。
func (e Entry) Hex() string { return hex.EncodeToString(e.Digest[:]) }

// FileError 记录一个无法度量的路径。
//
// 度量不会静默跳过读失败的文件：报告中的每条 FileError 都对应一棵
// 未能完成度量的子树或一个打不开的文件，调用方应视为本轮度量不完整。
type FileError struct {
	Path string
	Err  error
}

func (e FileError) Error() string { return e.Path + ": " + e.Err.Error() }

// Unwrap 支持 errors.Is/As 穿透到原始文件系统错误。
func (e FileError) Unwrap() error { return e.Err }

// Options 控制一轮度量的资源使用。零值即推荐配置。
type Options struct {
	// Workers 是并发摘要的 worker 数；<=0 表示 min(GOMAXPROCS, 32)。
	// 单文件目录也只会有一个 worker 真正拿到任务。
	Workers int
	// BufferSize 是每个 worker 的读缓冲字节数；<=0 表示 64KiB。
	BufferSize int
}

func (o Options) normalized() (workers, bufSize int) {
	workers = o.Workers
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
		if workers > defaultMaxWorkers {
			workers = defaultMaxWorkers
		}
	}
	if workers < 1 {
		workers = 1
	}
	if workers > maxWorkers {
		workers = maxWorkers
	}

	bufSize = o.BufferSize
	if bufSize <= 0 {
		bufSize = defaultBufferSize
	}
	if bufSize < minBufferSize {
		bufSize = minBufferSize
	}
	if bufSize > maxBufferSize {
		bufSize = maxBufferSize
	}
	return workers, bufSize
}

// Report 是一轮度量的完整结果。
//
// Entries 与 Errors 都按 Path 升序排列，因此相同目录树上重复度量
// （无论 worker 数多少、并发多少轮）得到的报告逐条一致。
type Report struct {
	Root    string
	Entries []Entry
	Errors  []FileError
	// Bytes 是实际读取并参与摘要的字节数。
	Bytes int64
	// Workers 是本轮实际启动的摘要 worker 数。它只会按需增长，
	// 单文件目录恒为 1，不会因为配置了高并发而预付 goroutine 成本。
	Workers int
	Elapsed time.Duration
}

// OK 表示本轮度量覆盖了所有文件、没有读取失败。
func (r *Report) OK() bool { return len(r.Errors) == 0 }

// DigestFile 返回单个文件内容的 SHA-256 十六进制摘要（小写）。
//
// 它总是读取实际内容，不使用大小、mtime 等元数据走捷径；空文件返回
// e3b0c442...b855。该函数供单文件场景使用，批量场景请用 Measure。
func DigestFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	buf := make([]byte, defaultBufferSize)
	if _, err := copyHash(h, f, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Measure 并行度量 root 下所有普通文件，返回按相对路径排序的结果。
//
// 只有普通文件会被度量：符号链接、设备、FIFO、socket 等一律跳过，
// 不跟随符号链接，因此目录树中出现链接环也不会死循环。
// 单个文件读失败会记入 Report.Errors 并继续度量其余文件；根目录本身
// 无法读取时返回 error。
//
// 实现要点：
//   - 固定上限的 worker 池 + 有界任务通道，但 worker 按实际待度量文件数
//     懒启动（见 workerPool），单文件目录只有 1 个 worker，不为并发预付成本；
//   - 每个 worker 的 hash 与读缓冲只创建一次、逐文件 Reset，12 万个文件
//     不会产生 12 万个 hash 对象与临时缓冲；
//   - 只有一个 goroutine 负责遍历，避免并发遍历带来的重复与不确定顺序；
//   - 结果在 worker 内部按块合并，最后统一排序，保证并发下输出确定。
func Measure(root string, opt Options) (*Report, error) {
	start := time.Now()

	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("integrity: 度量根不可用 %q: %w", root, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("integrity: 度量根不是目录 %q", root)
	}

	workers, bufSize := opt.normalized()
	rep := &Report{Root: root}

	// 预扫一遍只统计普通文件数，用于一次性分配结果切片。12 万条 Entry
	// 若靠 append 翻倍增长，峰值会短暂占用约两倍内存，RSS 因此多出十几 MiB；
	// 预扫只需要目录元数据（约 20ms / 12 万文件），换来结果内存一次到位。
	count := countRegular(root)
	pool := newWorkerPool(workers, bufSize, count, rep)

	walkErr := fs.WalkDir(os.DirFS(root), ".", func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			pool.addError(FileError{Path: p, Err: werr})
			if p == "." {
				return werr
			}
			// 子树读失败：记录后继续遍历兄弟节点，绝不静默略过。
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		pool.submit(p)
		return nil
	})

	rep.Workers, rep.Bytes = pool.finish()

	if walkErr != nil {
		return nil, fmt.Errorf("integrity: 遍历度量根失败 %q: %w", root, walkErr)
	}

	sort.Slice(rep.Entries, func(i, j int) bool { return rep.Entries[i].Path < rep.Entries[j].Path })
	sort.Slice(rep.Errors, func(i, j int) bool { return rep.Errors[i].Path < rep.Errors[j].Path })
	rep.Elapsed = time.Since(start)
	return rep, nil
}

// workerPool 是按需求懒启动的固定上限 worker 池。
//
// 直接预启 workers 个 goroutine 在 12 万文件时开销可忽略，但在单文件边界
// 上会让 1 个文件也承担 N 个 goroutine 的栈与调度成本；这里改成提交任务
// 时按需扩容，最多 max 个，文件数少于 max 时实际并发不超过文件数。
//
// 队列是环形缓冲：任务从 head 取、从 tail 放，取走的位置立即置空，内存占用
// 恒定不超过容量上限，也不会因为切片反复前进而指向旧底层数组。
type workerPool struct {
	max     int
	bufSize int
	rep     *Report

	mu      sync.Mutex
	cond    *sync.Cond
	wg      sync.WaitGroup
	jobs    []string // 环形队列，容量在 newWorkerPool 时定死
	head    int
	size    int
	started int  // 已启动 worker 数
	pending int  // 已提交、未完成的文件数
	closed  bool // 任务队列已关闭
	bytes   int64
	entries []Entry
	errs    []FileError
}

func newWorkerPool(maxWorkersN, bufSize, expect int, rep *Report) *workerPool {
	qcap := maxWorkersN * 8
	if qcap < 64 {
		qcap = 64
	}
	p := &workerPool{
		max:     maxWorkersN,
		bufSize: bufSize,
		rep:     rep,
		jobs:    make([]string, qcap),
		entries: make([]Entry, 0, expect),
		errs:    make([]FileError, 0, 4),
	}
	p.cond = sync.NewCond(&p.mu)
	return p
}

// countRegular 统计 root 下普通文件的个数，仅用于预分配结果容量。
// 遍历错误在这里不报告：真正的错误由随后带错误处理的那一遍遍历记录。
func countRegular(root string) int {
	n := 0
	_ = fs.WalkDir(os.DirFS(root), ".", func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			n++
		}
		return nil
	})
	return n
}

// submit 提交一个相对路径，必要时扩容 worker。调用方只在遍历 goroutine 中调用。
func (p *workerPool) submit(rel string) {
	p.mu.Lock()
	// 任务总数（已提交 + 本次）超过已启动 worker 时才扩容：空闲 worker 会
	// 自己醒来领任务，单文件边界因此只启动 1 个 worker，也不会因为任务
	// 一波波到来而反复多启空闲 worker。
	if p.pending+1 > p.started && p.started < p.max {
		p.started++
		p.wg.Add(1)
		go p.run()
	}
	// 队列有界：worker 跟不上时让遍历 goroutine 阻塞，而不是把 12 万条
	// 路径先堆进内存。
	for p.size == len(p.jobs) {
		p.cond.Wait()
	}
	p.jobs[(p.head+p.size)%len(p.jobs)] = rel
	p.size++
	p.pending++
	p.cond.Signal()
	p.mu.Unlock()
}

func (p *workerPool) addError(fe FileError) {
	p.mu.Lock()
	p.errs = append(p.errs, fe)
	p.mu.Unlock()
}

// finish 关闭任务队列、等待全部 worker 退出，返回实际 worker 数与读取字节数。
func (p *workerPool) finish() (int, int64) {
	p.mu.Lock()
	p.closed = true
	p.cond.Broadcast()
	p.mu.Unlock()

	p.wg.Wait()

	p.mu.Lock()
	defer p.mu.Unlock()
	p.rep.Entries = p.entries
	p.rep.Errors = p.errs
	return p.started, p.bytes
}

func (p *workerPool) run() {
	defer p.wg.Done()
	var (
		h     hash.Hash
		buf   []byte
		sum   [DigestSize]byte
		es    []Entry
		ferrs []FileError
		bytes int64
	)
	for {
		p.mu.Lock()
		for p.size == 0 && !p.closed {
			p.cond.Wait()
		}
		if p.size == 0 && p.closed {
			p.mu.Unlock()
			break
		}
		rel := p.jobs[p.head]
		p.jobs[p.head] = ""
		p.head = (p.head + 1) % len(p.jobs)
		p.size--
		p.mu.Unlock()

		if h == nil {
			h = sha256.New()
			buf = make([]byte, p.bufSize)
			es = make([]Entry, 0, chunkSize)
			ferrs = make([]FileError, 0, 4)
		}
		digest, n, err := digestRel(p.rep.Root, rel, h, buf, &sum)
		bytes += n
		if err != nil {
			ferrs = append(ferrs, FileError{Path: rel, Err: err})
		} else {
			es = append(es, Entry{Path: rel, Digest: digest})
		}
		if len(es)+len(ferrs) >= chunkSize {
			p.flush(&es, &ferrs)
		}

		p.mu.Lock()
		p.pending--
		p.cond.Signal() // 唤醒因队列满而等待的遍历 goroutine
		p.mu.Unlock()
	}
	if h != nil {
		p.flush(&es, &ferrs)
	}
	p.mu.Lock()
	p.bytes += bytes
	p.mu.Unlock()
}

func (p *workerPool) flush(es *[]Entry, ferrs *[]FileError) {
	if len(*es) == 0 && len(*ferrs) == 0 {
		return
	}
	p.mu.Lock()
	p.entries = append(p.entries, (*es)...)
	p.errs = append(p.errs, (*ferrs)...)
	p.mu.Unlock()
	*es = (*es)[:0]
	*ferrs = (*ferrs)[:0]
}

// digestRel 度量 root 下的 rel 文件。h、buf、sum 均由调用方复用，本函数零分配
// （除 filepath.Join 构造的打开路径外）。
func digestRel(root, rel string, h hash.Hash, buf []byte, sum *[DigestSize]byte) ([DigestSize]byte, int64, error) {
	var zero [DigestSize]byte

	f, err := os.Open(filepath.Join(root, rel))
	if err != nil {
		return zero, 0, err
	}
	defer f.Close()

	h.Reset()
	var n int64
	for {
		m, rerr := f.Read(buf)
		if m > 0 {
			h.Write(buf[:m])
			n += int64(m)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return zero, n, rerr
		}
	}

	var out [DigestSize]byte
	// Sum 把摘要 append 到 sum[:0] 指向的 32 字节数组上，复用缓冲、不分配。
	copy(out[:], h.Sum(sum[:0]))
	return out, n, nil
}

// copyHash 把 r 的全部内容写入 h，返回读取字节数；buf 由调用方提供以避免分配。
func copyHash(h hash.Hash, r io.Reader, buf []byte) (int64, error) {
	var n int64
	for {
		m, err := r.Read(buf)
		if m > 0 {
			h.Write(buf[:m])
			n += int64(m)
		}
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
	}
}
