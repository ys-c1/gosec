package audit

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"testing"
	"time"
)

// newStore 在临时目录打开一个空 Store。
func newStore(t *testing.T, opts ...Option) *Store {
	t.Helper()
	s, err := Open(t.TempDir(), opts...)
	if err != nil {
		t.Fatalf("打开存储失败: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// mustAppend 写入一条记录，失败即终止测试。
func mustAppend(t *testing.T, s *Store, kind, id, ctx string) Record {
	t.Helper()
	r, err := s.Append(kind, id, ctx, nil)
	if err != nil {
		t.Fatalf("写入 %s/%s 失败: %v", kind, id, err)
	}
	return r
}

func TestFrameRoundTrip(t *testing.T) {
	cases := []Record{
		{Seq: 1, At: time.Now().UTC(), Kind: KindLogin, ID: "u1", Context: ""},
		{Seq: 2, At: time.Unix(1, 2).UTC(), Kind: KindFile, ID: "f/等", Context: "/etc/passwd", Digest: make([]byte, 32)},
		{Seq: 3, At: time.Now().UTC(), Kind: KindContext, ID: "c1", Context: "上下文内容，含中文与符号 !@#$%"},
	}
	for _, r := range cases {
		frame, err := r.Marshal()
		if err != nil {
			t.Fatalf("编码失败: %v", err)
		}
		got, err := UnmarshalRecord(frame[headerLen:])
		if err != nil {
			t.Fatalf("解码失败: %v", err)
		}
		if got.Seq != r.Seq || got.Kind != r.Kind || got.ID != r.ID ||
			got.Context != r.Context || string(got.Digest) != string(r.Digest) ||
			!got.At.Equal(r.At) {
			t.Fatalf("往返不一致:\n want=%+v\n got =%+v", r, got)
		}
	}

	// 任意单字节翻转都必须被拒绝：长度不一致报 ErrFrame，内容损坏报 ErrCRC。
	r := cases[0]
	frame, _ := r.Marshal()
	for i := headerLen; i < len(frame); i++ {
		bad := append([]byte(nil), frame...)
		bad[i] ^= 0xff
		_, err := UnmarshalRecord(bad[headerLen:])
		if !errors.Is(err, ErrCRC) && !errors.Is(err, ErrFrame) {
			t.Fatalf("翻转第 %d 字节未被拒绝: %v", i, err)
		}
	}

	oversize := make([]byte, 0xffff+1)
	if _, err := (Record{Kind: KindLogin, ID: string(oversize)}).Marshal(); !errors.Is(err, ErrFrame) {
		t.Fatalf("超长字段应返回 ErrFrame，得到 %v", err)
	}
}

func TestNoGapsAfterNormalWrites(t *testing.T) {
	s := newStore(t)
	const n = 500
	for i := 0; i < n; i++ {
		mustAppend(t, s, KindLogin, fmt.Sprintf("login-%d", i), "")
	}
	if g := s.Missing(); len(g) != 0 {
		t.Fatalf("正常写入不应有断号，得到 %d 段: %+v", len(g), g)
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("Verify 失败: %v", err)
	}
	if st := s.Stats(); st.LastSeq != n || st.Index != n {
		t.Fatalf("统计不符: %+v", st)
	}
}

func TestReopenReplaysAllRecords(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	const n = 100
	for i := 0; i < n; i++ {
		mustAppend(t, s, KindFile, fmt.Sprintf("f-%d", i), fmt.Sprintf("/p/%d", i))
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// 重新打开：索引与序号必须完整重建。
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("重开失败: %v", err)
	}
	defer s2.Close()
	if err := s2.Verify(); err != nil {
		t.Fatalf("重开后 Verify 失败: %v", err)
	}
	if st := s2.Stats(); st.LastSeq != n || st.Index != n {
		t.Fatalf("重开后统计不符: %+v", st)
	}
	r, err := s2.ByID("f-42")
	if err != nil {
		t.Fatalf("按 ID 读取失败: %v", err)
	}
	if r.Context != "/p/42" || r.Seq != 43 {
		t.Fatalf("重开后记录内容不符: %+v", r)
	}

	// 重开后继续写，序号必须接上而不是从头开始。
	next := mustAppend(t, s2, KindLogin, "after-reopen", "")
	if next.Seq != n+1 {
		t.Fatalf("重开后序号未接续: 期望 %d 得到 %d", n+1, next.Seq)
	}
	if err := s2.Verify(); err != nil {
		t.Fatalf("续写后 Verify 失败: %v", err)
	}
}

// Test300PrivescTrace 对应需求里的 300 次提权：每一次都必须能追到上下文且内容对得上。
func Test300PrivescTrace(t *testing.T) {
	s := newStore(t)
	for i := 0; i < 300; i++ {
		ctxID := fmt.Sprintf("ctx-%d", i)
		payload := fmt.Sprintf("命令=%s 参数=%s 终端=/dev/pts/%d 时间=%s",
			"/usr/bin/sudo", fmt.Sprintf("systemctl restart svc-%d", i), i, time.Now())
		mustAppend(t, s, KindContext, ctxID, payload)
		pr, err := s.Append(KindPrivesc, fmt.Sprintf("priv-%d", i), ctxID, nil)
		if err != nil {
			t.Fatalf("第 %d 次提权写入失败: %v", i, err)
		}
		if len(pr.Digest) != 32 {
			t.Fatalf("提权记录未存证上下文摘要: %+v", pr)
		}
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("300 次提权验收失败: %v", err)
	}
	for i := 0; i < 300; i++ {
		pr, ctx, err := s.TraceID(fmt.Sprintf("priv-%d", i))
		if err != nil {
			t.Fatalf("提权 %d 溯源失败: %v", i, err)
		}
		if pr.Kind != KindPrivesc || ctx.Kind != KindContext {
			t.Fatalf("提权 %d 记录类型错误", i)
		}
		if ctx.ID != fmt.Sprintf("ctx-%d", i) {
			t.Fatalf("提权 %d 追到了错误的上下文: %s", i, ctx.ID)
		}
	}
	// 提权引用不存在的上下文必须被拒绝，绝不允许无上下文的提权落盘。
	if _, err := s.Append(KindPrivesc, "priv-bad", "ctx-9999", nil); !errors.Is(err, ErrContextMissing) {
		t.Fatalf("缺失上下文应返回 ErrContextMissing，得到 %v", err)
	}
}

func TestConcurrentWritesProduceContiguousSeq(t *testing.T) {
	s := newStore(t)
	const goroutines, perG = 32, 2000
	var wg sync.WaitGroup
	errs := make(chan error, goroutines)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perG; i++ {
				if _, err := s.Append(KindLogin, fmt.Sprintf("g%d-%d", g, i), "", nil); err != nil {
					errs <- err
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("并发写入失败: %v", err)
	}

	total := goroutines * perG
	if st := s.Stats(); st.LastSeq != int64(total) || st.Index != total {
		t.Fatalf("并发后统计不符: %+v", st)
	}
	if g := s.Missing(); len(g) != 0 {
		t.Fatalf("并发写入出现 %d 段断号: %+v", len(g), g)
	}

	// 收集全量序号，要求恰好是集合 {1..total}，无重号无缺号。
	seen := make([]int64, 0, total)
	if err := s.Scan(func(r Record) error {
		seen = append(seen, r.Seq)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(seen) != total {
		t.Fatalf("扫描条数 %d != %d", len(seen), total)
	}
	sort.Slice(seen, func(i, j int) bool { return seen[i] < seen[j] })
	for i, seq := range seen {
		if seq != int64(i)+1 {
			t.Fatalf("序号不连续：位置 %d 期望 %d 得到 %d", i, i+1, seq)
		}
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("并发后 Verify 失败: %v", err)
	}
}

// TestDiskFullNoFalseSuccess 验证磁盘满边界：
// 故障期间返回错误而非成功；序号不推进；恢复后无断号、内容完整。
func TestDiskFullNoFalseSuccess(t *testing.T) {
	dir := t.TempDir()
	injected := &faultFile{
		failOnWrites: map[int]bool{3: true}, // 第 3 次 WriteAt 触发 ENOSPC
		partial:      17,                    // 先落 17 个字节，制造半截帧
		writeErr:     noSpacePathError(),
	}
	s, err := Open(dir, withFault(func(w walWriter) walWriter {
		injected.inner = w
		return injected
	}))
	if err != nil {
		t.Fatal(err)
	}

	mustAppend(t, s, KindLogin, "ok-1", "")
	mustAppend(t, s, KindLogin, "ok-2", "")

	// 第三次写入撞 ENOSPC：必须返回 ErrNoSpace，而不是成功。
	_, err = s.Append(KindLogin, "would-be-lost", "", nil)
	if !errors.Is(err, ErrNoSpace) {
		t.Fatalf("磁盘满应返回 ErrNoSpace，得到 %v", err)
	}
	if st := s.Stats(); st.LastSeq != 2 || st.Index != 2 {
		t.Fatalf("失败写入不得推进序号: %+v", st)
	}
	if _, err := s.ByID("would-be-lost"); err == nil {
		t.Fatal("失败写入不得出现在索引中")
	}

	// 故障开关已一次性消费，后续写入直接恢复，半截帧在写入前被截掉。
	r := mustAppend(t, s, KindLogin, "ok-3", "")
	if r.Seq != 3 {
		t.Fatalf("恢复后序号应为 3（失败不占号），得到 %d", r.Seq)
	}
	if g := s.Missing(); len(g) != 0 {
		t.Fatalf("磁盘满恢复后出现断号: %+v", g)
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("磁盘满恢复后 Verify 失败: %v", err)
	}

	// 重开一次：确认半截帧在重新扫描时同样被正确处理，没有脏字节残留。
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("重开失败: %v", err)
	}
	defer s2.Close()
	if err := s2.Verify(); err != nil {
		t.Fatalf("重开后 Verify 失败: %v", err)
	}
	if st := s2.Stats(); st.LastSeq != 3 || st.Index != 3 {
		t.Fatalf("重开后统计不符: %+v", st)
	}
}

// TestSyncFailure 验证 fsync 失败也不假成功；Sync 成功即保证可重放。
func TestSyncFailure(t *testing.T) {
	dir := t.TempDir()
	injected := &faultFile{
		failSyncAt: 2,
		syncErr:    noSpacePathError(),
	}
	s, err := Open(dir, withFault(func(w walWriter) walWriter {
		injected.inner = w
		return injected
	}))
	if err != nil {
		t.Fatal(err)
	}
	mustAppend(t, s, KindLogin, "ok-1", "")
	if _, err := s.Append(KindLogin, "not-durable", "", nil); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("Sync 失败应上抛 ErrNoSpace，得到 %v", err)
	}
	if st := s.Stats(); st.LastSeq != 1 {
		t.Fatalf("Sync 失败不得推进序号: %+v", st)
	}
}

// TestTornTailRecovery 用裸字节构造两种撕裂尾：长度字写一半、帧体写一半。
func TestTornTailRecovery(t *testing.T) {
	for _, mode := range []string{"half-len", "half-body"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, walName)
			good, err := Record{Seq: 1, At: time.Now().UTC(), Kind: KindLogin, ID: "good"}.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			tail, err := Record{Seq: 2, At: time.Now().UTC(), Kind: KindFile, ID: "torn", Context: "x"}.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			cut := 2 // 长度字只写 2 字节
			if mode == "half-body" {
				cut = headerLen + 9 // 帧体只写 9 字节
			}
			data := append(append([]byte(nil), good...), tail[:cut]...)
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}

			s, err := Open(dir)
			if !errors.Is(err, ErrTorn) {
				t.Fatalf("撕裂尾应返回 ErrTorn，得到 %v", err)
			}
			defer s.Close()
			if g := s.Missing(); len(g) != 0 {
				t.Fatalf("撕裂恢复后不应有断号: %+v", g)
			}
			r, err := s.ByID("good")
			if err != nil {
				t.Fatalf("完整帧应可读取: %v", err)
			}
			if r.Seq != 1 {
				t.Fatalf("读到错误记录: %+v", r)
			}

			// 截断后续写必须复用干净边界，重放后依旧连续。
			next := mustAppend(t, s, KindLogin, "after-torn", "")
			if next.Seq != 2 {
				t.Fatalf("撕裂恢复后序号应为 2，得到 %d", next.Seq)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s2, err := Open(dir)
			if err != nil {
				t.Fatalf("重开不应再有撕裂尾: %v", err)
			}
			if err := s2.Verify(); err != nil {
				t.Fatalf("重开后 Verify 失败: %v", err)
			}
			s2.Close()
		})
	}
}

// TestCorruptMiddleIsFatal 完整帧 CRC 失败必须 fail-closed，绝不静默跳过。
func TestCorruptMiddleIsFatal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, walName)
	var data []byte
	for i := int64(1); i <= 3; i++ {
		frame, err := Record{Seq: i, At: time.Now().UTC(), Kind: KindLogin, ID: fmt.Sprintf("r%d", i)}.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, frame...)
	}
	// 翻转第二条帧帧体里的一个字节（避开外层长度字，保证它仍是“完整帧”）。
	firstLen := headerLen + int(binary.LittleEndian.Uint32(data[:headerLen]))
	data[firstLen+frameFixed] ^= 0x01
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("中间帧损坏必须返回 ErrCorrupt，得到 %v", err)
	}
}

func TestGarbageLengthRejected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, walName)
	garbage := make([]byte, 64)
	for i := range garbage {
		garbage[i] = 0xab
	}
	if err := os.WriteFile(path, garbage, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("畸形长度字必须返回 ErrCorrupt，得到 %v", err)
	}
}

func TestValidationAndClosed(t *testing.T) {
	s := newStore(t)
	if _, err := s.Append("unknown-kind", "x", "", nil); !errors.Is(err, ErrBadRecord) {
		t.Fatalf("未知类型应拒绝: %v", err)
	}
	if _, err := s.Append(KindLogin, "", "", nil); !errors.Is(err, ErrBadRecord) {
		t.Fatalf("空 ID 应拒绝: %v", err)
	}
	if _, err := s.Append(KindLogin, "x", "", []byte{1, 2, 3}); !errors.Is(err, ErrBadRecord) {
		t.Fatalf("非 32 字节摘要应拒绝: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Append(KindLogin, "after-close", "", nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("关闭后写入应返回 ErrClosed: %v", err)
	}
}

func TestIndexCapEnforced(t *testing.T) {
	s := newStore(t, WithIndexCap(3))
	for i := 0; i < 3; i++ {
		mustAppend(t, s, KindLogin, fmt.Sprintf("r%d", i), "")
	}
	if _, err := s.Append(KindLogin, "overflow", "", nil); !errors.Is(err, ErrIndexFull) {
		t.Fatalf("超出索引上限应返回 ErrIndexFull，得到 %v", err)
	}
	if g := s.Missing(); len(g) != 0 {
		t.Fatalf("拒绝写入不应造成断号: %+v", g)
	}
}

// TestAppendLatency 验收单条写入延迟：每一条都含真实 fsync，平均需低于 0.5ms。
func TestAppendLatency(t *testing.T) {
	if testing.Short() {
		t.Skip("短模式跳过延迟测试")
	}
	s := newStore(t)
	const n = 2000
	// 预热，摊薄建文件等一次性成本。
	for i := 0; i < 50; i++ {
		mustAppend(t, s, KindFile, fmt.Sprintf("warm-%d", i), "/var/log/syslog")
	}
	lat := make([]time.Duration, 0, n)
	for i := 0; i < n; i++ {
		start := time.Now()
		mustAppend(t, s, KindFile, fmt.Sprintf("lat-%d", i), "/var/log/syslog")
		lat = append(lat, time.Since(start))
	}
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	var sum time.Duration
	for _, d := range lat {
		sum += d
	}
	avg := sum / n
	p50 := lat[n/2]
	p99 := lat[n*99/100]
	max := lat[n-1]
	t.Logf("单条写入(含 fsync) n=%d avg=%v p50=%v p99=%v max=%v", n, avg, p50, p99, max)
	if avg >= 500*time.Microsecond {
		t.Fatalf("平均写入 %v 超过 0.5ms 预算", avg)
	}
}

// TestResidentMemory 验收常驻内存：只保留定位索引、不缓存载荷，10 万条目需在 32MiB 内。
func TestResidentMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("短模式跳过内存测试")
	}
	dir := t.TempDir()
	const n = 100_000
	func() {
		s, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		// 上下文载荷故意写得较大，验证载荷不落内存。
		payload := fmt.Sprintf("%0128d", 0)
		for i := 0; i < n; i++ {
			if _, err := s.Append(KindFile, fmt.Sprintf("file-%06d", i), payload, nil); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}()

	runtime.GC()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	s, err := Open(dir) // 冷启动重建 10 万条索引
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if st := s.Stats(); st.Index != n {
		t.Fatalf("重建索引条目数不符: %+v", st)
	}
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&after)

	heap := after.HeapAlloc - before.HeapAlloc
	if heap < 0 {
		heap = after.HeapAlloc
	}
	const budget = uint64(32 << 20)
	t.Logf("重建 %d 索引后 HeapAlloc=%dKiB（预算 %dMiB），WalSize=%dKiB",
		n, after.HeapAlloc/1024, budget>>20, s.Stats().WalSize/1024)
	if after.HeapAlloc > budget {
		t.Fatalf("常驻堆内存 %dMiB 超过 32MiB 预算", after.HeapAlloc>>20)
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("10 万条目 Verify 失败: %v", err)
	}
}
