package audit

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"
)

// digestOf 返回内容的 SHA-256 摘要。
func digestOf(content string) []byte {
	sum := sha256.Sum256([]byte(content))
	return sum[:]
}

// TestContextTamperDetected 在 WAL 层构造“上下文内容已变但帧仍自洽”的场景，
// 验证提权存证摘要与重算摘要不一致时返回 ErrContextMismatch。
func TestContextTamperDetected(t *testing.T) {
	dir := t.TempDir()
	w, recs, torn, err := openWAL(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if torn || len(recs) != 0 {
		t.Fatal("新文件不应有记录或撕裂尾")
	}
	// 1) 写一条上下文（内容长度与篡改后的等长，保证重写后帧尺寸一致）。
	orig := "sudo systemctl restart svc-original"
	repl := "sudo systemctl restart svc-tampered"
	if len(orig) != len(repl) {
		t.Fatalf("测试前提错误：两段内容需等长，%d != %d", len(orig), len(repl))
	}
	ctx := Record{Seq: 1, At: time.Now().UTC(), Kind: KindContext, ID: "c1", Context: orig}
	if err := w.append(ctx); err != nil {
		t.Fatal(err)
	}
	sum := digestOf(orig)
	// 2) 写一条引用该上下文的提权，摘要绑定原始内容。
	priv := Record{Seq: 2, At: time.Now().UTC(), Kind: KindPrivesc, ID: "p1", Context: "c1", Digest: sum}
	if err := w.append(priv); err != nil {
		t.Fatal(err)
	}
	// 3) 在同一偏移重写一条“内容被改、CRC 重新自洽”的上下文帧，模拟绕过 CRC 的逻辑层篡改。
	tampered := ctx
	tampered.Context = repl
	badFrame, err := tampered.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var lenBuf [headerLen]byte
	if err := w.readAt(lenBuf[:], 0); err != nil {
		t.Fatal(err)
	}
	if _, err := w.f.WriteAt(badFrame, 0); err != nil {
		t.Fatal(err)
	}
	if err := w.f.Sync(); err != nil {
		t.Fatal(err)
	}

	store, err := Open(dir)
	if err != nil {
		t.Fatalf("自洽帧不应触发 CRC 错误: %v", err)
	}
	defer store.Close()
	_, _, err = store.TraceID("p1")
	if !errors.Is(err, ErrContextMismatch) {
		t.Fatalf("内容篡改必须返回 ErrContextMismatch，得到 %v", err)
	}
	if err := store.Verify(); !errors.Is(err, ErrContextMismatch) {
		t.Fatalf("Verify 必须检出篡改，得到 %v", err)
	}
}

// TestTraceNonPrivescAndMissing 覆盖溯源的边界：普通记录与不存在的 ID。
func TestTraceNonPrivescAndMissing(t *testing.T) {
	s := newStore(t)
	mustAppend(t, s, KindLogin, "login-1", "")
	if _, _, err := s.TraceID("login-1"); err != nil {
		t.Fatalf("普通记录溯源不应报错: %v", err)
	}
	if _, _, err := s.TraceID("nope"); !errors.Is(err, ErrContextMissing) {
		t.Fatalf("不存在 ID 应返回 ErrContextMissing，得到 %v", err)
	}
}

// TestGapReporting 用底层 WAL 制造真实断号，验证 Missing 的区间报告与 Verify 的 fail-closed。
func TestGapReporting(t *testing.T) {
	dir := t.TempDir()
	w, _, _, err := openWAL(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	// 直接写序号 1 和 4，跳过 2、3（绕过 Store 的序号分配）。
	if err := w.append(Record{Seq: 1, At: time.Now().UTC(), Kind: KindLogin, ID: "a"}); err != nil {
		t.Fatal(err)
	}
	if err := w.append(Record{Seq: 4, At: time.Now().UTC(), Kind: KindLogin, ID: "b"}); err != nil {
		t.Fatal(err)
	}
	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	g := store.Missing()
	if len(g) != 1 || g[0].After != 1 || g[0].Until != 4 || g[0].Lost != 2 {
		t.Fatalf("断号区间报告错误: %+v", g)
	}
	if err := store.Verify(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("断号必须令 Verify 返回 ErrCorrupt，得到 %v", err)
	}
}

// TestScanAndStats 覆盖 Scan 遍历、中断与统计快照。
func TestScanAndStats(t *testing.T) {
	s := newStore(t)
	for i := 0; i < 10; i++ {
		mustAppend(t, s, KindFile, fmt.Sprintf("id-%d", i), "")
	}
	var n int
	stop := errors.New("stop")
	err := s.Scan(func(r Record) error {
		n++
		if n == 5 {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) || n != 5 {
		t.Fatalf("Scan 中断语义错误: n=%d err=%v", n, err)
	}
	st := s.Stats()
	if st.Records != 10 || st.WalSize <= 0 || st.Index != 10 {
		t.Fatalf("Stats 快照错误: %+v", st)
	}
	if p := s.wal.Path(); p == "" {
		t.Fatal("WAL Path 不应为空")
	}
	if size := s.wal.Size(); size != st.WalSize {
		t.Fatalf("WAL Size 与 Stats 不一致: %d vs %d", size, st.WalSize)
	}
}

// TestRejectBadDigestLength 覆盖 AppendAt 的摘要长度校验。
func TestRejectBadDigestLength(t *testing.T) {
	s := newStore(t)
	if _, err := s.AppendAt(time.Now(), KindLogin, "x", "", make([]byte, 16)); !errors.Is(err, ErrBadRecord) {
		t.Fatalf("16 字节摘要应被拒绝: %v", err)
	}
}
