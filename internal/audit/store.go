package audit

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"
)

// Store 层错误。
var (
	// ErrClosed：存储已关闭。
	ErrClosed = errors.New("audit: 存储已关闭")
	// ErrBadRecord：记录字段非法（空类型/空 ID/类型未知/摘要长度非 32）。
	ErrBadRecord = errors.New("audit: 非法审计记录")
	// ErrContextMissing：提权记录引用的上下文 ID 在流水中不存在。
	ErrContextMissing = errors.New("audit: 提权上下文缺失")
	// ErrContextMismatch：上下文存在但内容摘要与提权时存证的不一致。
	ErrContextMismatch = errors.New("audit: 提权上下文内容对不上")
	// ErrIndexFull：内存索引达到硬上限，拒绝继续写入以守住常驻内存预算。
	ErrIndexFull = errors.New("audit: 内存索引已满")
)

// digestSize 是 SHA-256 摘要长度。
const digestSize = sha256.Size

// defaultIndexCap 是内存索引条目硬上限。每条目仅持有 id 字符串与两个整数，
// 10 万条目实测常驻约 12MiB，20 万上限配合 Go runtime 仍在 32MiB 预算内。
const defaultIndexCap = 200_000

// indexEntry 是内存里保留的唯一每记录状态：定位信息，不缓存载荷。
type indexEntry struct {
	seq int64
	off int64
}

// Stats 是运行期统计。
type Stats struct {
	Records int64 // 已确认落盘的记录数
	LastSeq int64 // 最大序号
	WalSize int64 // 流水字节数
	Index   int   // 内存索引条目数
}

// Option 配置 Store。
type Option func(*Store)

// WithIndexCap 覆盖内存索引条目上限。
func WithIndexCap(n int) Option {
	return func(s *Store) {
		if n > 0 {
			s.indexCap = n
		}
	}
}

// withFault 仅供测试：替换底层文件以注入 ENOSPC/同步失败。
func withFault(inj func(walWriter) walWriter) Option {
	return func(s *Store) { s.inj = inj }
}

// Store 是并发安全的审计存储：串行分配序号、WAL 持久化、内存定位索引。
type Store struct {
	wal      *WAL
	mu       chan struct{} // 串行化序号分配与索引更新，保证并发序号连续
	lastSeq  int64
	byID     map[string]indexEntry
	indexCap int
	inj      func(walWriter) walWriter
	closed   bool
}

// Open 打开目录下的审计流水，完成崩溃恢复并重建内存索引。
// 若上次运行留下撕裂尾，返回的 error 会包含 ErrTorn（存储仍可正常使用）。
func Open(dir string, opts ...Option) (*Store, error) {
	s := &Store{
		mu:       make(chan struct{}, 1),
		byID:     make(map[string]indexEntry),
		indexCap: defaultIndexCap,
	}
	for _, o := range opts {
		o(s)
	}
	w, recs, torn, err := openWAL(dir, s.inj)
	if err != nil {
		return nil, err
	}
	var off int64
	for _, r := range recs {
		frameLen, err := frameSizeAt(w, off)
		if err != nil {
			w.close()
			return nil, err
		}
		s.byID[r.ID] = indexEntry{seq: r.Seq, off: off}
		if r.Seq > s.lastSeq {
			s.lastSeq = r.Seq
		}
		off += frameLen
	}
	s.wal = w
	if torn {
		return s, ErrTorn
	}
	return s, nil
}

// Close 关闭底层流水。
func (s *Store) Close() error {
	s.mu <- struct{}{}
	defer func() { <-s.mu }()
	if s.closed {
		return ErrClosed
	}
	s.closed = true
	return s.wal.close()
}

// Append 以当前时间写入一条记录，返回落盘后的完整记录（含分配到的序号）。
func (s *Store) Append(kind, id, context string, digest []byte) (Record, error) {
	return s.AppendAt(time.Now().UTC(), kind, id, context, digest)
}

// AppendAt 以指定时间写入记录，语义同 Append，便于确定性测试。
//
// 成功返回的唯一含义：记录已 fsync 落盘、序号已占用、索引已建立。
// 任何失败都返回非 nil error，序号不推进、索引不变更，绝不假成功。
func (s *Store) AppendAt(at time.Time, kind, id, context string, digest []byte) (Record, error) {
	if !knownKind(kind) || id == "" || (digest != nil && len(digest) != digestSize) {
		return Record{}, ErrBadRecord
	}

	s.mu <- struct{}{}
	defer func() { <-s.mu }()
	if s.closed {
		return Record{}, ErrClosed
	}
	if len(s.byID) >= s.indexCap {
		return Record{}, ErrIndexFull
	}
	if kind == KindPrivesc {
		// 提权必须绑定上下文：写入时把上下文内容的 SHA-256 一并存证。
		if context == "" {
			return Record{}, ErrContextMissing
		}
		entry, ok := s.byID[context]
		if !ok {
			return Record{}, ErrContextMissing
		}
		ctxRec, err := s.readAt(entry.off)
		if err != nil {
			return Record{}, err
		}
		sum := sha256.Sum256([]byte(ctxRec.Context))
		// 提权记录的摘要强制取上下文内容哈希，忽略调用方传入值。
		digest = sum[:]
	}

	seq := s.lastSeq + 1
	rec := Record{Seq: seq, At: at.UTC(), Kind: kind, ID: id, Context: context, Digest: digest}
	off := s.wal.size
	if err := s.wal.append(rec); err != nil {
		// 落盘失败：lastSeq 不推进、索引不写入，序号空间保持连续。
		return Record{}, err
	}
	s.lastSeq = seq
	s.byID[id] = indexEntry{seq: seq, off: off}
	return rec, nil
}

// TraceID 按业务 ID 溯源一条提权记录：返回提权记录、其绑定的上下文记录，
// 并重算上下文摘要与提权存证比对。摘要不一致即内容被改过，返回 ErrContextMismatch。
func (s *Store) TraceID(id string) (privesc Record, ctx Record, err error) {
	s.mu <- struct{}{}
	entry, ok := s.byID[id]
	<-s.mu
	if !ok {
		return Record{}, Record{}, ErrContextMissing
	}
	privesc, err = s.readAt(entry.off)
	if err != nil {
		return Record{}, Record{}, err
	}
	if privesc.Kind != KindPrivesc {
		return privesc, Record{}, nil
	}
	s.mu <- struct{}{}
	ctxEntry, ok := s.byID[privesc.Context]
	<-s.mu
	if !ok {
		return privesc, Record{}, ErrContextMissing
	}
	ctx, err = s.readAt(ctxEntry.off)
	if err != nil {
		return privesc, Record{}, err
	}
	sum := sha256.Sum256([]byte(ctx.Context))
	if string(sum[:]) != string(privesc.Digest) {
		return privesc, ctx, ErrContextMismatch
	}
	return privesc, ctx, nil
}

// ByID 按业务 ID 读取任意类型记录。
func (s *Store) ByID(id string) (Record, error) {
	s.mu <- struct{}{}
	entry, ok := s.byID[id]
	<-s.mu
	if !ok {
		return Record{}, ErrContextMissing
	}
	return s.readAt(entry.off)
}

// readAt 按帧偏移读取并解码一条记录（只读，不需要 Store 锁）。
func (s *Store) readAt(off int64) (Record, error) {
	var lenBuf [headerLen]byte
	if err := s.wal.readAt(lenBuf[:], off); err != nil {
		return Record{}, err
	}
	bodyLen := binary.LittleEndian.Uint32(lenBuf[:])
	body := make([]byte, bodyLen)
	if err := s.wal.readAt(body, off+headerLen); err != nil {
		return Record{}, err
	}
	return UnmarshalRecord(body)
}

// SeqGap 描述一段缺失的序号区间。
type SeqGap struct {
	After int64 // 缺失前的最后一个序号（首个区间从 0 开始）
	Until int64 // 缺失后的第一个序号
	Lost  int   // 缺失条数
}

// Missing 返回流水中的全部断号区间；为空表示序号 1..LastSeq 完全连续。
func (s *Store) Missing() []SeqGap {
	recs, _, _, err := scanWAL(s.wal.f, s.wal.size)
	if err != nil {
		// Open 阶段已保证文件可解析，走到这里意味着运行期被外部破坏。
		panic(err)
	}
	return gaps(recs)
}

// Verify 做完整验收扫描：
// 断号为零、提权全部能追到上下文且摘要对得上、内存索引与流水一致。
func (s *Store) Verify() error {
	recs, _, _, err := scanWAL(s.wal.f, s.wal.size)
	if err != nil {
		return err
	}
	if g := gaps(recs); len(g) != 0 {
		return errors.Join(ErrCorrupt, errors.New("audit: 流水存在断号"))
	}
	// gaps 只查“少号”，这里再查重号/逆序：第 i 条序号必须恰为 i+1。
	for i, r := range recs {
		if r.Seq != int64(i)+1 {
			return errors.Join(ErrCorrupt, errors.New("audit: 流水序号不严格连续"))
		}
	}
	ids := make(map[string]Record, len(recs))
	for _, r := range recs {
		ids[r.ID] = r
	}
	for _, r := range recs {
		if r.Kind != KindPrivesc {
			continue
		}
		ctx, ok := ids[r.Context]
		if !ok {
			return ErrContextMissing
		}
		sum := sha256.Sum256([]byte(ctx.Context))
		if string(sum[:]) != string(r.Digest) {
			return ErrContextMismatch
		}
	}
	s.mu <- struct{}{}
	n := len(s.byID)
	last := s.lastSeq
	<-s.mu
	if n != len(recs) || last != int64(len(recs)) {
		return errors.Join(ErrCorrupt, errors.New("audit: 内存索引与流水不一致"))
	}
	return nil
}

// Scan 按序号顺序遍历全部记录，fn 返回错误即中断。
func (s *Store) Scan(fn func(Record) error) error {
	recs, _, _, err := scanWAL(s.wal.f, s.wal.size)
	if err != nil {
		return err
	}
	for _, r := range recs {
		if err := fn(r); err != nil {
			return err
		}
	}
	return nil
}

// Stats 返回运行期统计快照。
func (s *Store) Stats() Stats {
	s.mu <- struct{}{}
	defer func() { <-s.mu }()
	return Stats{
		Records: s.lastSeq,
		LastSeq: s.lastSeq,
		WalSize: s.wal.size,
		Index:   len(s.byID),
	}
}

// gaps 从有序记录里计算断号区间，序号必须从 1 开始且单调递增。
func gaps(recs []Record) []SeqGap {
	var out []SeqGap
	var want int64 = 1
	for _, r := range recs {
		if r.Seq > want {
			out = append(out, SeqGap{After: want - 1, Until: r.Seq, Lost: int(r.Seq - want)})
		}
		want = r.Seq + 1
	}
	return out
}

func knownKind(k string) bool {
	switch k {
	case KindLogin, KindPrivesc, KindFile, KindContext:
		return true
	}
	return false
}
