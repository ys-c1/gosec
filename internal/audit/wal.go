package audit

import (
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// 持久化与恢复阶段可能返回的错误。
var (
	// ErrNoSpace：底层介质写满（ENOSPC/EDQUOT）。调用方必须把它当作失败处理——
	// 本包绝不会在写失败时返回成功。
	ErrNoSpace = errors.New("audit: 磁盘空间不足")
	// ErrCorrupt：完整帧 CRC 失败或出现无法解释的字节，文件可能被篡改。
	// 审计存储 fail-closed：拒绝静默跳过，必须人工介入。
	ErrCorrupt = errors.New("audit: 审计文件损坏")
	// ErrTorn：重开时发现末尾存在写了一半的帧，已自动截断到上一条完整帧边界。
	ErrTorn = errors.New("audit: 检测到撕裂尾并已截断")
)

// walWriter 是 WAL 依赖的最小文件接口，*os.File 天然满足；
// 测试用故障注入实现替代它来复现 ENOSPC 与半截写。
type walWriter interface {
	io.WriterAt
	io.ReaderAt
	Truncate(size int64) error
	Seek(offset int64, whence int) (int64, error)
	Sync() error
	Stat() (fs.FileInfo, error)
	Close() error
}

// WAL 是只追加的审计流水。所有 Append 在返回前完成 fsync：
// 返回 nil 即保证记录已落盘，返回 error 即记录不存在且序号未推进。
// 并发安全由上层 Store 的单一互斥保证，WAL 自身不再加锁。
type WAL struct {
	f    walWriter
	path string
	size int64
}

const walName = "audit.log"

// openWAL 打开（或创建）流水，并做崩溃恢复：
// 完整帧逐帧校验，末尾不完整帧视为撕裂尾截断，中间 CRC 失败返回 ErrCorrupt。
// 返回重建出的全部记录、是否发生过撕裂截断。
func openWAL(dir string, inj func(walWriter) walWriter) (*WAL, []Record, bool, error) {
	path := filepath.Join(dir, walName)
	// 不使用 O_APPEND：所有写入都走 WriteAt 并由本包显式管理偏移，
	// 避免 Linux 上 O_APPEND 令 pwrite 忽略偏移的语义陷阱。
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, nil, false, err
	}
	var w walWriter = f
	if inj != nil {
		w = inj(w)
	}
	info, err := w.Stat()
	if err != nil {
		f.Close()
		return nil, nil, false, err
	}
	recs, torn, cleanSize, err := scanWAL(w, info.Size())
	if err != nil {
		f.Close()
		return nil, nil, false, err
	}
	if torn {
		// 截掉撕裂尾，后续追加从完整帧边界重新开始，不产生空洞。
		if err := w.Truncate(cleanSize); err != nil {
			f.Close()
			return nil, nil, false, mapErr(err)
		}
		if err := w.Sync(); err != nil {
			f.Close()
			return nil, nil, false, mapErr(err)
		}
		if _, err := w.Seek(cleanSize, io.SeekStart); err != nil {
			f.Close()
			return nil, nil, false, err
		}
	}
	return &WAL{f: w, path: path, size: cleanSize}, recs, torn, nil
}

// Path 返回流水文件路径。
func (w *WAL) Path() string { return w.path }

// Size 返回当前已确认的流水字节数。
func (w *WAL) Size() int64 { return w.size }

// append 编码并落盘一条记录。失败时保证没有任何字节被计入流水：
// 半截写留在盘上的脏字节会在下次 append（或下次 openWAL）时被截断，
// 序号由上层 Store 串行分配，失败即不推进，因此永远不产生断号。
// 调用方必须已持有 Store 互斥。
func (w *WAL) append(r Record) error {
	frame, err := r.Marshal()
	if err != nil {
		return err
	}
	off := w.size
	// 上次失败可能留下半截帧，先把流水截回干净边界再写。
	if err := w.f.Truncate(off); err != nil {
		return mapErr(err)
	}
	if _, err := writeFullAt(w.f, frame, off); err != nil {
		return mapErr(err)
	}
	if err := w.f.Sync(); err != nil {
		return mapErr(err)
	}
	w.size = off + int64(len(frame))
	return nil
}

func (w *WAL) close() error { return w.f.Close() }

// readAt 读取指定偏移处的定长数据。
func (w *WAL) readAt(p []byte, off int64) error {
	_, err := readFullAt(w.f, p, off)
	return mapErr(err)
}

// frameSizeAt 返回指定偏移处整帧（外层长度字 + 帧体）的字节数。
func frameSizeAt(w *WAL, off int64) (int64, error) {
	var lenBuf [headerLen]byte
	if err := w.readAt(lenBuf[:], off); err != nil {
		return 0, err
	}
	return int64(headerLen + binary.LittleEndian.Uint32(lenBuf[:])), nil
}

// mapErr 把介质级错误归一化：空间类错误统一为 ErrNoSpace，EOF 透传。
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		switch pe.Err {
		case syscall.ENOSPC, syscall.EDQUOT:
			return ErrNoSpace
		}
	}
	return err
}

// scanWAL 从头扫描流水。返回全部完整记录、是否存在撕裂尾、干净边界偏移。
// 撕裂尾（长度字/帧体读不全）是可恢复的；完整帧 CRC 失败是不可恢复的。
func scanWAL(r io.ReaderAt, total int64) (recs []Record, torn bool, cleanSize int64, err error) {
	var off int64
	for off < total {
		var lenBuf [headerLen]byte
		_, rerr := readFullAt(r, lenBuf[:], off)
		if rerr == io.ErrUnexpectedEOF || rerr == io.EOF {
			// 连长度字都没写全：撕裂尾。
			return recs, true, off, nil
		}
		if rerr != nil {
			return nil, false, 0, rerr
		}
		bodyLen := int64(binary.LittleEndian.Uint32(lenBuf[:]))
		if bodyLen < frameFixed+crcLen || bodyLen > maxFrameBody {
			return nil, false, 0, ErrCorrupt
		}
		frameEnd := off + headerLen + bodyLen
		if frameEnd > total {
			// 长度字在、帧体没写全：ENOSPC/崩溃留下的撕裂尾。
			return recs, true, off, nil
		}
		body := make([]byte, bodyLen)
		if _, rerr := readFullAt(r, body, off+headerLen); rerr != nil {
			return nil, false, 0, rerr
		}
		rec, rerr := UnmarshalRecord(body)
		if rerr != nil {
			// 完整帧却过不了校验：损坏或篡改，fail-closed。
			return nil, false, 0, errors.Join(ErrCorrupt, rerr)
		}
		recs = append(recs, rec)
		off = frameEnd
	}
	return recs, false, off, nil
}

// readFullAt 在固定偏移读满 len(p)，语义同 io.ReadFull。
func readFullAt(r io.ReaderAt, p []byte, off int64) (int, error) {
	got := 0
	for got < len(p) {
		n, err := r.ReadAt(p[got:], off+int64(got))
		got += n
		if err == io.EOF {
			if got < len(p) {
				return got, io.ErrUnexpectedEOF
			}
			return got, nil
		}
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

// writeFullAt 在固定偏移写完整帧，区分"半截写"与"完全没写"。
func writeFullAt(w io.WriterAt, p []byte, off int64) (int, error) {
	put := 0
	for put < len(p) {
		n, err := w.WriteAt(p[put:], off+int64(put))
		put += n
		if err != nil {
			return put, err
		}
		if n == 0 {
			return put, io.ErrShortWrite
		}
	}
	return put, nil
}
