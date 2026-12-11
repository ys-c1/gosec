package audit

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"time"
)

// 事件类型：登录、提权、文件访问及上下文。
const (
	KindLogin   = "login"
	KindPrivesc = "privesc"
	KindFile    = "file"
	KindContext = "context"
)

// 帧格式（小端序）：
//
//	frameLen  uint32       帧体长度（含 magic 与 CRC）
//	body:
//	  magic   [4]byte      frameMagic
//	  version uint8        frameVersion
//	  seq     uint64       全局单调序号，从 1 开始
//	  ts      int64        事件时间，UnixNano
//	  kindLen uint16
//	  idLen   uint16
//	  ctxLen  uint16
//	  digLen  uint16
//	  kind    [kindLen]
//	  id      [idLen]
//	  context [ctxLen]
//	  digest  [digLen]
//	  crc     uint32       对以上全部字节（不含 frameLen 与 crc 自身）的 CRC32-IEEE
const (
	frameMagic   = "AUDT"
	frameVersion = uint8(1)
	frameFixed   = 4 + 1 + 8 + 8 + 2*4 // magic + version + seq + ts + 四个长度字
	crcLen       = 4
	headerLen    = 4 // 外层 frameLen
	// 单字段长度受 uint16 约束，整帧上限 1MiB，防止畸形长度字撑爆内存。
	maxFrameBody = 1 << 20
)

// ErrFrame 表示帧格式非法；ErrCRC 表示 CRC 校验失败（疑似篡改或磁盘损坏）。
var (
	ErrFrame = errors.New("audit: 非法帧格式")
	ErrCRC   = errors.New("audit: CRC 校验失败")
)

var crcTable = crc32.MakeTable(crc32.IEEE)

// Record 是一条审计记录。Digest 为可选的内容摘要（SHA-256，32 字节），
// 用于提权与上下文之间的内容绑定。
type Record struct {
	Seq     int64
	At      time.Time
	Kind    string
	ID      string
	Context string
	Digest  []byte
}

// Marshal 把记录编码为一帧（外层 frameLen + 帧体）。
func (r Record) Marshal() ([]byte, error) {
	if len(r.Kind) > 0xffff || len(r.ID) > 0xffff ||
		len(r.Context) > 0xffff || len(r.Digest) > 0xffff {
		return nil, ErrFrame
	}
	bodyLen := frameFixed + len(r.Kind) + len(r.ID) + len(r.Context) + len(r.Digest) + crcLen
	out := make([]byte, headerLen+bodyLen)
	binary.LittleEndian.PutUint32(out, uint32(bodyLen))
	b := out[headerLen:]
	copy(b[0:4], frameMagic)
	b[4] = frameVersion
	binary.LittleEndian.PutUint64(b[5:13], uint64(r.Seq))
	binary.LittleEndian.PutUint64(b[13:21], uint64(r.At.UnixNano()))
	binary.LittleEndian.PutUint16(b[21:23], uint16(len(r.Kind)))
	binary.LittleEndian.PutUint16(b[23:25], uint16(len(r.ID)))
	binary.LittleEndian.PutUint16(b[25:27], uint16(len(r.Context)))
	binary.LittleEndian.PutUint16(b[27:29], uint16(len(r.Digest)))
	off := frameFixed
	off += copy(b[off:], r.Kind)
	off += copy(b[off:], r.ID)
	off += copy(b[off:], r.Context)
	off += copy(b[off:], r.Digest)
	binary.LittleEndian.PutUint32(b[off:off+crcLen], crc32.Checksum(b[:off], crcTable))
	return out, nil
}

// UnmarshalRecord 从帧体（不含外层 frameLen）解码记录并校验 CRC。
func UnmarshalRecord(body []byte) (Record, error) {
	if len(body) < frameFixed+crcLen {
		return Record{}, ErrFrame
	}
	if string(body[0:4]) != frameMagic || body[4] != frameVersion {
		return Record{}, ErrFrame
	}
	want := binary.LittleEndian.Uint32(body[len(body)-crcLen:])
	got := crc32.Checksum(body[:len(body)-crcLen], crcTable)
	if want != got {
		return Record{}, ErrCRC
	}
	var r Record
	r.Seq = int64(binary.LittleEndian.Uint64(body[5:13]))
	r.At = time.Unix(0, int64(binary.LittleEndian.Uint64(body[13:21]))).UTC()
	kindLen := int(binary.LittleEndian.Uint16(body[21:23]))
	idLen := int(binary.LittleEndian.Uint16(body[23:25]))
	ctxLen := int(binary.LittleEndian.Uint16(body[25:27]))
	digLen := int(binary.LittleEndian.Uint16(body[27:29]))
	off := frameFixed
	end := off + kindLen + idLen + ctxLen + digLen
	if end+crcLen != len(body) {
		return Record{}, ErrFrame
	}
	r.Kind = string(body[off : off+kindLen])
	off += kindLen
	r.ID = string(body[off : off+idLen])
	off += idLen
	r.Context = string(body[off : off+ctxLen])
	off += ctxLen
	if digLen > 0 {
		r.Digest = append([]byte(nil), body[off:off+digLen]...)
	}
	return r, nil
}
