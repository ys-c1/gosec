//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"unsafe"
)

// routeWriter 通过 rtnetlink 在“当前网络命名空间”里增删路由，用来忠实
// 复现题面的利用路径：获得 CAP_NET_ADMIN 后改路由。所有操作都只命中本
// 进程所在的 netns —— capverify 在 CLONE_NEWNET 里运行，碰不到宿主。
type routeWriter struct {
	fd  int
	seq uint32
}

const (
	nlmsgHdrLen = 16
	rtmNewRoute = 24

	nlmFRequest = 0x1
	nlmFAck     = 0x4
	nlmFExcl    = 0x200
	nlmFAtomic  = 0x400
	rtmFNotify  = 0x100

	nlmsgError = 2

	rtaDst = 1
	rtaOif = 4

	rtnUnicast  = 1
	rtTableMain = 254
	rtScopeLink = 253
)

type nlMsghdr struct {
	Len   uint32
	Type  uint16
	Flags uint16
	Seq   uint32
	Pid   uint32
}

type rtMsg struct {
	Family   uint8
	DstLen   uint8
	SrcLen   uint8
	Tos      uint8
	Table    uint8
	Protocol uint8
	Scope    uint8
	Type     uint8
	Flags    uint32
}

// newRouteWriter 创建 netlink 路由套接字，并把 lo 拉起来（netns 默认
// loopback 是 down 的，写路由会报 ENETDOWN）。
func newRouteWriter() (*routeWriter, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	w := &routeWriter{fd: fd}
	if err := bringUpLoopback(); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("lo up: %w", err)
	}
	return w, nil
}

// bringUpLoopback 用 ioctl(SIOCSIFFLAGS) 把 lo 置为 UP。
func bringUpLoopback() error {
	s, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(s)
	var ifr [40]byte
	copy(ifr[:], "lo")
	binary.LittleEndian.PutUint16(ifr[16:], syscall.IFF_UP|syscall.IFF_RUNNING)
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(s), syscall.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&ifr[0])))
	if e != 0 {
		return e
	}
	return nil
}

// writeMany 连续写入 n 条互不相同的路由（10.<a>.<b>.0/24）。base 用来
// 让收敛前后的两批路由不冲突。返回成功条数与首个错误。
//
// 编号必须唯一：内核拒绝同一条路由的重复写入（EEXIST），早先按模运算
// 生成地址时 300 条里只有 250 条唯一，事故复现因此少算了 50 次。
func (w *routeWriter) writeMany(n int, base int) (int, string) {
	ok := 0
	var firstErr string
	for i := 0; i < n; i++ {
		a := byte(1 + base*40 + i/250)
		b := byte(1 + i%250)
		if err := w.addRoute([4]byte{10, a, b, 0}, 24); err != nil {
			if firstErr == "" {
				firstErr = err.Error()
			}
			continue
		}
		ok++
	}
	return ok, firstErr
}

// addRoute 发一条 RTM_NEWROUTE 并等待 ACK。dst 是 4 字节目标地址。
func (w *routeWriter) addRoute(dst [4]byte, prefix int) error {
	w.seq++
	buf := make([]byte, 0, 64)

	buf = append(buf, make([]byte, nlmsgHdrLen)...)
	msg := rtMsg{
		Family:   syscall.AF_INET,
		DstLen:   uint8(prefix),
		Table:    rtTableMain,
		Protocol: syscall.RTPROT_BOOT,
		Scope:    rtScopeLink,
		Type:     rtnUnicast,
	}
	buf = append(buf, structBytes(&msg)...)

	// RTA_DST
	buf = appendAttr(buf, rtaDst, dst[:])
	// RTA_OIF = lo 的 ifindex（netns 里通常就是 1）
	var oif [4]byte
	binary.LittleEndian.PutUint32(oif[:], 1)
	buf = appendAttr(buf, rtaOif, oif[:])

	hdr := (*nlMsghdr)(unsafe.Pointer(&buf[0]))
	hdr.Len = uint32(len(buf))
	hdr.Type = rtmNewRoute
	hdr.Flags = nlmFRequest | nlmFAck | nlmFExcl | nlmFAtomic | rtmFNotify
	hdr.Seq = w.seq

	if err := syscall.Sendto(w.fd, buf, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("sendto: %w", err)
	}
	resp := make([]byte, 4096)
	n, _, err := syscall.Recvfrom(w.fd, resp, 0)
	if err != nil {
		return fmt.Errorf("recvfrom: %w", err)
	}
	if n < nlmsgHdrLen {
		return fmt.Errorf("short ack %d", n)
	}
	rh := (*nlMsghdr)(unsafe.Pointer(&resp[0]))
	if rh.Type != nlmsgError {
		return fmt.Errorf("unexpected ack type %d", rh.Type)
	}
	if n < nlmsgHdrLen+4 {
		return fmt.Errorf("short error payload")
	}
	code := int32(binary.LittleEndian.Uint32(resp[nlmsgHdrLen:]))
	if code == 0 {
		return nil
	}
	return syscall.Errno(-code)
}

func structBytes(v *rtMsg) []byte {
	return (*[unsafe.Sizeof(rtMsg{})]byte)(unsafe.Pointer(v))[:]
}

func appendAttr(buf []byte, typ uint16, payload []byte) []byte {
	l := 4 + len(payload)
	pad := (4 - l%4) % 4
	var hdr [4]byte
	binary.LittleEndian.PutUint16(hdr[0:], uint16(l))
	binary.LittleEndian.PutUint16(hdr[2:], typ)
	buf = append(buf, hdr[:]...)
	buf = append(buf, payload...)
	buf = append(buf, make([]byte, pad)...)
	return buf
}

func (w *routeWriter) Close() error {
	if w == nil || w.fd < 0 {
		return nil
	}
	err := syscall.Close(w.fd)
	w.fd = -1
	return err
}
