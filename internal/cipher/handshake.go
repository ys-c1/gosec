package cipher

import (
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"time"
)

// 握手预算：协商（从解析完 ClientHello 到得出组合）0.05ms，整次握手 10ms。
const (
	NegotiateBudget = 50 * time.Microsecond
	HandshakeBudget = 10 * time.Millisecond
)

var (
	// ErrNoCommonSuite 表示双方参数集合交集为空。
	ErrNoCommonSuite = errors.New("cipher: 双方没有共同支持的参数组合")
	// ErrBadHello 表示握手报文格式非法或字段越界。
	ErrBadHello = errors.New("cipher: 握手报文非法")
	// ErrBadConfirm 表示对端握手确认标签不匹配。
	ErrBadConfirm = errors.New("cipher: 握手确认失败")
	// ErrContextDone 表示在握手过程中上下文被取消或超时。
	ErrContextDone = errors.New("cipher: 握手被取消")
	// ErrWrongState 表示对端在同一连接上重复调用或跳过阶段。
	ErrWrongState = errors.New("cipher: 握手阶段顺序错误")
)

const (
	helloVersion   = 1
	saltLen        = 16
	clientHelloMag = "GSC1"
	serverHelloMag = "GSS1"
	clientDoneMag  = "GSC2"
	kdfLabelPrefix = "gosec handshake v1 "
)

// Config 是一端的握手配置。
type Config struct {
	// Offer 是本端支持的参数组合集合。零值表示不支持任何组合。
	Offer Offer
}

// Result 是一次握手的输出。两端各自看到的 Suite、KeyCheck 必须完全一致；
// KeyCheck 是握手转录摘要的前 8 字节，供两端比对协商结果与密钥材料。
type Result struct {
	Suite        Suite
	LocalOffer   Offer
	PeerOffer    Offer
	NegotiateFor time.Duration // 纯协商耗时
	HandshakeFor time.Duration // 本端处理的握手耗时
	KeyCheck     [8]byte       // 转录摘要前 8 字节，用于两端比对
}

// Server 是一次握手的服务端状态。每次握手新建一个，不可跨连接复用。
type Server struct {
	offer Offer

	state      int
	suite      Suite
	ch         []byte
	sh         []byte
	confirmKey []byte
}

// NewServer 创建服务端。
func NewServer(cfg Config) *Server { return &Server{offer: cfg.Offer} }

// Client 是一次握手的客户端状态。每次握手新建一个，不可跨连接复用。
type Client struct {
	offer    Offer
	eph      map[int][]*ecdh.PrivateKey // 组下标 → 各曲线私钥
	salt     []byte
	helloMsg []byte

	state      int
	suite      Suite
	confirmKey []byte
}

// NewClient 创建客户端，并为 Offer 涉及的每个组生成临时密钥。
func NewClient(cfg Config) (*Client, error) {
	if cfg.Offer == 0 {
		return nil, ErrNoCommonSuite
	}
	c := &Client{offer: cfg.Offer, eph: make(map[int][]*ecdh.PrivateKey, len(groups))}
	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("cipher: 生成随机数失败: %w", err)
	}
	c.salt = salt

	body := make([]byte, 0, 4+1+8+saltLen+1+len(groups)*64)
	body = append(body, clientHelloMag...)
	body = append(body, helloVersion)
	body = binary.BigEndian.AppendUint64(body, uint64(cfg.Offer))
	body = append(body, salt...)
	body = append(body, 0) // 组数占位
	var groupCount byte
	for gi, g := range groups {
		if !cfg.Offer.hasGroup(gi) {
			continue
		}
		keys := make([]*ecdh.PrivateKey, 0, len(g.curves))
		body = append(body, byte(gi), byte(len(g.curves)))
		for _, curve := range g.curves {
			priv, err := curve.GenerateKey(rand.Reader)
			if err != nil {
				return nil, fmt.Errorf("cipher: 生成临时密钥失败: %w", err)
			}
			keys = append(keys, priv)
			pub := priv.PublicKey().Bytes()
			body = binary.BigEndian.AppendUint16(body, uint16(len(pub)))
			body = append(body, pub...)
		}
		c.eph[gi] = keys
		groupCount++
	}
	body[4+1+8+saltLen] = groupCount
	c.helloMsg = body
	return c, nil
}

// Hello 返回待发送的 ClientHello。
func (c *Client) Hello() []byte { return c.helloMsg }

// Handle 处理 ClientHello，返回编码后的 ServerHello。
//
// 协商耗时只计入 Negotiate 本身：解析完对端集合后一次与运算得出结果，
// 与双方支持的组合数无关。之后的 ECDH 一起受 HandshakeBudget 约束。
func (s *Server) Handle(ctx context.Context, ch []byte) (sh []byte, res Result, err error) {
	if err := ctx.Err(); err != nil {
		return nil, Result{}, ErrContextDone
	}
	if s.state != 0 {
		return nil, Result{}, ErrWrongState
	}
	total := time.Now()
	peerOffer, peerSalt, shares, err := parseClientHello(ch)
	if err != nil {
		return nil, Result{}, err
	}
	t0 := time.Now()
	suite, ok := Negotiate(s.offer, peerOffer)
	negFor := time.Since(t0)
	if !ok {
		return nil, Result{}, ErrNoCommonSuite
	}
	curves := groups[suite.group].curves
	clientShare := shares[suite.group]
	if len(clientShare) != len(curves) {
		return nil, Result{}, fmt.Errorf("%w: 选中组的密钥份额缺失", ErrBadHello)
	}

	serverSalt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, serverSalt); err != nil {
		return nil, Result{}, fmt.Errorf("cipher: 生成随机数失败: %w", err)
	}

	tagLen := hashLen(suite.Hash)
	sh = make([]byte, 0, 4+1+1+saltLen+1+128+tagLen)
	sh = append(sh, serverHelloMag...)
	sh = append(sh, helloVersion, byte(suite.ID))
	sh = append(sh, serverSalt...)
	sh = append(sh, byte(len(curves)))

	shared := make([]byte, 0, 32*len(curves))
	for i, curve := range curves {
		peerPub, err := curve.NewPublicKey(clientShare[i])
		if err != nil {
			return nil, Result{}, fmt.Errorf("%w: 客户端公钥非法", ErrBadHello)
		}
		priv, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, Result{}, fmt.Errorf("cipher: 生成临时密钥失败: %w", err)
		}
		sec, err := priv.ECDH(peerPub)
		if err != nil {
			return nil, Result{}, fmt.Errorf("%w: ECDH 失败", ErrBadHello)
		}
		shared = append(shared, sec...)
		pub := priv.PublicKey().Bytes()
		sh = binary.BigEndian.AppendUint16(sh, uint16(len(pub)))
		sh = append(sh, pub...)
	}

	// 转录只覆盖到此为止的报文：ServerHello 的确认标签本身不在转录内，
	// 两端都按“hello || ServerHello 主体”计算。
	transcript := sha256.Sum256(join(ch, sh))
	confirmKey := hkdfExpand(suite.Hash, "confirm", shared, join(peerSalt, serverSalt), 32)
	sh = append(sh, macTag(suite.Hash, confirmKey, transcript[:])...)

	s.suite, s.ch, s.sh, s.confirmKey = suite, ch, sh, confirmKey
	s.state = 1
	res = Result{
		Suite:        suite,
		LocalOffer:   s.offer,
		PeerOffer:    peerOffer,
		NegotiateFor: negFor,
		HandshakeFor: time.Since(total),
		KeyCheck:     keyCheck(transcript),
	}
	return sh, res, nil
}

// Finish 处理 ServerHello，产出 ClientFinished 与协商结果。
func (c *Client) Finish(ctx context.Context, sh []byte) (done []byte, res Result, err error) {
	if err := ctx.Err(); err != nil {
		return nil, Result{}, ErrContextDone
	}
	if c.state != 0 {
		return nil, Result{}, ErrWrongState
	}
	total := time.Now()
	suite, serverSalt, shares, tag, err := parseServerHello(sh)
	if err != nil {
		return nil, Result{}, err
	}
	if !c.offer.Has(suite.ID) {
		return nil, Result{}, fmt.Errorf("%w: 服务端选中了客户端未提供的组合", ErrBadHello)
	}
	curves := groups[suite.group].curves
	keys := c.eph[suite.group]
	if len(keys) != len(curves) {
		return nil, Result{}, fmt.Errorf("%w: 服务端选中了未提供密钥份额的组", ErrBadHello)
	}
	if len(shares) != len(keys) {
		return nil, Result{}, fmt.Errorf("%w: 服务端密钥份额数量不符", ErrBadHello)
	}

	shared := make([]byte, 0, 32*len(keys))
	for i, curve := range curves {
		peerPub, err := curve.NewPublicKey(shares[i])
		if err != nil {
			return nil, Result{}, fmt.Errorf("%w: 服务端公钥非法", ErrBadHello)
		}
		sec, err := keys[i].ECDH(peerPub)
		if err != nil {
			return nil, Result{}, fmt.Errorf("%w: ECDH 失败", ErrBadHello)
		}
		shared = append(shared, sec...)
	}

	shBody := sh[:len(sh)-hashLen(suite.Hash)]
	transcript := sha256.Sum256(join(c.helloMsg, shBody))
	confirmKey := hkdfExpand(suite.Hash, "confirm", shared, join(c.salt, serverSalt), 32)
	want := macTag(suite.Hash, confirmKey, transcript[:])
	if subtle.ConstantTimeCompare(tag, want) != 1 {
		return nil, Result{}, ErrBadConfirm
	}
	done = append([]byte(clientDoneMag), macTag(suite.Hash, confirmKey, join(transcript[:], []byte{'c'}))...)
	c.suite, c.confirmKey = suite, confirmKey
	c.state = 1
	res = Result{
		Suite:        suite,
		LocalOffer:   c.offer,
		PeerOffer:    OfferOf(suite.ID), // 服务端只回选中的组合，不回传完整集合
		HandshakeFor: time.Since(total),
		KeyCheck:     keyCheck(transcript),
	}
	return done, res, nil
}

// Confirm 校验 ClientFinished，完成服务端握手。
func (s *Server) Confirm(ctx context.Context, done []byte) error {
	if err := ctx.Err(); err != nil {
		return ErrContextDone
	}
	if s.state != 1 {
		return ErrWrongState
	}
	tagLen := hashLen(s.suite.Hash)
	if len(done) != len(clientDoneMag)+tagLen || string(done[:len(clientDoneMag)]) != clientDoneMag {
		return fmt.Errorf("%w: 客户端确认报文非法", ErrBadHello)
	}
	// 与客户端一致：转录只覆盖 ServerHello 主体，不含其确认标签。
	shBody := s.sh[:len(s.sh)-hashLen(s.suite.Hash)]
	transcript := sha256.Sum256(join(s.ch, shBody))
	want := macTag(s.suite.Hash, s.confirmKey, join(transcript[:], []byte{'c'}))
	if subtle.ConstantTimeCompare(done[len(clientDoneMag):], want) != 1 {
		return ErrBadConfirm
	}
	s.state = 2
	return nil
}

// Run 在一次调用里驱动完整的客户端/服务端握手，并核对两端看到的结果一致。
// 这是内存内传输的便捷驱动；真实网络可分阶段调用 Hello/Handle/Finish/Confirm。
func Run(ctx context.Context, c *Client, s *Server) (clientRes, serverRes Result, err error) {
	if err := ctx.Err(); err != nil {
		return Result{}, Result{}, ErrContextDone
	}
	sh, sres, err := s.Handle(ctx, c.Hello())
	if err != nil {
		return Result{}, Result{}, err
	}
	done, cres, err := c.Finish(ctx, sh)
	if err != nil {
		return Result{}, Result{}, err
	}
	if err := s.Confirm(ctx, done); err != nil {
		return Result{}, Result{}, err
	}
	if sres.Suite.ID != cres.Suite.ID || sres.KeyCheck != cres.KeyCheck {
		return Result{}, Result{}, errors.New("cipher: 两端握手结果不一致")
	}
	return cres, sres, nil
}

func parseClientHello(b []byte) (offer Offer, salt []byte, shares [][][]byte, err error) {
	if len(b) < 4+1+8+saltLen+1 || string(b[:4]) != clientHelloMag {
		return 0, nil, nil, fmt.Errorf("%w: ClientHello 头非法", ErrBadHello)
	}
	if b[4] != helloVersion {
		return 0, nil, nil, fmt.Errorf("%w: 版本 %d", ErrBadHello, b[4])
	}
	offer = Offer(binary.BigEndian.Uint64(b[5:13]))
	salt = b[13 : 13+saltLen]
	off := 13 + saltLen
	n := int(b[off])
	off++
	if n > len(groups) {
		return 0, nil, nil, fmt.Errorf("%w: 组数 %d 越界", ErrBadHello, n)
	}
	shares = make([][][]byte, len(groups))
	for i := 0; i < n; i++ {
		if off+2 > len(b) {
			return 0, nil, nil, fmt.Errorf("%w: 份额头截断", ErrBadHello)
		}
		gi := int(b[off])
		kn := int(b[off+1])
		off += 2
		if gi >= len(groups) || kn != len(groups[gi].curves) || shares[gi] != nil {
			return 0, nil, nil, fmt.Errorf("%w: 组 %d 份额非法", ErrBadHello, gi)
		}
		shares[gi] = make([][]byte, kn)
		for k := 0; k < kn; k++ {
			if off+2 > len(b) {
				return 0, nil, nil, fmt.Errorf("%w: 公钥长度截断", ErrBadHello)
			}
			l := int(binary.BigEndian.Uint16(b[off:]))
			off += 2
			if l == 0 || off+l > len(b) {
				return 0, nil, nil, fmt.Errorf("%w: 公钥长度非法", ErrBadHello)
			}
			shares[gi][k] = b[off : off+l]
			off += l
		}
	}
	if off != len(b) {
		return 0, nil, nil, fmt.Errorf("%w: ClientHello 尾部有多余字节", ErrBadHello)
	}
	return offer, salt, shares, nil
}

func parseServerHello(b []byte) (suite Suite, salt []byte, shares [][]byte, tag []byte, err error) {
	if len(b) < 4+1+1+saltLen+1+2+32 || string(b[:4]) != serverHelloMag {
		return Suite{}, nil, nil, nil, fmt.Errorf("%w: ServerHello 头非法", ErrBadHello)
	}
	if b[4] != helloVersion {
		return Suite{}, nil, nil, nil, fmt.Errorf("%w: 版本 %d", ErrBadHello, b[4])
	}
	id := SuiteID(b[5])
	if int(id) >= len(suiteList) {
		return Suite{}, nil, nil, nil, fmt.Errorf("%w: 组合 %d 越界", ErrBadHello, id)
	}
	suite = suiteList[id]
	off := 6
	salt = b[off : off+saltLen]
	off += saltLen
	n := int(b[off])
	off++
	if n != len(groups[suite.group].curves) {
		return Suite{}, nil, nil, nil, fmt.Errorf("%w: 密钥份额数量 %d 不符", ErrBadHello, n)
	}
	shares = make([][]byte, n)
	for i := 0; i < n; i++ {
		if off+2 > len(b) {
			return Suite{}, nil, nil, nil, fmt.Errorf("%w: 公钥长度截断", ErrBadHello)
		}
		l := int(binary.BigEndian.Uint16(b[off:]))
		off += 2
		if l == 0 || off+l > len(b) {
			return Suite{}, nil, nil, nil, fmt.Errorf("%w: 公钥长度非法", ErrBadHello)
		}
		shares[i] = b[off : off+l]
		off += l
	}
	if len(b)-off != hashLen(suite.Hash) {
		return Suite{}, nil, nil, nil, fmt.Errorf("%w: ServerHello 尾部长度不符", ErrBadHello)
	}
	tag = b[off:]
	return suite, salt, shares, tag, nil
}

func hashSpecOf(name string) hashSpec {
	for _, h := range hashes {
		if h.name == name {
			return h
		}
	}
	panic("cipher: 未知哈希 " + name)
}

func hashLen(name string) int { return hashSpecOf(name).new().Size() }

// macTag 用协商出的哈希做 HMAC-SHA2 标签。
func macTag(name string, key, data []byte) []byte {
	m := hmac.New(hashSpecOf(name).new, key)
	m.Write(data)
	return m.Sum(nil)
}

// hkdfExpand 是 RFC 5869 的 HKDF-Extract + HKDF-Expand（单块，n<=32）。
// 只用标准库实现，避免为一次派生引入外部依赖。
func hkdfExpand(name, info string, ikm, salt []byte, n int) []byte {
	var h hashSpec = hashSpecOf(name)
	var hf func() hash.Hash = h.new

	ext := hmac.New(hf, salt)
	ext.Write(ikm)
	prk := ext.Sum(nil)

	var out []byte
	var prev []byte
	for i := byte(1); len(out) < n; i++ {
		exp := hmac.New(hf, prk)
		exp.Write(prev)
		exp.Write([]byte(kdfLabelPrefix + info))
		exp.Write([]byte{i})
		prev = exp.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

func join(a, b []byte) []byte {
	out := make([]byte, 0, len(a)+len(b))
	out = append(out, a...)
	return append(out, b...)
}

func keyCheck(transcript [32]byte) (k [8]byte) { copy(k[:], transcript[:8]); return k }
