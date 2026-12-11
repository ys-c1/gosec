package ptrace

import (
	"bytes"
	"testing"
)

func TestKeyHolderCopiesAreIndependentAndConsistent(t *testing.T) {
	seedKey := DeriveKey("unit-test-key")
	original := append([]byte(nil), seedKey...)
	holder := NewKeyHolder(HolderUID, HolderPID, seedKey)

	// 构造后修改入参切片不影响持有者（NewKeyHolder 必须复制）。
	seedKey[0] ^= 0xFF
	if !holder.EqualKey(original) {
		t.Fatal("NewKeyHolder 未复制入参，外部修改污染了持钥进程")
	}

	fp := holder.Fingerprint()
	if len(fp) != 64 {
		t.Fatalf("SHA-256 指纹长度应为 64 hex，got %d", len(fp))
	}

	// 300 次读取：每份副本都与权威密钥一致，且副本之间互不共享底层数组。
	copies := make([][]byte, TicketKeyCopies)
	for i := 0; i < TicketKeyCopies; i++ {
		copies[i] = holder.ReadKey()
		if !holder.EqualKey(copies[i]) {
			t.Fatalf("第 %d 份读出密钥与权威密钥不一致", i)
		}
		if FingerprintBytes(copies[i]) != fp {
			t.Fatalf("第 %d 份指纹不一致", i)
		}
	}
	if holder.ReadCount() != TicketKeyCopies {
		t.Fatalf("读取计数=%d，want %d", holder.ReadCount(), TicketKeyCopies)
	}

	// 篡改一份读出副本不得影响其他副本与权威密钥。
	copies[0][0] ^= 0xFF
	if !holder.EqualKey(copies[1]) {
		t.Fatal("读取副本之间存在别名共享，篡改一份影响了另一份")
	}
	if !holder.EqualKey(DeriveKey("unit-test-key")) {
		t.Fatal("篡改读出副本污染了持钥进程的权威密钥")
	}
}

func TestAttachSessionReadPath(t *testing.T) {
	holder := NewKeyHolder(HolderUID, HolderPID, TicketKey)
	g := NewGate(DefaultConfig())

	// 未授权：拿不到 Session。
	nilSess, d := g.Attach(holder, attackCaller(0), false)
	if d.Allow || nilSess != nil {
		t.Fatalf("跨用户附加应失败且无 Session，sess=%v d=%+v", nilSess, d)
	}
	if holder.ReadCount() != 0 {
		t.Fatal("未授权附加不应产生任何密钥读取")
	}

	// 授权边界（同 UID 不同 PID）：Session 可读且内容一致。
	caller := Creds{UID: HolderUID, PID: BoundaryPIDBase + 7}
	sess, d := g.Attach(holder, caller, false)
	if !d.Allow || sess == nil {
		t.Fatalf("同用户边界附加应成功：%+v", d)
	}
	if sess.Caller() != caller {
		t.Fatal("Session 未记录调用方凭据")
	}
	if sess.Target() != holder.Creds() {
		t.Fatal("Session 未记录目标凭据")
	}
	got := sess.ReadKey()
	if !bytes.Equal(got, TicketKey) {
		t.Fatal("Session 读出的密钥与 TicketKey 不一致")
	}
}

func TestDeriveKeyDeterministic(t *testing.T) {
	a := DeriveKey("same-seed")
	b := DeriveKey("same-seed")
	c := DeriveKey("other-seed")
	if !bytes.Equal(a, b) {
		t.Fatal("相同种子应派生相同密钥")
	}
	if bytes.Equal(a, c) {
		t.Fatal("不同种子不应派生相同密钥")
	}
	if len(a) != KeySize {
		t.Fatalf("密钥长度=%d，want %d", len(a), KeySize)
	}
}
