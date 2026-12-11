package ptrace

import "testing"

const sampleStatus = `Name:	piskv
Umask:	0022
State:	S (sleeping)
Tgid:	7331
Pid:	7331
PPid:	1
Uid:	42000	42000	42000	42000
Gid:	42000	42000	42000	42000
FDSize:	64
Groups:
CapInh:	0000000000000000
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	000001ffffffffff
CapAmb:	0000000000000000
Seccomp:	2
`

const sampleStatusPriv = `Name:	debugger
Pid:	9001
Uid:	0	0	0	0
Gid:	0	0	0	0
CapEff:	0000000000200000
`

func TestParseCapEff(t *testing.T) {
	// 1<<19 = 0x80000 → 位图 0x200000? 注意 CapEff 是 64 位十六进制，
	// bit19 对应数值 524288 = 0x80000；这里用直接构造的位图验证位判定。
	if ParseCapEff("0000000000080000") != true {
		t.Fatal("CapEff bit19 置位时应识别 CAP_SYS_PTRACE")
	}
	if ParseCapEff("0000000000000000") != false {
		t.Fatal("空能力位图不应有 CAP_SYS_PTRACE")
	}
	if ParseCapEff("not-hex") != false {
		t.Fatal("非法 CapEff 应失败关闭返回 false")
	}
	// 完整 root 位图（常见 CapEff=000001ffffffffff）包含 bit19。
	if ParseCapEff("000001ffffffffff") != true {
		t.Fatal("root 全能力位图应包含 CAP_SYS_PTRACE")
	}
}

func TestParseStatusCreds(t *testing.T) {
	c, err := ParseStatusCreds([]byte(sampleStatus), 7331)
	if err != nil {
		t.Fatal(err)
	}
	if c.UID != 42000 || c.GID != 42000 || c.PID != 7331 {
		t.Fatalf("凭据解析错误：%+v", c)
	}
	if c.CapSysPtrace {
		t.Fatal("无能力进程不应被识别为持有 CAP_SYS_PTRACE")
	}

	p, err := ParseStatusCreds([]byte(sampleStatusPriv), 9001)
	if err != nil {
		t.Fatal(err)
	}
	if p.UID != 0 || p.GID != 0 || p.PID != 9001 {
		t.Fatalf("特权进程凭据解析错误：%+v", p)
	}
	// sampleStatusPriv 的 CapEff=0x200000 是 bit21(CAP_SYS_ADMIN)，
	// 不含 bit19(CAP_SYS_PTRACE=0x80000)。
	if p.CapSysPtrace {
		t.Fatal("CapEff=0x200000 只含 CAP_SYS_ADMIN，不应误判 CAP_SYS_PTRACE")
	}
}

func TestParseStatusCredsErrors(t *testing.T) {
	if _, err := ParseStatusCreds([]byte("Name: x\nPid: 1\n"), 1); err == nil {
		t.Fatal("缺少 Uid/Gid/CapEff 应报错")
	}
	if _, err := ParseStatusCreds([]byte("Uid: bad\ngid: 0\nCapEff: 0\n"), 1); err == nil {
		t.Fatal("非法 UID 应报错")
	}
}

func TestCurrentCredsAndYamaLive(t *testing.T) {
	c := CurrentCreds()
	if c.PID <= 0 || c.UID < 0 || c.GID < 0 {
		t.Fatalf("当前凭据异常：%+v", c)
	}
	t.Logf("当前进程凭据：uid=%d gid=%d pid=%d cap_sys_ptrace=%v", c.UID, c.GID, c.PID, c.CapSysPtrace)

	if scope, ok := YamaScope(); ok {
		if scope < 0 || scope > 3 {
			t.Fatalf("Yama scope 越界：%d", scope)
		}
		t.Logf("宿主 Yama ptrace_scope=%d：%s", scope, DescribeYamaScope(scope))
	} else {
		t.Log("本机无 Yama ptrace_scope（跳过档位断言）")
	}
}
