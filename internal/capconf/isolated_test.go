//go:build linux

package capconf

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"syscall"
	"testing"
)

const (
	nsChildEnv = "CAPCONF_NS_CHILD"
	nsOnlyEnv  = "CAPCONF_NS_ONLY"
)

// isolated 在一个全新的 user+net namespace 里重跑当前测试。新建 userns
// 里的进程拥有完整的特权能力（等价于题面“启动时带特权能力”），宿主机
// 上 CapEff 通常是 0，无法直接验证“启动收敛”。
//
// 返回 true 表示当前已在子进程中、应继续执行用例；父进程在子进程成功
// 结束后直接返回（不重复执行）。环境不允许创建 userns 时跳过。
func isolated(t *testing.T) bool {
	t.Helper()
	if os.Getenv(nsChildEnv) == "1" {
		return os.Getenv(nsOnlyEnv) == t.Name()
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("找不到测试二进制：%v", err)
	}
	cmd := exec.Command(exe, "-test.run", "^"+regexp.QuoteMeta(t.Name())+"$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), nsChildEnv+"=1", nsOnlyEnv+"="+t.Name())
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{
			ContainerID: 0, HostID: os.Getuid(), Size: 1,
		}},
		GidMappings: []syscall.SysProcIDMap{{
			ContainerID: 0, HostID: os.Getgid(), Size: 1,
		}},
		GidMappingsEnableSetgroups: false,
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		// 子进程真的跑起来并失败了：这是用例失败，不是环境限制。
		t.Fatalf("命名空间子进程失败（exit %d）：\n%s", ee.ExitCode(), truncate(out.Bytes()))
	}
	if err != nil {
		// fork/exec 阶段被拒（EPERM 等）：环境不允许 unprivileged userns。
		t.Skipf("无法在独立 user namespace 中运行（%v）：%s", err, truncate(out.Bytes()))
	}
	t.Logf("%s 已在独立 user+net namespace 子进程中验证", t.Name())
	return false
}

func truncate(b []byte) string {
	const max = 800
	if len(b) > max {
		return string(b[len(b)-max:]) + "…"
	}
	return string(b)
}
