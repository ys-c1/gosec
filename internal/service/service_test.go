//go:build linux

package service

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"syscall"
	"testing"

	"gosec/internal/cap"
)

const (
	nsChildEnv = "SERVICE_NS_CHILD"
	nsOnlyEnv  = "SERVICE_NS_ONLY"
)

// isolated 在一个全新的 user+net namespace 里重跑当前测试，让它拥有完整
// 的特权能力（否则宿主机上 CapEff=0，无法验证“启动收敛”）。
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
		t.Fatalf("命名空间子进程失败（exit %d）：\n%s", ee.ExitCode(), truncate(out.Bytes()))
	}
	if err != nil {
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

func TestNewRejectsBadWhitelist(t *testing.T) {
	if _, err := New(Options{Config: Config{Whitelist: "net_raw,bogus"}, SkipBoot: true}); err == nil {
		t.Fatal("非法白名单应报错")
	}
}

func TestHandleBeforeBootFails(t *testing.T) {
	svc, err := New(Options{Config: Config{Whitelist: "net_raw"}, SkipBoot: true})
	if err != nil {
		t.Fatal(err)
	}
	if svc.Booted() {
		t.Fatal("SkipBoot 时不应标记为已启动")
	}
	if _, err := svc.Handle(Request{ID: 1}); err != ErrNotBooted {
		t.Fatalf("未启动时应返回 ErrNotBooted：%v", err)
	}
	if st := svc.Stats(); st.Requests != 0 || st.Checks != 0 {
		t.Fatalf("未启动的请求不应计入统计：%+v", st)
	}
}

func TestHandleRejectsWhenExcess(t *testing.T) {
	if !isolated(t) {
		return
	}
	// 不收敛直接服务：进程持有完整特权能力，每个请求都必须被拒绝。
	svc, err := New(Options{Config: Config{Whitelist: "net_raw"}, SkipBoot: true})
	if err != nil {
		t.Fatal(err)
	}
	svc.mu.Lock()
	svc.booted = true // 模拟“启动路径漏掉收敛”
	svc.mu.Unlock()
	if _, err := svc.Handle(Request{ID: 1}); err != ErrNotAllowed {
		t.Fatalf("未收敛时应拒绝服务：%v", err)
	}
	st := svc.Stats()
	if st.Rejected != 1 || st.Passed != 0 {
		t.Fatalf("计数不对：%+v", st)
	}
	if v := svc.Violations(); len(v) != 1 || v[0].Excess == 0 {
		t.Fatalf("应记录违规：%+v", v)
	}
}

func TestBootThenServe(t *testing.T) {
	if !isolated(t) {
		return
	}
	svc, err := New(Options{Config: Config{Whitelist: "net_bind_service"}})
	if err != nil {
		t.Fatal(err)
	}
	if !svc.Booted() {
		t.Fatal("应已完成启动")
	}
	res := svc.BootResult()
	allow := cap.MustParse("net_bind_service")
	if !res.After.Caps.Union().Subset(allow) || !res.After.Bounding.Subset(allow) {
		t.Fatalf("启动后仍有越界能力：%s bnd=%s", res.After.Caps.Union(), res.After.Bounding)
	}
	if !res.After.NoNewPrivs {
		t.Fatal("应设置 no_new_privs")
	}
	for i := 0; i < 1000; i++ {
		reply, err := svc.Handle(Request{ID: i})
		if err != nil {
			t.Fatalf("收敛后第 %d 个请求被拒：%v（excess=%s）", i, err, reply.Excess)
		}
		if !reply.Allowed {
			t.Fatalf("第 %d 个请求未允许", i)
		}
	}
	st := svc.Stats()
	if st.Requests != 1000 || st.Passed != 1000 || st.Rejected != 0 {
		t.Fatalf("计数不对：%+v", st)
	}

	// 完整审计：实际能力 + 边界集都不得越界。
	excess, bounding, err := svc.Audit()
	if err != nil {
		t.Fatal(err)
	}
	if excess != 0 || bounding != 0 {
		t.Fatalf("审计残留：%s %s", excess, bounding)
	}

	b, err := json.Marshal(svc)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) < 50 {
		t.Fatalf("序列化过短：%s", b)
	}
}

func TestWhitelistWhitespaceAndNumbers(t *testing.T) {
	// 空白分隔、十进制编号、CAP_ 前缀都应接受。
	svc, err := New(Options{Config: Config{Whitelist: "10 CAP_NET_RAW"}, SkipBoot: true})
	if err != nil {
		t.Fatalf("应接受混合写法：%v", err)
	}
	if svc.Allow() != cap.MustParse("net_bind_service,net_raw") {
		t.Fatalf("解析结果不对：%s", svc.Allow())
	}
}

func TestEmptyWhitelistIsNotNoOp(t *testing.T) {
	if !isolated(t) {
		return
	}
	// 空白名单是“不保留任何能力”，不是“不做限制”。
	svc, err := New(Options{Config: Config{Whitelist: ""}})
	if err != nil {
		t.Fatalf("空白名单应合法：%v", err)
	}
	res := svc.BootResult()
	if res.Before.Caps.Union().Count() == 0 {
		t.Fatal("启动前应持有能力")
	}
	if got := res.After.Caps.Union(); got != 0 {
		t.Fatalf("空白名单收敛后应无能力：%s", got)
	}
	if got := res.After.Bounding; got != 0 {
		t.Fatalf("空白名单收敛后边界集应为空：%s", got)
	}
	if _, err := svc.Handle(Request{ID: 1}); err != nil {
		t.Fatalf("空白名单收敛后请求应通过：%v", err)
	}
}

func TestBootIdempotent(t *testing.T) {
	if !isolated(t) {
		return
	}
	svc, err := New(Options{Config: Config{Whitelist: "net_raw"}})
	if err != nil {
		t.Fatal(err)
	}
	first := svc.BootResult()
	second, err := svc.Boot()
	if err != nil {
		t.Fatalf("重复启动失败：%v", err)
	}
	if first.After.Caps != second.After.Caps {
		t.Fatalf("重复启动改变了能力：%v → %v", first.After.Caps, second.After.Caps)
	}
	if excess, bounding, err := svc.Audit(); err != nil || excess != 0 || bounding != 0 {
		t.Fatalf("重复启动后审计失败：%s %s %v", excess, bounding, err)
	}
}
