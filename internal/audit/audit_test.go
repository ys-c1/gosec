package audit

import "testing"

func TestAudit(t *testing.T) {
	es := []Event{{1, "login"}, {2, "login"}, {4, "exec"}}
	if Gap(es) != 2 {
		t.Fatalf("应在第 3 条发现断号：%d", Gap(es))
	}
	if Count(es, "login") != 2 {
		t.Fatalf("login 应为 2：%d", Count(es, "login"))
	}
	if Gap([]Event{{1, "a"}, {2, "b"}}) != -1 {
		t.Fatal("连续不应有断号")
	}
}
