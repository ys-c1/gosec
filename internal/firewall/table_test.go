package firewall

import (
	"strings"
	"testing"
)

func TestNormalizeProto(t *testing.T) {
	cases := map[string]string{
		"tcp":     "tcp",
		"TCP":     "tcp",
		" UdP":    "udp",
		"  tcp\t": "tcp",
		"":        "",
	}
	for in, want := range cases {
		if got := NormalizeProto(in); got != want {
			t.Errorf("NormalizeProto(%q) = %q, want %q", in, got, want)
		}
	}
}

// 结构化键不会像字符串拼接那样产生碰撞：这里特意构造拼接后会歧义的输入。
func TestKeyStructuredNoCollision(t *testing.T) {
	a := Rule{Proto: "tcp", Port: 80}.Key()
	b := Key{Proto: "tcp", Port: 80}
	if a != b {
		t.Fatalf("同语义键应相等: %+v vs %+v", a, b)
	}
	// 旧的裸字符串思路 proto+":"+port 对负端口 itoa 返回 ""，
	// 而结构体键把端口当整数，-1 与 0 绝不相等。
	neg := Rule{Proto: "tcp", Port: -1}.Key()
	zero := Rule{Proto: "tcp", Port: 0}.Key()
	if neg == zero {
		t.Fatal("负端口与 0 的结构化键不应碰撞")
	}
	if _, ok := map[Key]int{neg: 1, zero: 2}[Key{Proto: "tcp", Port: -1}]; !ok {
		t.Fatal("结构体键应可直接作为 map 键")
	}
}

func TestCompileCanonicalAllEffective(t *testing.T) {
	rs := CanonicalRules()
	if len(rs) != ScenarioRules {
		t.Fatalf("夹具规则数 = %d, want %d", len(rs), ScenarioRules)
	}
	tab, rep, err := Compile(rs, false)
	if err != nil {
		t.Fatalf("Compile 失败: %v", err)
	}
	if rep.Total != 300 || rep.Effective != 300 || rep.Shadowed != 0 {
		t.Fatalf("编译报告异常: %+v", rep)
	}
	if len(rep.Issues) != 0 {
		t.Fatalf("规范夹具不应有数据问题: %+v", rep.Issues)
	}
	if tab.Effective() != 300 || tab.Len() != 300 {
		t.Fatalf("Table 计数异常 len=%d effective=%d", tab.Len(), tab.Effective())
	}

	// 每条规则用自己的键查询，必须回到自己的编号与容器——
	// 这正是“300 条规则全部生效”的逐条证据。
	for _, r := range rs {
		d := tab.Match(r.Port, r.Proto)
		if d.Action != Forward {
			t.Fatalf("规则 #%d 应命中转发, got action=%v", r.ID, d.Action)
		}
		if d.RuleID != r.ID || d.Container != r.Container {
			t.Fatalf("规则 #%d 被错误覆盖: got #%d/%s", r.ID, d.RuleID, d.Container)
		}
	}
}

func TestCompileShadowFirstWinsAndReports(t *testing.T) {
	rs := []Rule{
		{ID: 1, Port: 80, Proto: "tcp", Container: "app-a"},
		{ID: 2, Port: 80, Proto: "TCP", Container: "app-b"}, // 归一化后同键
		{ID: 3, Port: 8080, Proto: "udp", Container: ""},    // 转发但缺容器
	}
	tab, rep, err := Compile(rs, false)
	if err != nil {
		t.Fatalf("Compile 不应报错: %v", err)
	}
	if rep.Effective != 2 || rep.Shadowed != 1 {
		t.Fatalf("effective=%d shadowed=%d, want 2/1", rep.Effective, rep.Shadowed)
	}
	if len(rep.Issues) != 2 { // 一个遮蔽 + 一个缺容器
		t.Fatalf("Issues = %d, want 2: %+v", len(rep.Issues), rep.Issues)
	}
	d := tab.Match(80, "tcp")
	if d.RuleID != 1 || d.Container != "app-a" {
		t.Fatalf("首条规则应优先, got #%d %s", d.RuleID, d.Container)
	}
	// 大写查询同样命中（协议归一化修复）。
	if d2 := tab.Match(80, "TCP"); d2.RuleID != 1 {
		t.Fatalf("大写协议应归一化命中 #1, got #%d", d2.RuleID)
	}
	// 缺容器的规则仍能命中（数据问题已报告，不静默丢弃）。
	if d3 := tab.Match(8080, "udp"); d3.RuleID != 3 || d3.Container != "" {
		t.Fatalf("规则 #3 应命中, got %+v", d3)
	}
}

func TestCompileInvalidPort(t *testing.T) {
	for _, port := range []int{-1, 65536, 100000} {
		if _, _, err := Compile([]Rule{{ID: 1, Port: port, Proto: "tcp", Container: "x"}}, false); err == nil {
			t.Fatalf("端口 %d 应编译失败", port)
		}
	}
}

func TestMatchDefaultPolicyAndDrop(t *testing.T) {
	rs := []Rule{{ID: 7, Port: 22, Proto: "tcp", Drop: true}}

	dropDefault, _, err := Compile(rs, true)
	if err != nil {
		t.Fatal(err)
	}
	if d := dropDefault.Match(443, "tcp"); d.Action != DropAction || d.RuleID != 0 {
		t.Fatalf("默认丢弃应返回无 RuleID 的 Drop, got %+v", d)
	}
	if d := dropDefault.Match(22, "tcp"); d.Action != DropAction || d.RuleID != 7 {
		t.Fatalf("显式丢弃规则应带 RuleID=7, got %+v", d)
	}

	allowDefault, _, err := Compile(rs, false)
	if err != nil {
		t.Fatal(err)
	}
	if d := allowDefault.Match(443, "tcp"); d.Action != NoMatch {
		t.Fatalf("默认放行时未命中应为 NoMatch, got %v", d.Action)
	}
}

func TestMatchZeroAlloc(t *testing.T) {
	rs := CanonicalRules()
	tab, _, err := Compile(rs, false)
	if err != nil {
		t.Fatal(err)
	}
	// 预热后 AllocsPerRun 应稳定为 0：Decision 按值返回，
	// 字符串头随结构体拷贝，底层数据来自不可变规则表。
	allocs := testing.AllocsPerRun(10000, func() {
		d := tab.Match(20000+123, "tcp")
		if d.RuleID == 0 {
			t.Fatal("应命中")
		}
	})
	if allocs != 0 {
		t.Fatalf("Match 每次分配 %.2f 次，要求 0", allocs)
	}
}

// TestTableSemanticsAgreeWithDecide 在小写规范数据上，索引表与骨架
// Decide 的“是否丢弃”语义必须完全一致（含默认策略）。
func TestTableSemanticsAgreeWithDecide(t *testing.T) {
	rs := CanonicalRules()
	for _, def := range []bool{true, false} {
		tab, _, err := Compile(rs, def)
		if err != nil {
			t.Fatal(err)
		}
		keys := CanonicalConnections(rs)
		for _, c := range keys {
			legacyDrop := Decide(rs, c.Port, c.Proto, def)
			d := tab.Match(c.Port, c.Proto)
			var tableDrop bool
			switch d.Action {
			case DropAction:
				tableDrop = true
			case NoMatch:
				tableDrop = def
			default:
				tableDrop = false
			}
			if legacyDrop != tableDrop {
				t.Fatalf("语义分歧 port=%d proto=%s def=%v: Decide=%v Table=%v",
					c.Port, c.Proto, def, legacyDrop, tableDrop)
			}
		}
	}
}

func TestReportStringContainsResult(t *testing.T) {
	r := RunAcceptance()
	if !r.AllPass() {
		t.Fatalf("验收报告存在失败项:\n%s", r.String())
	}
	if !strings.Contains(r.String(), "全部通过") {
		t.Fatal("报告应包含全部通过结论")
	}
}

func TestDecideNormalizesProto(t *testing.T) {
	rs := []Rule{{Port: 80, Proto: "tcp"}, {Port: 22, Proto: "tcp", Drop: true}}
	if Decide(rs, 80, "TCP", true) {
		t.Fatal("大写 TCP 应归一化命中 80 放行规则")
	}
	if !Decide(rs, 22, " TcP ", false) {
		t.Fatal("带空白的混合大小写应命中 22 丢弃规则")
	}
	// 与索引表在混合大小写查询下语义一致。
	tab, _, err := Compile(rs, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct {
		port  int
		proto string
	}{{80, "TCP"}, {22, "tcp"}, {443, "UDP"}} {
		legacyDrop := Decide(rs, q.port, q.proto, true)
		d := tab.Match(q.port, q.proto)
		tableDrop := d.Action == DropAction || (d.Action == NoMatch && true)
		if legacyDrop != tableDrop {
			t.Fatalf("Decide 与 Table 分歧: %+v legacy=%v table=%v", q, legacyDrop, tableDrop)
		}
	}
}

func TestShadowsUsesStructuredKey(t *testing.T) {
	// 协议大小写归一：TCP 与 tcp 是同一条匹配键，后者算被遮蔽。
	if n := Shadows([]Rule{
		{Port: 80, Proto: "tcp"},
		{Port: 80, Proto: "TCP"},
	}); n != 1 {
		t.Fatalf("大小写归一后重复应计 1, got %d", n)
	}
	// 负端口是不同的整数键，旧 itoa 拼串会把它们都拼成 "tcp:" 而误判重复。
	if n := Shadows([]Rule{
		{Port: -1, Proto: "tcp"},
		{Port: -2, Proto: "tcp"},
		{Port: 0, Proto: "tcp"},
	}); n != 0 {
		t.Fatalf("不同端口（含负值/0）不应互相遮蔽, got %d", n)
	}
	if n := Shadows(nil); n != 0 {
		t.Fatalf("空表 Shadows = %d, want 0", n)
	}
}
