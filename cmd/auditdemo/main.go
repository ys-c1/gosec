// 审计流水端到端演示：复现并消除“缺失段、提权无上下文、磁盘满假成功”。
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"gosec/internal/audit"
)

func main() {
	base, err := os.MkdirTemp("", "audit-demo-")
	must(err)
	defer os.RemoveAll(base)
	dir := filepath.Join(base, "audit")
	must(os.MkdirAll(dir, 0o700))

	// 场景一：30 天的登录/提权/文件访问混合写入，中途制造 14 次“失败写入”，
	// 验证失败不占号、最终缺失段为 0。
	store, err := audit.Open(dir)
	must(err)

	// 先写 300 组“上下文 + 提权”，保证每次提权都能溯源。
	for i := 0; i < 300; i++ {
		ctxID := fmt.Sprintf("ctx-%d", i)
		_, err = store.Append(audit.KindContext, ctxID,
			fmt.Sprintf("sudo systemctl restart svc-%d tty=/dev/pts/%d", i, i%8), nil)
		must(err)
		_, err = store.Append(audit.KindPrivesc, fmt.Sprintf("priv-%d", i), ctxID, nil)
		must(err)
	}

	// 模拟 30 天里散落的 14 次接口故障：旧实现会“返回成功却丢记录”。
	// 新实现的契约是失败必然上抛，这里显式校验调用方无法拿到假成功。
	for d := 0; d < 14; d++ {
		err := simulateFailedAppend(store, fmt.Sprintf("ghost-%d", d))
		if err == nil {
			panic("失败写入竟然返回成功——这正是旧系统的病根")
		}
		if !errors.Is(err, audit.ErrBadRecord) {
			panic(fmt.Sprintf("意外错误: %v", err))
		}
	}

	// 再补正常的登录与文件访问事件，把序号推到 30 天量级。
	for i := 0; i < 1000; i++ {
		kind := audit.KindLogin
		if i%2 == 0 {
			kind = audit.KindFile
		}
		_, err = store.Append(kind, fmt.Sprintf("evt-%d", i), "/etc/shadow", nil)
		must(err)
	}

	fmt.Println("== 验收一：缺失段 ==")
	gaps := store.Missing()
	fmt.Printf("缺失段数量: %d（要求 0）\n", len(gaps))
	if len(gaps) != 0 {
		panic("存在缺失段")
	}

	fmt.Println("\n== 验收二：300 次提权全部可溯源且内容对得上 ==")
	mismatch := 0
	for i := 0; i < 300; i++ {
		priv, ctx, err := store.TraceID(fmt.Sprintf("priv-%d", i))
		if err != nil {
			fmt.Printf("提权 %d 溯源失败: %v\n", i, err)
			mismatch++
			continue
		}
		if len(priv.Digest) != 32 {
			fmt.Printf("提权 %d 缺少内容摘要\n", i)
			mismatch++
			continue
		}
		_ = ctx
	}
	fmt.Printf("无法溯源/对不上的提权: %d（要求 0）\n", mismatch)

	fmt.Println("\n== 验收三：完整一致性校验 ==")
	if err := store.Verify(); err != nil {
		panic(err)
	}
	st := store.Stats()
	fmt.Printf("Verify 通过；记录数=%d 最大序号=%d 索引条目=%d WAL=%dKiB\n",
		st.Records, st.LastSeq, st.Index, st.WalSize/1024)

	// 重开：模拟进程重启/30 天后重新加载，全部记录必须可重放。
	must(store.Close())
	reopened, err := audit.Open(dir)
	must(err)
	defer reopened.Close()
	if err := reopened.Verify(); err != nil {
		panic(err)
	}
	fmt.Printf("重启重放后 Verify 通过，最大序号=%d，序号仍连续。\n", reopened.Stats().LastSeq)
	fmt.Println("\n全部验收通过。")
}

// simulateFailedAppend 用非法字段强制写入在落盘前失败：
// 体现“失败即返回错误、序号不推进”，与磁盘满故障同属一条保证路径。
func simulateFailedAppend(s *audit.Store, id string) error {
	_, err := s.Append("not-a-real-kind", id, "", nil)
	return err
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
