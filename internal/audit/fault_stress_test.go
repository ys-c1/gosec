package audit

import (
	"errors"
	"fmt"
	"testing"
)

// TestRepeatedFaultStress 在写入序列中反复注入 ENOSPC 与半截写，
// 验证任意多次故障后，成功记录依旧零断号、可重放、内容不串。
func TestRepeatedFaultStress(t *testing.T) {
	dir := t.TempDir()
	inj := &faultFile{}
	s, err := Open(dir, withFault(func(w walWriter) walWriter {
		inj.inner = w
		return inj
	}))
	if err != nil {
		t.Fatal(err)
	}

	// 固定节奏：每 20 条成功写入后注入一次磁盘满，共 20 次，总计 400 条成功记录。
	const totalOK, faultEvery, faults = 400, 20, 20
	inj.failOnWrites = make(map[int]bool)
	var okCount, faultCount int
	id := 0
	for okCount < totalOK {
		// 到达故障间隔且故障未凑齐：先做一次注定失败的写入。
		if okCount > 0 && okCount%faultEvery == 0 && faultCount < faults {
			inj.mu.Lock()
			inj.failOnWrites[inj.writeCalls+1] = true
			inj.partial = (faultCount % 30) + 1 // 每次半截长度不同
			inj.writeErr = noSpacePathError()
			inj.mu.Unlock()

			_, ferr := s.Append(KindLogin, fmt.Sprintf("ghost-%d", faultCount), "", nil)
			if !errors.Is(ferr, ErrNoSpace) {
				t.Fatalf("第 %d 次故障未返回 ErrNoSpace: %v", faultCount, ferr)
			}
			faultCount++
			inj.mu.Lock()
			inj.writeErr = nil
			inj.mu.Unlock()
		}
		mustAppend(t, s, KindFile, fmt.Sprintf("keep-%04d", id),
			fmt.Sprintf("payload-%04d", id))
		id++
		okCount++
	}
	// 第 20 次故障落在第 400 条成功写入之后，循环外补做。
	if faultCount < faults {
		inj.mu.Lock()
		inj.failOnWrites[inj.writeCalls+1] = true
		inj.partial = 11
		inj.writeErr = noSpacePathError()
		inj.mu.Unlock()
		if _, ferr := s.Append(KindLogin, "ghost-final", "", nil); !errors.Is(ferr, ErrNoSpace) {
			t.Fatalf("末次故障未返回 ErrNoSpace: %v", ferr)
		}
		faultCount++
		inj.mu.Lock()
		inj.writeErr = nil
		inj.mu.Unlock()
	}
	if faultCount != 20 {
		t.Fatalf("应注入 20 次故障，实际 %d", faultCount)
	}

	// 故障期间拒绝的 ghost 记录一条都不许出现。
	for i := 0; i < 20; i++ {
		if _, err := s.ByID(fmt.Sprintf("ghost-%d", i)); !errors.Is(err, ErrContextMissing) {
			t.Fatalf("故障记录 ghost-%d 不应存在", i)
		}
	}
	if g := s.Missing(); len(g) != 0 {
		t.Fatalf("多轮故障后出现断号: %+v", g)
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("多轮故障后 Verify 失败: %v", err)
	}
	if st := s.Stats(); st.LastSeq != int64(totalOK) || st.Index != totalOK {
		t.Fatalf("成功记录数不符: %+v", st)
	}

	// 关闭重开：盘上可能残留过多个半截帧，恢复后必须依旧完整连续。
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// 末次故障的半截帧仍在盘上，Open 应返回 ErrTorn 并完成截断，而不是报错退出。
	s2, err := Open(dir)
	if !errors.Is(err, ErrTorn) {
		t.Fatalf("重开应返回 ErrTorn，得到 %v", err)
	}
	defer s2.Close()
	if err := s2.Verify(); err != nil {
		t.Fatalf("重开后 Verify 失败: %v", err)
	}
	if st := s2.Stats(); st.LastSeq != int64(totalOK) || st.Index != totalOK {
		t.Fatalf("重开后记录数不符: %+v", st)
	}
	// 抽查首尾内容，确认故障没有造成字节错位/内容串台。
	first, err := s2.ByID("keep-0000")
	if err != nil || first.Context != "payload-0000" || first.Seq != 1 {
		t.Fatalf("首条记录异常: %+v err=%v", first, err)
	}
	last, err := s2.ByID(fmt.Sprintf("keep-%04d", totalOK-1))
	if err != nil || last.Seq != int64(totalOK) {
		t.Fatalf("末条记录异常: %+v err=%v", last, err)
	}
}
