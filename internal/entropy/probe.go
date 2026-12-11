package entropy

import (
	"context"
	"sync"
	"time"
)

// ConsistencyReport 是“并发读取观测到的水位一致”的实测证据。
type ConsistencyReport struct {
	// Readers 是固定平台屏障读的并发读者数量。
	Readers int
	// PlateauValue 是固定水位平台上所有屏障读者读到的水位。
	PlateauValue int
	// PlateauAllEqual 表示同一平台上所有读者读数完全一致。
	PlateauAllEqual bool
	// PlateauAllSufficient 表示所有读者对同一水位的充足判定一致为 true。
	PlateauAllSufficient bool
	// ConcurrentReaders 是并发读写阶段的读者数量。
	ConcurrentReaders int
	// ConcurrentSamples 是并发读写阶段每个读者的采样次数。
	ConcurrentSamples int
	// SequencesMonotonic 表示每个读者观测到的水位序列单调不减。
	SequencesMonotonic bool
	// AllValuesValid 表示所有观测值都落在合法发布区间内。
	AllValuesValid bool
	// WriterSteps 是并发写阶段的注入步数。
	WriterSteps int
}

// RunConsistencyProbe 用两组并发实验验证水位读取的一致性：
//
//	A. 屏障读：池固定在“恰好等于阈值”的平台上，readers 个读者同时放行，
//	   每个读者原子读取 Bits 并调用 Sufficient，结果必须全部相同；
//	B. 并发读写：一个写者逐位注入，少量读者紧循环采样，每个读者
//	   看到的序列必须单调不减，且每个值都是合法发布值。
func RunConsistencyProbe(readers int) ConsistencyReport {
	if readers <= 0 {
		readers = 64
	}
	const concurrentReaders = 16
	const concurrentSamples = 500
	const writerSteps = 500
	rep := ConsistencyReport{
		Readers:           readers,
		ConcurrentReaders: concurrentReaders,
		ConcurrentSamples: concurrentSamples,
		WriterSteps:       writerSteps,
	}

	// ---- A. 固定平台上的屏障并发读（水位 = 阈值，边界平台）----
	plateau, err := NewPoolWithBits(DefaultLowMarkBits, DefaultLowMarkBits)
	if err != nil {
		// 常量阈值不可能出错；保留防御。
		rep.PlateauAllEqual = false
		return rep
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	values := make([]int, readers)
	verdicts := make([]bool, readers)
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			snap := plateau.Snapshot()
			values[idx] = snap.Bits
			verdicts[idx] = Sufficient(snap)
		}(i)
	}
	close(start)
	wg.Wait()

	rep.PlateauValue = values[0]
	rep.PlateauAllEqual = true
	rep.PlateauAllSufficient = true
	for i := 1; i < readers; i++ {
		if values[i] != rep.PlateauValue {
			rep.PlateauAllEqual = false
		}
		if !verdicts[i] || !verdicts[0] {
			rep.PlateauAllSufficient = false
		}
	}

	// ---- B. 并发写 / 读：原子水位的线性化观测 ----
	pool, err := NewPool(1 << 30) // 阈值很大，写阶段不会越线，只观测水位
	if err != nil {
		return rep
	}
	samples := make([][]int, rep.ConcurrentReaders)
	var rwg sync.WaitGroup
	for r := 0; r < rep.ConcurrentReaders; r++ {
		rwg.Add(1)
		go func(idx int) {
			defer rwg.Done()
			vals := make([]int, 0, rep.ConcurrentSamples)
			for k := 0; k < rep.ConcurrentSamples; k++ {
				vals = append(vals, pool.Bits())
			}
			samples[idx] = vals
		}(r)
	}
	for k := 1; k <= rep.WriterSteps; k++ {
		pool.AddBits(1)
	}
	rwg.Wait()

	rep.SequencesMonotonic = true
	rep.AllValuesValid = true
	for _, vals := range samples {
		previous := -1
		for _, v := range vals {
			if v < previous {
				rep.SequencesMonotonic = false
			}
			if v < 0 || v > rep.WriterSteps {
				rep.AllValuesValid = false
			}
			previous = v
		}
	}
	return rep
}

// BoundaryReport 是“水位恰好等于阈值”边界不退化的实测证据。
type BoundaryReport struct {
	Mark              int
	BelowSufficient   bool // Bits=Mark-1 的判定，期望 false
	AtSufficient      bool // Bits=Mark   的判定，期望 true
	AboveSufficient   bool // Bits=Mark+1 的判定，期望 true
	OneBitAtMarkOne   bool // 小阈值 Mark=1、Bits=1，期望 true
	WaitAtEquality    time.Duration
	WaitAtEqualityOK  bool
	RepeatIterations  int
	RepeatStable      bool
	BelowBlocksFor    time.Duration
	BelowBlocksAsNeed bool // 低水位 Wait 在短超时内保持阻塞（返回 DeadlineExceeded）
}

// RunBoundaryProbe 覆盖阈值前后一位、恰好等值、小阈值以及等值点
// Wait 立即返回与 10 万次重复判定的稳定性。
func RunBoundaryProbe() BoundaryReport {
	mark := DefaultLowMarkBits
	rep := BoundaryReport{
		Mark:             mark,
		BelowSufficient:  Sufficient(State{Bits: mark - 1, LowMark: mark}),
		AtSufficient:     Sufficient(State{Bits: mark, LowMark: mark}),
		AboveSufficient:  Sufficient(State{Bits: mark + 1, LowMark: mark}),
		OneBitAtMarkOne:  Sufficient(State{Bits: 1, LowMark: 1}),
		RepeatIterations: 100_000,
		RepeatStable:     true,
	}

	// 等值点：Wait 必须立即放行，不引入额外等待或退化。
	equal, err := NewPoolWithBits(mark, mark)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		t0 := time.Now()
		werr := equal.Wait(ctx)
		rep.WaitAtEquality = time.Since(t0)
		rep.WaitAtEqualityOK = werr == nil
		cancel()
	}

	// 低水位：Wait 必须真正阻塞到 ctx 超时（这里用 25ms 探针）。
	low, err := NewPool(mark)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
		t0 := time.Now()
		werr := low.Wait(ctx)
		rep.BelowBlocksFor = time.Since(t0)
		rep.BelowBlocksAsNeed = werr == context.DeadlineExceeded
		cancel()
	}

	// 等值判定重复 10 万次，结果必须始终为 true（边界不退化）。
	for i := 0; i < rep.RepeatIterations; i++ {
		if !Sufficient(State{Bits: mark, LowMark: mark}) {
			rep.RepeatStable = false
			break
		}
	}
	return rep
}
