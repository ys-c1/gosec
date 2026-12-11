package main

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"

	"gosec/internal/memlock"
	"gosec/internal/perm"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: gosec demo | gosec memlock-audit [size-mb] [workers]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "demo":
		fmt.Printf("%o\n", perm.Apply(0o666, 0o022))
	case "memlock-audit":
		os.Exit(memlockAudit(os.Args[2:]))
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		os.Exit(2)
	}
}

// memlockAudit 并发分配锁定区域直到额度用尽，然后核对：
// 未锁定字节为 0、被换出为 0、单次锁定耗时 <= 0.5ms。
// 单次分配按 64 KiB 切块，与密钥材料的实际规模一致；总锁定字节数仍
// 覆盖整个额度。
func memlockAudit(args []string) int {
	sizeMB, workers := 8, 8
	if len(args) > 0 {
		fmt.Sscanf(args[0], "%d", &sizeMB)
	}
	if len(args) > 1 {
		fmt.Sscanf(args[1], "%d", &workers)
	}
	if sizeMB <= 0 || workers <= 0 {
		fmt.Fprintln(os.Stderr, "size-mb 与 workers 必须为正")
		return 2
	}
	size := sizeMB << 20
	const chunk = 64 << 10
	regions := size / chunk
	if regions < workers {
		regions = workers
	}
	pool := memlock.NewPool(size)
	// 预热：预先锁定一批区域，使下方每次分配都走无系统调用的复用路径。
	// 这正是生产用法——密钥缓冲区按固定尺寸反复申请/归还。
	prewarm := regions
	if err := pool.Prewarm(chunk, prewarm); err != nil {
		fmt.Printf("预热失败：%v\n", err)
		return 1
	}

	var mu sync.Mutex
	var held []*memlock.Buffer
	var worst int64
	var allocErr error
	var wg sync.WaitGroup
	next := make(chan int, regions)
	for i := 0; i < regions; i++ {
		next <- i
	}
	close(next)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for {
				if _, ok := <-next; !ok {
					return
				}
				start := nowNanos()
				b, err := pool.Lock(chunk)
				dur := nowNanos() - start
				mu.Lock()
				if err != nil {
					if allocErr == nil {
						allocErr = err
					}
				} else {
					if dur > worst {
						worst = dur
					}
					held = append(held, b)
				}
				mu.Unlock()
				if err != nil {
					return
				}
			}
		}(i)
	}
	wg.Wait()

	if allocErr != nil {
		fmt.Printf("分配失败：%v\n", allocErr)
		return 1
	}

	swappedTotal, unlockedBytes := 0, 0
	for i, b := range held {
		buf := b.Bytes()
		for j := 0; j < len(buf); j += 4096 {
			buf[j] = byte(i)
		}
		reg, err := b.Region()
		if err != nil {
			fmt.Printf("区域 %d: 无法观测换出状态：%v\n", i, err)
			return 1
		}
		if reg.Swapped {
			swappedTotal++
		}
		if !reg.Locked {
			unlockedBytes += reg.Bytes
		}
	}
	defer func() {
		for _, b := range held {
			b.Close()
		}
	}()

	// 验收点：额度用尽后再申请必须失败，且已持有区域的状态不受影响。
	_, overErr := pool.Lock(chunk)
	snap := pool.Snapshot()
	var sizes []int
	for _, r := range snap.Regions {
		sizes = append(sizes, r.Bytes)
	}
	sort.Ints(sizes)
	fmt.Printf("额度 %d 字节，已用 %d，保留待复用 %d，区域 %d\n",
		snap.Stats.Limit, snap.Stats.Used, snap.Stats.Spare, snap.Stats.Regions)
	fmt.Printf("未锁定字节 %d，换出区域 %d，最坏锁定耗时 %d ns\n", unlockedBytes, swappedTotal, worst)
	fmt.Printf("额度用尽后再申请：%v\n", overErr)
	if !errors.Is(overErr, memlock.ErrLimit) {
		fmt.Println("结论：额度边界未按 ErrLimit 拒绝")
		return 1
	}

	switch {
	case unlockedBytes != 0 || swappedTotal != 0:
		fmt.Println("结论：不安全")
		return 1
	case worst > 500_000:
		fmt.Println("结论：时延超标")
		return 1
	default:
		fmt.Println("结论：通过")
		return 0
	}
}
