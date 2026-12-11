// 种子来源：每次进程重启默认从 CSPRNG 获取 64 位布局种子；
// 显式固定种子（-seed 或 GOSEC_LAYOUT_SEED）时进入可复现边界。
package aslr

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// EnvSeed 是固定布局种子的环境变量名。
const EnvSeed = "GOSEC_LAYOUT_SEED"

// FixedBoundarySeed 是验收“布局种子固定”边界使用的标准种子。
// 选一个非零、位混合充分的常量；固定它时，任意次重启都必须得到逐字节相同的布局。
const FixedBoundarySeed uint64 = 0x5EED12345678ABCD

// SeedMode 描述种子来源。
type SeedMode int

const (
	// SeedRandom 表示每次重启由 CSPRNG 现场产生种子。
	SeedRandom SeedMode = iota
	// SeedFixed 表示种子被显式固定，布局必须可精确复现。
	SeedFixed
)

// SeedResolution 是种子解析结果。
type SeedResolution struct {
	Seed uint64
	Mode SeedMode
	// Source 记录种子来自哪里（flag / env / csprng），便于报告与排障。
	Source string
}

// RandomSeed 从 crypto/rand（Linux 上即 getrandom(2)）读取 8 字节作为布局种子。
// 1200 次重启碰撞概率约 1200^2 / 2^65 ≈ 4e-14，可忽略。
func RandomSeed() (uint64, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, fmt.Errorf("aslr: 读取 CSPRNG 种子失败: %w", err)
	}
	s := binary.LittleEndian.Uint64(b[:])
	if s == 0 {
		// 0 是合法的固定种子，但作为“随机”种子会让所有随机流退化为同一起点；
		// 抽到 0 的概率为 2^-64，这里重抽一次兜底。
		var b2 [8]byte
		if _, err := rand.Read(b2[:]); err != nil {
			return 0, fmt.Errorf("aslr: 重抽 CSPRNG 种子失败: %w", err)
		}
		s = binary.LittleEndian.Uint64(b2[:])
		if s == 0 {
			return 1, nil
		}
	}
	return s, nil
}

// ParseSeed 解析用户给出的种子文本：
//   - "" / "random" / "rand"（大小写不敏感）→ CSPRNG 随机种子；
//   - "0x" / "0X" 前缀 → 十六进制；
//   - 其余按十进制解析；
//   - 也接受下划线分隔的数字（如 1_000_000）。
func ParseSeed(text string) (uint64, bool, error) {
	s := strings.TrimSpace(text)
	if s == "" || strings.EqualFold(s, "random") || strings.EqualFold(s, "rand") {
		seed, err := RandomSeed()
		return seed, false, err
	}
	s = strings.ReplaceAll(s, "_", "")
	base := 10
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		base = 16
		s = s[2:]
	}
	v, err := strconv.ParseUint(s, base, 64)
	if err != nil {
		return 0, false, fmt.Errorf("aslr: 非法布局种子 %q: %w", text, err)
	}
	return v, true, nil
}

// ResolveSeed 按优先级解析种子：显式 flag > 环境变量 > CSPRNG。
// explicit 为命令行 -seed 的值；传空串表示该 flag 未提供。
func ResolveSeed(explicit string) (SeedResolution, error) {
	if strings.TrimSpace(explicit) != "" {
		seed, fixed, err := ParseSeed(explicit)
		if err != nil {
			return SeedResolution{}, err
		}
		if fixed {
			return SeedResolution{Seed: seed, Mode: SeedFixed, Source: "flag"}, nil
		}
		return SeedResolution{Seed: seed, Mode: SeedRandom, Source: "csprng-flag"}, nil
	}
	if env := strings.TrimSpace(os.Getenv(EnvSeed)); env != "" {
		seed, fixed, err := ParseSeed(env)
		if err != nil {
			return SeedResolution{}, fmt.Errorf("aslr: 环境变量 %s: %w", EnvSeed, err)
		}
		if fixed {
			return SeedResolution{Seed: seed, Mode: SeedFixed, Source: "env"}, nil
		}
		return SeedResolution{Seed: seed, Mode: SeedRandom, Source: "csprng-env"}, nil
	}
	seed, err := RandomSeed()
	if err != nil {
		return SeedResolution{}, err
	}
	return SeedResolution{Seed: seed, Mode: SeedRandom, Source: "csprng"}, nil
}

// ErrNoSeed 保留给需要显式种子的调用方。
var ErrNoSeed = errors.New("aslr: 未提供布局种子")
