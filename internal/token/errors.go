package token

import "errors"

// 注册表操作错误。
var (
	// ErrEmptyID 表示用空字符串登记令牌。
	ErrEmptyID = errors.New("token: 空令牌 ID")
	// ErrExists 表示重复登记同一 ID。
	ErrExists = errors.New("token: 令牌已存在")
)
