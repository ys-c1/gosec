//go:build !race

package keyring

// raceBuild 在普通 go test / go build 下为 false。
const raceBuild = false
