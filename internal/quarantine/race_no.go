//go:build !race

package quarantine

// raceBuild 在普通 go test / go build / go run 下为 false。
const raceBuild = false
