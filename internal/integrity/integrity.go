// Package integrity 做文件完整性度量比对。
package integrity

// File 是一次度量。
type File struct {
	Path   string
	Digest string
	Trusted string
}

// Tampered 返回与基准不一致的文件路径。
func Tampered(fs []File) []string {
	var out []string
	for _, f := range fs {
		if f.Digest != f.Trusted {
			out = append(out, f.Path)
		}
	}
	return out
}

// Clean 判断是否全部一致。
func Clean(fs []File) bool { return len(Tampered(fs)) == 0 }
