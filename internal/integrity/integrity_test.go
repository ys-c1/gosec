package integrity

import "testing"

func TestIntegrity(t *testing.T) {
	fs := []File{{Path: "/a", Digest: "x", Trusted: "x"}, {Path: "/b", Digest: "y", Trusted: "z"}}
	got := Tampered(fs)
	if len(got) != 1 || got[0] != "/b" {
		t.Fatalf("被篡改文件不对：%v", got)
	}
	if Clean(fs) {
		t.Fatal("有篡改不应判清洁")
	}
	if !Clean(fs[:1]) {
		t.Fatal("全部一致应判清洁")
	}
}
