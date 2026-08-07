package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSumFileKnownValue(t *testing.T) {
	p := writeTemp(t, "a.txt", "abc")
	got, err := sumFile(p, "sha256")
	if err != nil {
		t.Fatal(err)
	}
	want := "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got != want {
		t.Errorf("got %s", got)
	}
}

func TestUnknownAlgo(t *testing.T) {
	if _, err := newHash("crc32"); err == nil {
		t.Fatal("未知算法应该报错")
	}
}

func TestGuessAlgo(t *testing.T) {
	cases := map[int]string{32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
	for n, want := range cases {
		if got := guessAlgo(strings.Repeat("a", n)); got != want {
			t.Errorf("长度 %d 应该是 %s，得到 %s", n, want, got)
		}
	}
	if guessAlgo("abc") != "" {
		t.Error("认不出的长度应该返回空")
	}
}

func TestParseManifestStripsBOM(t *testing.T) {
	// PowerShell 写出来的清单常带 BOM，首行会被污染
	text := "\ufeffba7816bf  a.txt\n# 注释\n\ndeadbeef  *b.bin\n"
	got, err := parseManifest(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("要 2 条，得到 %d", len(got))
	}
	if got[0].sum != "ba7816bf" {
		t.Errorf("BOM 没去干净: %q", got[0].sum)
	}
	if got[1].name != "b.bin" {
		t.Errorf("二进制标记 * 没剥掉: %q", got[1].name)
	}
}

func TestParseManifestRejectsBadLine(t *testing.T) {
	if _, err := parseManifest(strings.NewReader("onlyonefield\n")); err == nil {
		t.Fatal("缺文件名应该报错")
	}
}

func TestCheckDetectsMismatchAndMissing(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.txt")
	if err := os.WriteFile(good, []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.txt")
	if err := os.WriteFile(bad, []byte("xyz"), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(dir, "sums.txt")
	body := "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  good.txt\n" +
		"0000000000000000000000000000000000000000000000000000000000000000  bad.txt\n" +
		"1111111111111111111111111111111111111111111111111111111111111111  nope.txt\n"
	if err := os.WriteFile(manifest, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	ok, mismatch, missing, err := doCheck(manifest, "", dir, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if ok != 1 || mismatch != 1 || missing != 1 {
		t.Errorf("ok=%d mismatch=%d missing=%d", ok, mismatch, missing)
	}
}

func TestCollectNeedsRecursiveForDir(t *testing.T) {
	dir := t.TempDir()
	if _, err := collect([]string{dir}, false); err == nil {
		t.Fatal("目录不加 -r 应该报错")
	}
	if err := os.WriteFile(filepath.Join(dir, "x.txt"), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "y.txt"), []byte("2"), 0o644); err != nil {
		t.Fatal(err)
	}
	files, err := collect([]string{dir}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Errorf("要 2 个文件，得到 %d", len(files))
	}
}
