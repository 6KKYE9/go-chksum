package main

import (
	"bufio"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func newHash(name string) (hash.Hash, error) {
	switch strings.ToLower(name) {
	case "md5":
		return md5.New(), nil
	case "sha1":
		return sha1.New(), nil
	case "sha256":
		return sha256.New(), nil
	case "sha512":
		return sha512.New(), nil
	}
	return nil, fmt.Errorf("不支持的算法 %q，可选 md5/sha1/sha256/sha512", name)
}

func sumFile(path, algo string) (string, error) {
	h, err := newHash(algo)
	if err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// 校验清单一行的格式：<摘要>  <文件名>，跟 sha256sum 输出兼容
type entry struct {
	sum  string
	name string
}

func parseManifest(r io.Reader) ([]entry, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var out []entry
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimPrefix(sc.Text(), "\ufeff") // Windows 写的清单常带 BOM
		text = strings.TrimSpace(text)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		// 摘要和文件名之间可能是两个空格，也可能只有一个，还可能带 * 标记二进制
		i := strings.IndexAny(text, " \t")
		if i < 0 {
			return nil, fmt.Errorf("第 %d 行格式不对: %q", line, text)
		}
		name := strings.TrimSpace(text[i:])
		name = strings.TrimPrefix(name, "*")
		if name == "" {
			return nil, fmt.Errorf("第 %d 行缺文件名", line)
		}
		out = append(out, entry{sum: strings.ToLower(text[:i]), name: name})
	}
	return out, sc.Err()
}

// 摘要长度反推算法，省得校验时还要手动指定
func guessAlgo(sum string) string {
	switch len(sum) {
	case 32:
		return "md5"
	case 40:
		return "sha1"
	case 64:
		return "sha256"
	case 128:
		return "sha512"
	}
	return ""
}

func collect(paths []string, recursive bool) ([]string, error) {
	var files []string
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			files = append(files, p)
			continue
		}
		if !recursive {
			return nil, fmt.Errorf("%s 是目录，加 -r 才递归", p)
		}
		err = filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(files)
	return files, nil
}

func doCheck(manifest, algo string, base string, w io.Writer) (ok, bad, missing int, err error) {
	f, err := os.Open(manifest)
	if err != nil {
		return 0, 0, 0, err
	}
	defer f.Close()
	entries, err := parseManifest(f)
	if err != nil {
		return 0, 0, 0, err
	}
	for _, e := range entries {
		a := algo
		if a == "" {
			a = guessAlgo(e.sum)
		}
		if a == "" {
			return ok, bad, missing, fmt.Errorf("认不出 %s 的算法，用 -a 指定", e.name)
		}
		path := e.name
		if base != "" {
			path = filepath.Join(base, e.name)
		}
		got, err := sumFile(path, a)
		if errors.Is(err, os.ErrNotExist) {
			missing++
			fmt.Fprintf(w, "%s: 文件不存在\n", e.name)
			continue
		}
		if err != nil {
			return ok, bad, missing, err
		}
		if got == e.sum {
			ok++
			fmt.Fprintf(w, "%s: OK\n", e.name)
		} else {
			bad++
			fmt.Fprintf(w, "%s: 不匹配\n", e.name)
		}
	}
	return ok, bad, missing, nil
}

func run() error {
	algo := flag.String("a", "sha256", "算法: md5/sha1/sha256/sha512")
	check := flag.String("c", "", "按清单文件校验")
	base := flag.String("base", "", "校验时文件名相对的目录")
	recursive := flag.Bool("r", false, "目录递归")
	quiet := flag.Bool("q", false, "校验时只输出失败项")
	flag.Parse()

	if *check != "" {
		w := io.Writer(os.Stdout)
		if *quiet {
			w = io.Discard
		}
		var buf strings.Builder
		ok, bad, missing, err := doCheck(*check, "", *base, io.MultiWriter(w, &buf))
		if err != nil {
			return err
		}
		if *quiet {
			for _, line := range strings.Split(strings.TrimRight(buf.String(), "\n"), "\n") {
				if line != "" && !strings.HasSuffix(line, ": OK") {
					fmt.Println(line)
				}
			}
		}
		fmt.Printf("通过 %d，不匹配 %d，缺失 %d\n", ok, bad, missing)
		if bad > 0 || missing > 0 {
			os.Exit(1)
		}
		return nil
	}

	args := flag.Args()
	if len(args) == 0 {
		// 没给文件就摘要标准输入
		h, err := newHash(*algo)
		if err != nil {
			return err
		}
		if _, err := io.Copy(h, os.Stdin); err != nil {
			return err
		}
		fmt.Printf("%s  -\n", hex.EncodeToString(h.Sum(nil)))
		return nil
	}

	files, err := collect(args, *recursive)
	if err != nil {
		return err
	}
	for _, p := range files {
		sum, err := sumFile(p, *algo)
		if err != nil {
			return err
		}
		fmt.Printf("%s  %s\n", sum, filepath.ToSlash(p))
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		os.Exit(1)
	}
}
