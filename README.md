# go-chksum

编解码这种小事，犯不着每次都跑在线工具网站溜一圈。

算文件摘要，也能按清单批量校验。输出格式跟 `sha256sum` 兼容，两边可以互相喂。

## 用法

```
go run . file.zip                     # sha256 摘要
go run . -a md5 file.zip              # 换算法
go run . -r ./dist                    # 递归整个目录
go run . -r ./dist > sums.txt         # 存成清单
go run . -c sums.txt                  # 按清单校验
go run . -c sums.txt -base ./dist     # 清单里是相对路径时指定根目录
go run . -c sums.txt -q               # 只报失败项
cat file | go run .                   # 摘要标准输入
```

## 参数

| 参数 | 说明 |
|------|------|
| `-a` | md5 / sha1 / sha256 / sha512，默认 sha256 |
| `-c` | 校验清单文件 |
| `-base` | 校验时文件名相对哪个目录 |
| `-r` | 目录递归 |
| `-q` | 校验时只打印不通过的 |

校验时算法是按摘要长度猜的（32/40/64/128 位分别对应 md5/sha1/sha256/sha512），所以清单里混着不同算法也能校。

有不匹配或缺失文件时退出码是 1，可以直接串在 CI 里。清单解析会剥掉 UTF-8 BOM 和 `*` 二进制标记——Windows 上的编辑器和 `sha256sum -b` 会带这两样。
