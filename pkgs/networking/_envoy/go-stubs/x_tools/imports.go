package imports

import (
	"go/format"
	"os"
	"strings"
)

type Options struct {
	Fragment   bool
	AllErrors  bool
	Comments   bool
	TabIndent  bool
	TabWidth   int
	FormatOnly bool
}

var Debug bool
var LocalPrefix string

func Process(filename string, src []byte, opt *Options) ([]byte, error) {
	if src == nil {
		var err error
		src, err = os.ReadFile(filename)
		if err != nil {
			return nil, err
		}
	}
	return format.Source(src)
}

func VendorlessPath(ipath string) string {
	const marker = "/vendor/"
	if i := strings.LastIndex(ipath, marker); i >= 0 {
		return ipath[i+len(marker):]
	}
	return strings.TrimPrefix(ipath, "vendor/")
}
