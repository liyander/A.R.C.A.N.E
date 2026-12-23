package device

import (
	"fmt"
	"strings"
)

// parseVMStat adds up what macOS can hand out at once.
func parseVMStat(s string) uint64 {
	var page, pages uint64
	for _, l := range strings.Split(s, "\n") {
		if _, v, ok := strings.Cut(l, "page size of "); ok {
			_, _ = fmt.Sscan(v, &page)
			continue
		}
		name, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		switch name {
		case "Pages free", "Pages inactive", "Pages speculative", "Pages purgeable":
			var n uint64
			_, _ = fmt.Sscan(strings.TrimSuffix(strings.TrimSpace(v), "."), &n)
			pages += n
		}
	}
	return page * pages
}
