package wishwire

import "strings"

const (
	ConfigSearchExec     = "warden-wish-config-search-v1"
	MaxConfigSearchQuery = 256
)

func ValidConfigSearchQuery(query string) bool {
	return len(query) <= MaxConfigSearchQuery && strings.TrimSpace(query) != "" && !strings.ContainsRune(query, 0)
}
