// Package configsearch shares local and hosted config-search ranking and output.
package configsearch

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/lithammer/fuzzysearch/fuzzy"

	"warden/internal/model"
)

type configSearchScore struct {
	matched        int
	normalizedTypo float64
	exact          int
	prefix         int
	originalIndex  int
}

// Write renders legacy config-search results from metadata in source order. Redaction
// is for display only: matching uses full hosts and origins, and never uses notes.
func Write(w io.Writer, query string, sshConns []model.SSHConnection, dbConns []model.DBConnection, httpConns []model.HTTPConnection, tree bool) error {
	queryWords := configSearchWords(query)
	matchAll := strings.TrimSpace(query) == ""
	sshNames := make(map[int64]string, len(sshConns))
	type matchedSSH struct {
		connection model.SSHConnection
		score      configSearchScore
	}
	var sshMatches []matchedSSH
	for index, conn := range sshConns {
		if conn.Archived {
			continue
		}
		sshNames[conn.ID] = conn.Name
		if score, ok := scoreConfigSearch(queryWords, matchAll, conn.Name, conn.Host); ok {
			score.originalIndex = index
			sshMatches = append(sshMatches, matchedSSH{connection: conn, score: score})
		}
	}
	sort.SliceStable(sshMatches, func(i, j int) bool {
		return lessConfigSearchScore(sshMatches[i].score, sshMatches[j].score)
	})

	type matchedDatabase struct {
		connection model.DBConnection
		name       string
		score      configSearchScore
	}
	var dbMatches []matchedDatabase
	index := 0
	for _, conn := range dbConns {
		if conn.Archived {
			continue
		}
		for _, database := range conn.Databases {
			if score, ok := scoreConfigSearch(queryWords, matchAll, conn.Name, conn.Host, database.Name); ok {
				score.originalIndex = index
				dbMatches = append(dbMatches, matchedDatabase{connection: conn, name: database.Name, score: score})
			}
			index++
		}
	}
	sort.SliceStable(dbMatches, func(i, j int) bool {
		return lessConfigSearchScore(dbMatches[i].score, dbMatches[j].score)
	})

	type matchedHTTP struct {
		connection model.HTTPConnection
		score      configSearchScore
	}
	var httpMatches []matchedHTTP
	for index, conn := range httpConns {
		if conn.Archived {
			continue
		}
		if score, ok := scoreConfigSearch(queryWords, matchAll, conn.Name, conn.Origin); ok {
			score.originalIndex = index
			httpMatches = append(httpMatches, matchedHTTP{connection: conn, score: score})
		}
	}
	sort.SliceStable(httpMatches, func(i, j int) bool { return lessConfigSearchScore(httpMatches[i].score, httpMatches[j].score) })
	if len(sshMatches) == 0 && len(dbMatches) == 0 && len(httpMatches) == 0 {
		_, err := fmt.Fprintln(w, "No matching connections.")
		return err
	}

	sectionWritten := false
	if err := writeSection(w, "SSH", sshMatches, tree, &sectionWritten, func(match matchedSSH) string {
		conn := match.connection
		return sanitizeConfigSearchField(conn.Name) + " — " + sanitizeConfigSearchField(maskSearchHost(conn.Host)) + searchNote(conn.Note)
	}); err != nil {
		return err
	}
	if err := writeSection(w, "DB", dbMatches, tree, &sectionWritten, func(match matchedDatabase) string {
		conn := match.connection
		database := sanitizeConfigSearchField(match.name)
		entry := sanitizeConfigSearchField(conn.Name) + "/" + database + " — " + sanitizeConfigSearchField(maskSearchHost(conn.Host)) + "/" + database
		if conn.SSHConnectionID != 0 {
			sshName, ok := sshNames[conn.SSHConnectionID]
			if !ok {
				sshName = fmt.Sprintf("unavailable (id: %d)", conn.SSHConnectionID)
			}
			entry += " — SSH: " + sanitizeConfigSearchField(sshName)
		}
		return entry + searchNote(conn.Note)
	}); err != nil {
		return err
	}
	return writeSection(w, "HTTP", httpMatches, tree, &sectionWritten, func(match matchedHTTP) string {
		conn := match.connection
		return sanitizeConfigSearchField(conn.Name) + " — " + sanitizeConfigSearchField(maskSearchOrigin(conn.Origin)) + searchNote(conn.Note)
	})
}

func writeSection[T any](w io.Writer, name string, matches []T, tree bool, sectionWritten *bool, render func(T) string) error {
	if len(matches) == 0 {
		return nil
	}
	if *sectionWritten {
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}
	*sectionWritten = true
	if _, err := fmt.Fprintln(w, name); err != nil {
		return err
	}
	for i, match := range matches {
		prefix := "- "
		if tree {
			prefix = "├── "
			if i == len(matches)-1 {
				prefix = "└── "
			}
		}
		if _, err := fmt.Fprintln(w, prefix+render(match)); err != nil {
			return err
		}
	}
	return nil
}

func searchNote(note string) string {
	if note == "" {
		return ""
	}
	return " — Note: " + sanitizeConfigSearchField(note)
}

func scoreConfigSearch(queryWords []string, matchAll bool, fields ...string) (configSearchScore, bool) {
	if len(queryWords) == 0 {
		return configSearchScore{}, matchAll
	}

	targetWords := make([]string, 0)
	for _, field := range fields {
		targetWords = append(targetWords, configSearchWords(field)...)
	}

	var score configSearchScore
	for _, queryWord := range queryWords {
		best, ok := bestConfigSearchWord(queryWord, targetWords)
		if !ok {
			continue
		}
		score.matched++
		score.normalizedTypo += best.normalizedTypo
		score.exact += best.exact
		score.prefix += best.prefix
	}
	return score, score.matched > 0
}

type configSearchWordScore struct {
	normalizedTypo float64
	exact          int
	prefix         int
}

func bestConfigSearchWord(queryWord string, targetWords []string) (configSearchWordScore, bool) {
	var best configSearchWordScore
	found := false
	for _, targetWord := range targetWords {
		candidate, ok := scoreConfigSearchWord(queryWord, targetWord)
		if !ok {
			continue
		}
		if !found || lessConfigSearchWordScore(candidate, best) {
			best, found = candidate, true
		}
	}
	return best, found
}

func scoreConfigSearchWord(queryWord, targetWord string) (configSearchWordScore, bool) {
	queryWord = strings.ToLower(queryWord)
	targetWord = strings.ToLower(targetWord)
	if queryWord == "" || targetWord == "" {
		return configSearchWordScore{}, false
	}

	candidate := targetWord
	prefix := false
	if len([]rune(targetWord)) > len([]rune(queryWord)) {
		prefixRunes := []rune(targetWord)[:len([]rune(queryWord))]
		prefixDistance := fuzzy.LevenshteinDistance(queryWord, string(prefixRunes))
		if prefixDistance < fuzzy.LevenshteinDistance(queryWord, targetWord) {
			candidate = string(prefixRunes)
			prefix = true
		}
	}

	distance := fuzzy.LevenshteinDistance(queryWord, candidate)
	if distance > configSearchMaxDistance(len([]rune(queryWord))) {
		return configSearchWordScore{}, false
	}
	maxLength := len([]rune(queryWord))
	if candidateLength := len([]rune(candidate)); candidateLength > maxLength {
		maxLength = candidateLength
	}
	score := configSearchWordScore{normalizedTypo: float64(distance) / float64(maxLength)}
	if distance == 0 && !prefix {
		score.exact = 1
	}
	if prefix {
		score.prefix = 1
	}
	return score, true
}

func lessConfigSearchWordScore(a, b configSearchWordScore) bool {
	if a.normalizedTypo != b.normalizedTypo {
		return a.normalizedTypo < b.normalizedTypo
	}
	if a.exact != b.exact {
		return a.exact > b.exact
	}
	return a.prefix > b.prefix
}

func lessConfigSearchScore(a, b configSearchScore) bool {
	if a.matched != b.matched {
		return a.matched > b.matched
	}
	if a.normalizedTypo != b.normalizedTypo {
		return a.normalizedTypo < b.normalizedTypo
	}
	if a.exact != b.exact {
		return a.exact > b.exact
	}
	if a.prefix != b.prefix {
		return a.prefix > b.prefix
	}
	return a.originalIndex < b.originalIndex
}

func configSearchWords(value string) []string {
	return strings.FieldsFunc(strings.ToLower(strings.TrimSpace(value)), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}

func configSearchMaxDistance(queryLength int) int {
	if queryLength <= 1 {
		return 0
	}
	maxDistance := queryLength / 3
	if maxDistance < 1 {
		return 1
	}
	return maxDistance
}

const invalidSearchHost = "<invalid host>"

// maskSearchHost is presentation-only: matching and connection operations use
// the original profile. Only a verified IPv6 literal bypasses DNS masking.
func maskSearchHost(host string) string {
	if ipv6SearchHost(host) {
		return host
	}
	if literal, ok := strings.CutPrefix(host, "["); ok {
		if literal, ok := strings.CutSuffix(literal, "]"); ok && ipv6SearchHost(literal) {
			return host
		}
	}
	if hostname, port, err := net.SplitHostPort(host); err == nil {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return invalidSearchHost
		}
		if strings.HasPrefix(host, "[") {
			if ipv6SearchHost(hostname) {
				return host
			}
			return invalidSearchHost
		}
		masked := maskSearchHostname(hostname)
		if masked == invalidSearchHost {
			return masked
		}
		return net.JoinHostPort(masked, port)
	}
	return maskSearchHostname(host)
}

func ipv6SearchHost(host string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is6() {
		return false
	}
	// netip accepts opaque zone strings. Limit display to unreserved
	// characters so a zone cannot smuggle endpoint delimiters.
	return strings.IndexFunc(addr.Zone(), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' || r == '~')
	}) < 0
}

func maskSearchHostname(host string) string {
	name := strings.TrimSuffix(host, ".")
	if len(name) > 253 {
		return invalidSearchHost
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.IndexFunc(label, func(r rune) bool {
				return r != '-' && r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r)
			}) >= 0 {
			return invalidSearchHost
		}
	}
	if first, _, ok := strings.Cut(host, "."); ok {
		return first + ".*"
	}
	return host
}

func maskSearchOrigin(origin string) string {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return origin
	}
	masked := maskSearchHost(u.Host)
	if masked == invalidSearchHost {
		return masked
	}
	if masked == u.Host {
		return origin
	}
	u.Host = masked
	return u.String()
}

func sanitizeConfigSearchField(value string) string {
	var b strings.Builder
	for _, r := range value {
		switch r {
		case '\x1b':
			b.WriteString(`\x1b`)
		case '\r':
			b.WriteString(`\r`)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}
