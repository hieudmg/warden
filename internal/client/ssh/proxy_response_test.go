package ssh

import (
	"bufio"
	"io"
	"strings"
	"testing"
)

func TestExpectProxyResponseBoundsStatusAndHeaders(t *testing.T) {
	const budget = 32 * 1024
	const status = "HTTP/1.1 200 Connection established\r\n"
	const banner = "SSH-2.0-fixture\r\n"
	for name, input := range map[string]string{
		"long status":       "HTTP/1.1 200 " + strings.Repeat("x", 8*budget) + "\r\n\r\n",
		"long header":       status + "X-Long: " + strings.Repeat("x", 8*budget) + "\r\n\r\n",
		"aggregate headers": status + strings.Repeat("X-Many: value\r\n", budget) + "\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			source := strings.NewReader(input)
			if err := expectProxyResponse(bufio.NewReader(source), budget); err == nil {
				t.Fatal("accepted overlong CONNECT response head")
			}
			if consumed := len(input) - source.Len(); consumed > budget+4096 {
				t.Fatalf("read %d bytes before rejecting oversized CONNECT head", consumed)
			}
		})
	}
	makeHead := func(size int) string {
		const headerStart, end = "X: ", "\r\n\r\n"
		return status + headerStart + strings.Repeat("a", size-len(status)-len(headerStart)-len(end)) + end
	}
	br := bufio.NewReader(strings.NewReader(makeHead(budget) + banner))
	if err := expectProxyResponse(br, budget); err != nil {
		t.Fatalf("exact budget: %v", err)
	}
	if got, err := io.ReadAll(br); err != nil || string(got) != banner {
		t.Fatalf("buffered SSH banner = %q, %v", got, err)
	}
	if err := expectProxyResponse(bufio.NewReader(strings.NewReader(makeHead(budget+1)+banner)), budget); err == nil {
		t.Fatal("accepted CONNECT head one byte above budget")
	}
}
