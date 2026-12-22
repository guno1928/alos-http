//go:build linux && amd64

package core

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func patternBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i>>9)
	}
	return b
}

func TestWrapHTTPHandlerLargeReplies(t *testing.T) {
	const writeSize = 32 << 10
	for _, alpn := range []string{"http/1.1", "h2"} {
		for _, size := range []int{100, 100 << 10, netHTTPBufferedMax, 5 << 20} {
			for _, declare := range []bool{false, true} {
				t.Run(alpn+"/"+strconv.Itoa(size)+"/declared="+strconv.FormatBool(declare), func(t *testing.T) {
					want := patternBytes(size)
					overflow := make(chan error, 1)
					ts := newTestServer(t, testServerOptions{TLS: true, Routes: func(r *Router) {
						r.Use(func(next HandlerFunc) HandlerFunc {
							return func(req *Request, resp *Response) {
								resp.SetHeader("X-Middleware", "kept")
								next(req, resp)
							}
						})
						r.GET("/big", WrapHTTPHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
							if declare {
								w.Header().Set("Content-Length", strconv.Itoa(size))
							}
							for rest := want; len(rest) > 0; {
								n, err := w.Write(rest[:min(writeSize, len(rest))])
								if err != nil {
									t.Errorf("write: %v", err)
									return
								}
								rest = rest[n:]
							}
							if declare && size > netHTTPBufferedMax {
								_, err := w.Write([]byte("x"))
								overflow <- err
							}
						})))
					}})
					resp, err := ts.client(t, alpn).Get(ts.url("/big"))
					if err != nil {
						t.Fatal(err)
					}
					defer resp.Body.Close()
					got, err := io.ReadAll(resp.Body)
					if err != nil || !bytes.Equal(got, want) {
						t.Fatalf("got %d bytes err %v, want %d identical bytes", len(got), err, size)
					}
					if resp.Header.Get("X-Middleware") != "kept" {
						t.Fatal("middleware header lost")
					}
					if (declare || size <= netHTTPBufferedMax) && resp.ContentLength != int64(size) {
						t.Fatalf("content length %d, want %d", resp.ContentLength, size)
					}
					if declare && size > netHTTPBufferedMax {
						if err := <-overflow; !errors.Is(err, http.ErrContentLength) {
							t.Fatalf("write past the declared length returned %v", err)
						}
					}
				})
			}
		}
	}
}

func checkFirstQueryValue(t *testing.T, query, key string) {
	t.Helper()
	want := ""
	if values := parseQueryString(query)[key]; len(values) > 0 {
		want = values[0]
	}
	if got := firstQueryValue(query, key); got != want {
		t.Fatalf("firstQueryValue(%q, %q) = %q, map lookup gives %q", query, key, got, want)
	}
}

func FuzzFirstQueryValue(f *testing.F) {
	for _, query := range []string{"", "a=1", "a", "a=", "=1", "&&a=1&a=2", "x+y=1", "%61=1", "a%=1", "a%4=1", "a%zz=b%20c+d", "a=b=c", "%26=%3D"} {
		for _, key := range []string{"", "a", "x y", "a%", "a%4", "a%zz", "&", "missing"} {
			f.Add(query, key)
		}
	}
	f.Fuzz(func(t *testing.T, query, key string) {
		checkFirstQueryValue(t, query, key)
		for parsed := range parseQueryString(query) {
			checkFirstQueryValue(t, query, parsed)
		}
	})
}

func TestQueryAndFormLookupsDoNotAllocate(t *testing.T) {
	req := &Request{Query: "page=2&q=hello&sort=name"}
	if allocs := testing.AllocsPerRun(100, func() { _ = req.QueryParam("q") }); allocs != 0 {
		t.Fatalf("QueryParam allocated %v times", allocs)
	}
	body := []byte("name=bob+smith&city=x")
	form := &Request{Body: body, Headers: [][2]string{{"Content-Type", "application/x-www-form-urlencoded"}}}
	name, city := form.FormValue("name"), form.FormValue("city")
	clear(body)
	if name != "bob smith" || city != "x" {
		t.Fatalf("form values %q %q changed with the request buffer", name, city)
	}
}

func TestSendFileStaysInWorkDir(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "work")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(work, "sub"), 0o755))
	must(os.WriteFile(filepath.Join(root, "secret.txt"), []byte("secret"), 0o644))
	must(os.WriteFile(filepath.Join(work, "sub", "ok.txt"), []byte("ok"), 0o644))
	must(os.Symlink("sub/ok.txt", filepath.Join(work, "relative.txt")))
	must(os.Symlink(filepath.Join(work, "sub", "ok.txt"), filepath.Join(work, "absolute.txt")))
	must(os.Symlink("../secret.txt", filepath.Join(work, "escape.txt")))
	must(os.Symlink(filepath.Join(root, "secret.txt"), filepath.Join(work, "escapeabs.txt")))
	t.Chdir(work)
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/file", func(req *Request, resp *Response) { _ = resp.SendFile(req.QueryParam("name")) })
	}})
	for name, want := range map[string]int{
		"sub/ok.txt": 200, "relative.txt": 200, "absolute.txt": 200,
		"escape.txt": 403, "escapeabs.txt": 403, "../secret.txt": 403, filepath.Join(root, "secret.txt"): 403,
		"missing.txt": 404, "sub": 403,
	} {
		resp, err := ts.client(t, "http/1.1").Get(ts.url("/file?name=" + url.QueryEscape(name)))
		must(err)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want || (want == 200 && string(body) != "ok") {
			t.Errorf("%s: status %d body %q, want %d", name, resp.StatusCode, body, want)
		}
	}
}
