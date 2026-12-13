package decoy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxDecoyBodyBytes         = 4096
	maxDecoyUpstreamRespBytes = 1 << 20 // 1 MiB
)

// Handler serves convincing normal HTTPS responses for any unauthenticated request
// or active probe, never revealing the existence of the VeilTLS VPN endpoint.
type Handler struct {
	serverHeader string
	title        string
	tokenHeader  string
	staticRoot   *os.Root
	staticFS     http.Handler
	proxy        *httputil.ReverseProxy
}

// New constructs a hardened decoy HTTP handler. Priority:
// 1. StaticDir (confined via os.OpenRoot, directory listings disabled)
// 2. UpstreamURL (safe ReverseProxy.Rewrite with SSRF-blocking DialContext)
// 3. Built-in minimal static HTTPS status website
func New(siteTitle, staticDir, upstreamURL, serverHeader, tokenHeader string) (*Handler, error) {
	if siteTitle == "" {
		siteTitle = "Edge Status"
	}
	if serverHeader == "" {
		serverHeader = "nginx"
	}
	h := &Handler{
		serverHeader: serverHeader,
		title:        siteTitle,
		tokenHeader:  tokenHeader,
	}

	if strings.TrimSpace(staticDir) != "" {
		abs, err := filepath.Abs(staticDir)
		if err != nil {
			return nil, fmt.Errorf("decoy static_dir: %w", err)
		}
		root, err := os.OpenRoot(abs)
		if err != nil {
			return nil, fmt.Errorf("open decoy static_dir %q: %w", abs, err)
		}
		h.staticRoot = root
		h.staticFS = http.FileServerFS(noDirListFS{fsys: root.FS()})
		return h, nil
	}

	if strings.TrimSpace(upstreamURL) != "" {
		u, err := url.Parse(upstreamURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("invalid decoy upstream_url %q", upstreamURL)
		}
		rp := &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(u)
				pr.Out.Host = u.Host
				// Explicitly strip all VPN/upgrade/forwarding/credential headers before proxying to decoy upstream
				pr.Out.Header.Del("Upgrade")
				pr.Out.Header.Del("Connection")
				pr.Out.Header.Del("Sec-WebSocket-Key")
				pr.Out.Header.Del("Sec-WebSocket-Version")
				pr.Out.Header.Del("X-Forwarded-For")
				pr.Out.Header.Del("X-Forwarded-Host")
				pr.Out.Header.Del("X-Forwarded-Proto")
				pr.Out.Header.Del("Forwarded")
				pr.Out.Header.Del("X-Real-IP")
				pr.Out.Header.Del("Authorization")
				pr.Out.Header.Del("Cookie")
				for k := range pr.Out.Header {
					if strings.HasPrefix(strings.ToLower(k), "proxy-") {
						pr.Out.Header.Del(k)
					}
				}
				if h.tokenHeader != "" {
					pr.Out.Header.Del(h.tokenHeader)
				}
			},
			Transport: &http.Transport{
				DialContext:           safePublicDialContext,
				TLSHandshakeTimeout:   5 * time.Second,
				ResponseHeaderTimeout: 5 * time.Second,
				IdleConnTimeout:       30 * time.Second,
				MaxIdleConns:          16,
				MaxConnsPerHost:       32,
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
				},
			},
			ModifyResponse: func(resp *http.Response) error {
				// Strip upstream headers that could leak origin identity, weaken security headers, or duplicate ServeHTTP headers.
				resp.Header.Del("Set-Cookie")
				resp.Header.Del("Alt-Svc")
				resp.Header.Del("X-Powered-By")
				resp.Header.Del("Server")
				resp.Header.Del("X-Content-Type-Options")
				resp.Header.Del("X-Frame-Options")
				resp.Header.Del("Referrer-Policy")
				resp.Header.Del("Strict-Transport-Security")

				// Allow Location ONLY if single-valued strict relative path (no scheme, host, userinfo, //, or /\).
				locs := resp.Header.Values("Location")
				if len(locs) > 0 {
					safe := false
					if len(locs) == 1 {
						loc := locs[0]
						if strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, "//") && !strings.HasPrefix(loc, `/\`) {
							if lu, lerr := url.Parse(loc); lerr == nil && lu.Scheme == "" && lu.Host == "" && lu.User == nil {
								safe = true
							}
						}
					}
					if !safe {
						resp.Header.Del("Location")
					}
				}

				if resp.ContentLength > maxDecoyUpstreamRespBytes {
					if resp.Body != nil {
						_ = resp.Body.Close()
					}
					return errors.New("decoy upstream response exceeds size limit")
				}
				if resp.Body != nil {
					if resp.ContentLength < 0 {
						resp.Header.Del("Content-Length")
					}
					resp.Body = &limitedReadCloser{
						Reader: io.LimitReader(resp.Body, maxDecoyUpstreamRespBytes),
						Closer: resp.Body,
					}
				}
				return nil
			},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
				h.serveBuiltin(w, r)
			},
		}
		h.proxy = rp
		return h, nil
	}

	return h, nil
}

// Close releases any open static root directory handle.
func (h *Handler) Close() error {
	if h.staticRoot != nil {
		return h.staticRoot.Close()
	}
	return nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Cap any request body to stop slowloris / body-flood attacks against decoy endpoints.
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxDecoyBodyBytes)
	}

	w.Header().Set("Server", h.serverHeader)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")

	if h.staticFS != nil {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		h.staticFS.ServeHTTP(w, r)
		return
	}
	if h.proxy != nil {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		h.proxy.ServeHTTP(w, r)
		return
	}
	h.serveBuiltin(w, r)
}

func (h *Handler) serveBuiltin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")

	switch r.URL.Path {
	case "/", "/index.html":
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;display:grid;place-items:center;min-height:100vh}
main{max-width:480px;padding:2rem;background:#1e293b;border-radius:12px;border:1px solid #334155}
h1{margin:0 0 .5rem;font-size:1.35rem}
p{margin:0;color:#94a3b8;line-height:1.5}
.ok{display:inline-block;width:10px;height:10px;border-radius:50%%;background:#22c55e;margin-right:8px}
</style>
</head>
<body>
<main>
<h1><span class="ok"></span>%s</h1>
<p>All regional edge services are operating normally.</p>
</main>
</body>
</html>`, html.EscapeString(h.title), html.EscapeString(h.title))
	case "/robots.txt":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /\n"))
	default:
		w.WriteHeader(http.StatusNotFound)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write([]byte("<!DOCTYPE html><html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>"))
	}
}

// noDirListFS wraps an fs.FS to refuse directory listings unless index.html exists.
type noDirListFS struct {
	fsys fs.FS
}

func (n noDirListFS) Open(name string) (fs.File, error) {
	f, err := n.fsys.Open(name)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if info.IsDir() {
		indexName := path.Join(name, "index.html")
		idx, err := n.fsys.Open(indexName)
		if err != nil {
			_ = f.Close()
			return nil, fs.ErrNotExist
		}
		_ = idx.Close()
	}
	return f, nil
}

// safePublicDialContext resolves the upstream host and refuses non-public destinations
// (preventing SSRF via decoy.upstream_url), iterating through all valid public IPs so
// IPv6-disabled containers still succeed when DNS returns AAAA before A.
func safePublicDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	var lastErr error
	var dialedAny bool
	for _, rawIP := range ips {
		ip := rawIP.Unmap()
		if !isPublicUnicastIP(ip) {
			continue
		}
		dialedAny = true
		conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	if !dialedAny {
		return nil, errors.New("decoy upstream resolved only to non-public IP addresses")
	}
	return nil, lastErr
}

var blockedDecoyPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
}

type limitedReadCloser struct {
	io.Reader
	io.Closer
}

func isPublicUnicastIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, p := range blockedDecoyPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
