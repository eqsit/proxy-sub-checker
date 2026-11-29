package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/gotd/td/mtproto"
	"github.com/gotd/td/mtproxy"
	"github.com/gotd/td/session"
	"github.com/gotd/td/telegram"
	"github.com/gotd/td/telegram/dcs"
	"github.com/gotd/td/tgerr"
	"golang.org/x/time/rate"
)

const maxFeedBytes = 2 << 20

var localIPs = func() map[netip.Addr]bool {
	result := make(map[netip.Addr]bool)
	interfaces, _ := net.InterfaceAddrs()
	for _, address := range interfaces {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil {
			result[prefix.Addr().Unmap()] = true
		}
	}
	return result
}()

var forbiddenIPs = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2002::/16"),
}

type entry struct {
	Server    string `json:"server"`
	Port      int    `json:"port,omitempty"`
	Secret    string `json:"secret"`
	Via       string `json:"via,omitempty"`
	Country   string `json:"country,omitempty"`
	CheckMS   int64  `json:"check_ms"`
	PingMS    int64  `json:"ping_ms"`
	CheckedAt string `json:"checked_at"`
}

func (p entry) key() string {
	return fmt.Sprintf("%t/%s/%d/%s", p.Via != "", p.Server, p.Port, p.Secret)
}

func decodeSecret(value string) ([]byte, error) {
	if secret, err := hex.DecodeString(value); err == nil && len(secret) >= 16 {
		return secret, nil
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.RawStdEncoding} {
		if secret, err := enc.DecodeString(strings.TrimRight(value, "=")); err == nil && len(secret) >= 16 {
			return secret, nil
		}
	}
	return nil, errors.New("invalid proxy secret")
}

func normalize(p entry) (entry, bool) {
	p.Server = strings.TrimSpace(p.Server)
	p.Country = strings.ToUpper(strings.TrimSpace(p.Country))
	if len(p.Country) != 2 || strings.IndexFunc(p.Country, func(r rune) bool { return r < 'A' || r > 'Z' }) >= 0 {
		p.Country = ""
	}
	if p.Server == "" || len(p.Server) > 512 || len(p.Secret) > 256 {
		return entry{}, false
	}
	secret, err := decodeSecret(p.Secret)
	if err != nil {
		return entry{}, false
	}
	if p.Via != "" {
		_, err = webURL(p.Server, secret)
		if err != nil || len(secret) != 16 {
			return entry{}, false
		}
		switch p.Via {
		case "websocket", "https", "websocket-lanes", "https-lanes":
		default:
			p.Via = "web"
		}
		// Keep the original WebProxy secret encoding for exteraGram links.
		p.Port = 0
	} else {
		if p.Port < 1 || p.Port > 65535 || strings.ContainsAny(p.Server, "/?@# ") {
			return entry{}, false
		}
		if _, err := mtproxy.ParseSecret(secret); err != nil {
			return entry{}, false
		}
		p.Server = strings.ToLower(strings.Trim(p.Server, "[]"))
		p.Secret = hex.EncodeToString(secret)
	}
	return p, true
}

func parseLink(line string) (entry, bool) {
	u, err := url.Parse(strings.TrimSpace(line))
	if err != nil {
		return entry{}, false
	}
	var kind string
	switch u.Scheme {
	case "tg":
		kind = u.Host
	case "https", "http":
		switch u.Hostname() {
		case "t.me", "telegram.me", "telegram.dog":
			kind = strings.Trim(u.Path, "/")
		}
	}
	q := u.Query()
	p := entry{Server: q.Get("server"), Secret: q.Get("secret"), Country: q.Get("country")}
	switch kind {
	case "proxy":
		p.Port, _ = strconv.Atoi(q.Get("port"))
	case "webproxy":
		p.Via = q.Get("via")
		if p.Via == "" {
			p.Via = "web"
		}
	default:
		return entry{}, false
	}
	return normalize(p)
}

var htmlWebLink = regexp.MustCompile(`(?i)href=["'](tg://webproxy\?[^"'<>\s]+)["']`)

func parseFeed(data []byte) []entry {
	type record struct {
		entry
		Number      json.RawMessage `json:"port"`
		Link        string          `json:"link"`
		TelegramURL string          `json:"tg_url"`
	}
	var records []record
	var result []entry
	if json.Unmarshal(data, &records) != nil {
		var wrapped struct {
			Proxies []record `json:"proxies"`
		}
		if json.Unmarshal(data, &wrapped) == nil {
			records = wrapped.Proxies
		}
	}
	if records != nil {
		for _, record := range records {
			p := record.entry
			p.Port, _ = strconv.Atoi(strings.Trim(string(record.Number), `"`))
			next, ok := normalize(p)
			if !ok {
				next, ok = parseLink(record.Link)
			}
			if !ok {
				next, ok = parseLink(record.TelegramURL)
			}
			if ok {
				result = append(result, next)
			}
		}
		return result
	}
	lines := bufio.NewScanner(strings.NewReader(string(data)))
	for lines.Scan() {
		if p, ok := parseLink(lines.Text()); ok {
			result = append(result, p)
		}
	}
	for _, match := range htmlWebLink.FindAllSubmatch(data, 32) {
		if p, ok := parseLink(html.UnescapeString(string(match[1]))); ok {
			result = append(result, p)
		}
	}
	return result
}

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || localIPs[ip] {
		return false
	}
	for _, block := range forbiddenIPs {
		if block.Contains(ip) {
			return false
		}
	}
	return true
}

// Share a byte budget across source downloads and both proxy transports.
// The application allowance leaves room for TCP/TLS overhead below 10 Mbit/s.
var networkBudget = rate.NewLimiter(800_000, 24<<10)

const socketChunk = 8 << 10

type limitedConn struct{ net.Conn }

func (c limitedConn) Read(data []byte) (int, error) {
	n, err := c.Conn.Read(data[:min(len(data), socketChunk)])
	if n > 0 {
		_ = networkBudget.WaitN(context.Background(), n)
	}
	return n, err
}

func (c limitedConn) Write(data []byte) (int, error) {
	written := 0
	for len(data) > 0 {
		chunk := data[:min(len(data), socketChunk)]
		if err := networkBudget.WaitN(context.Background(), len(chunk)); err != nil {
			return written, err
		}
		n, err := c.Conn.Write(chunk)
		written += n
		if err != nil {
			return written, err
		}
		if n != len(chunk) {
			return written, io.ErrShortWrite
		}
		data = data[n:]
	}
	return written, nil
}

func publicDial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var lastErr error = errors.New("no public addresses")
	dialer := net.Dialer{Timeout: 3 * time.Second}
	for _, ip := range ips {
		if !publicIP(ip) {
			continue
		}
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			if tcp, ok := conn.(*net.TCPConn); ok {
				_ = tcp.SetReadBuffer(16 << 10)
			}
			return limitedConn{Conn: conn}, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func collect(ctx context.Context, urls []string, max int, output string) (mt, web []entry) {
	client := &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{DialContext: publicDial}}
	defer client.CloseIdleConnections()
	feeds := make([][]entry, len(urls))
	var wg sync.WaitGroup
	downloads := make(chan struct{}, 3)
	for i, source := range urls {
		wg.Go(func() {
			select {
			case downloads <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-downloads }()
			kind, endpoint, split := strings.Cut(source, " ")
			if !split {
				kind, endpoint = "", source
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(endpoint), nil)
			if err != nil {
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				log.Printf("source %d: request failed", i+1)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				log.Printf("source %d: HTTP %d", i+1, resp.StatusCode)
				return
			}
			data, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes+1))
			if err != nil || len(data) > maxFeedBytes {
				log.Printf("source %d: invalid response", i+1)
				return
			}
			feeds[i] = filterSource(parseFeed(data), kind)
			log.Printf("source %d: %d parsed", i+1, len(feeds[i]))
		})
	}
	wg.Wait()
	var previous []entry
	if data, err := os.ReadFile(output); err == nil {
		_ = json.Unmarshal(data, &previous)
	}
	return chooseCandidates(feeds, previous, max, int(time.Now().UTC().Unix()/300))
}

func filterSource(entries []entry, kind string) []entry {
	if kind == "" {
		return entries
	}
	result := entries[:0]
	for _, p := range entries {
		if (kind == "web" && p.Via != "") || (kind == "mtproto" && p.Via == "") {
			result = append(result, p)
		}
	}
	return result
}

func chooseCandidates(feeds [][]entry, previous []entry, limit, slot int) (mt, web []entry) {
	seen := make(map[string]bool)
	maxWeb := min(12, limit/4)
	var webPool []entry
	eligible := make(map[string]bool)
	for _, feed := range feeds {
		for _, p := range feed {
			eligible[p.key()] = true
			if p.Via != "" {
				webPool = append(webPool, p)
			}
		}
	}
	add := func(p entry) {
		if len(mt)+len(web) >= limit || seen[p.key()] {
			return
		}
		if p.Via != "" {
			if len(web) >= maxWeb {
				return
			}
			web = append(web, p)
		} else {
			mt = append(mt, p)
		}
		seen[p.key()] = true
	}
	// Short lists remain fully represented even when the previous feed is large.
	for _, feed := range feeds {
		if len(feed) <= 24 {
			for _, p := range feed {
				add(p)
			}
		}
	}
	for _, p := range previous {
		if p.Via != "" && eligible[p.key()] {
			add(p)
		}
	}
	for index := range webPool {
		add(webPool[(slot*maxWeb+index)%len(webPool)])
	}
	// The first large feed gets a block of its own so successive cycles cover its entire list.
	for _, feed := range feeds {
		if len(feed) <= 40 {
			continue
		}
		quota := max(limit/3, limit-70)
		start := (slot % ((len(feed) + quota - 1) / quota)) * quota
		for _, p := range feed[start:min(start+quota, len(feed))] {
			add(p)
		}
		break
	}
	reserve := min(limit/4, 60)
	for _, p := range previous {
		if reserve == 0 || len(mt)+len(web) >= limit {
			break
		}
		if p.Via == "" && eligible[p.key()] && !seen[p.key()] {
			add(p)
			reserve--
		}
	}
	for row := 0; len(mt)+len(web) < limit; row++ {
		hasMore := false
		for _, feed := range feeds {
			if row >= len(feed) {
				continue
			}
			hasMore = true
			offset := 0
			if len(feed) > 40 {
				offset = slot * (limit / 4) % len(feed)
			}
			p := feed[(offset+row)%len(feed)]
			if p.Via == "" {
				add(p)
			}
		}
		if !hasMore {
			break
		}
	}
	return mt, web
}

type traceProbe struct{ server string }

func (traceProbe) OnMessage(mtproto.WireMessage, []byte) {}
func (t traceProbe) OnEvent(e mtproto.WireEvent) {
	log.Printf("trace %s: %v (%v)", t.server, e.Type, e.Err)
}

func telegramCheck(ctx context.Context, p entry, dial dcs.DialFunc, storage session.Storage, ping *int64) error {
	secret, err := decodeSecret(p.Secret)
	if err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	addr := net.JoinHostPort(p.Server, strconv.Itoa(p.Port))
	resolver, err := dcs.MTProxy(addr, secret, dcs.MTProxyOptions{Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err == nil {
			err = conn.SetDeadline(deadline)
			if err != nil {
				conn.Close()
			}
		}
		return conn, err
	}})
	if err != nil {
		return err
	}
	opts := telegram.Options{
		DC: 2, Resolver: resolver, NoUpdates: true, SessionStorage: storage,
		ReconnectionBackoff: func() backoff.BackOff { return &backoff.StopBackOff{} },
	}
	if os.Getenv("PROXY_SUB_DEBUG") == "1" {
		opts.WireTracer = traceProbe{p.Server}
	}
	client := telegram.NewClient(2040, "", opts)
	return client.Run(ctx, func(ctx context.Context) error {
		cfg := client.Config()
		if cfg.ThisDC != 2 || cfg.TestMode || len(cfg.DCOptions) == 0 {
			return errors.New("invalid Telegram config response")
		}
		started := time.Now()
		if err := client.Ping(ctx); err != nil {
			return err
		}
		*ping = time.Since(started).Milliseconds()
		return nil
	})
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	output, err := os.CreateTemp(filepath.Dir(path), ".proxy-feed-*")
	if err != nil {
		return err
	}
	defer os.Remove(output.Name())
	if _, err = output.Write(data); err != nil {
		output.Close()
		return err
	}
	if err = output.Chmod(mode); err != nil {
		output.Close()
		return err
	}
	if err = output.Sync(); err != nil {
		output.Close()
		return err
	}
	if err = output.Close(); err != nil {
		return err
	}
	return os.Rename(output.Name(), path)
}

func loadCache(ctx context.Context, path string) (*session.StorageMemory, error) {
	storage := &session.StorageMemory{}
	if path == "" {
		return storage, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return storage, nil
	}
	if err != nil {
		return nil, err
	}
	if !json.Valid(data) {
		return storage, nil
	}
	return storage, storage.StoreSession(ctx, data)
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func filterOut(entries []entry, key string) []entry {
	for i, p := range entries {
		if p.key() == key {
			return append(entries[:i:i], entries[i+1:]...)
		}
	}
	return entries
}

func run() error {
	sources := flag.String("sources", "sources.txt", "ordered list of feed URLs, one per line")
	output := flag.String("output", "proxies.json", "destination JSON")
	limit := flag.Int("limit", 1000, "maximum candidates per cycle")
	workers := flag.Int("workers", 8, "maximum concurrent MTProto checks")
	webWorkers := flag.Int("web-workers", 2, "maximum concurrent WebProxy checks")
	countryPath := flag.String("geoip", "", "path for local country database")
	sessionPath := flag.String("session", "", "path for accountless Telegram DC session cache")
	mtTimeout := flag.Duration("mt-timeout", 6*time.Second, "maximum duration of an MTProto probe")
	webTimeout := flag.Duration("web-timeout", 12*time.Second, "maximum duration of a WebProxy probe")
	webOnly := flag.Bool("web-only", false, "check only WebProxy candidates for diagnostics")
	sample := flag.Bool("sample", false, "log detailed diagnostic probe errors")
	flag.Parse()
	if *limit < 4 || *limit > 1200 || *workers < 1 || *workers > 12 || *webWorkers < 1 || *webWorkers > 3 || *mtTimeout < time.Second || *mtTimeout > 45*time.Second || *webTimeout < time.Second || *webTimeout > 45*time.Second {
		return errors.New("invalid limit or worker count")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	raw, err := os.ReadFile(*sources)
	if err != nil {
		return err
	}
	var urls []string
	for _, s := range strings.Split(string(raw), "\n") {
		s = strings.TrimSpace(s)
		if s != "" && !strings.HasPrefix(s, "#") {
			urls = append(urls, s)
		}
	}
	if len(urls) == 0 || len(urls) > 12 {
		return errors.New("configure 1–12 public feeds")
	}
	db := countryDB(ctx, *countryPath)
	if db != nil {
		defer db.Close()
	}
	mt, web := collect(ctx, urls, *limit, *output)
	if *webOnly {
		mt = nil
	}
	if len(mt)+len(web) == 0 {
		return errors.New("no candidates parsed from sources")
	}
	log.Printf("checking %d MTProto and %d WebProxy candidates", len(mt), len(web))
	working := make([]entry, 0, len(mt)+len(web))
	storage, err := loadCache(ctx, *sessionPath)
	if err != nil {
		return err
	}
	var invalidKey atomic.Bool
	total := len(mt) + len(web)
	var wg sync.WaitGroup
	var mu sync.Mutex
	check := func(parent context.Context, p entry, storage session.Storage, timeout time.Duration) bool {
		probe, cancel := context.WithTimeout(parent, timeout)
		defer cancel()
		var endpoint atomic.Pointer[netip.Addr]
		var dial dcs.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := publicDial(ctx, network, address)
			if err == nil {
				if remote, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
					ip := remote.AddrPort().Addr()
					endpoint.CompareAndSwap(nil, &ip)
				}
			}
			return conn, err
		}
		if p.Via != "" {
			dial = webDial(probe, p, &p.Via, dial)
		}
		start := time.Now()
		if err := telegramCheck(probe, p, dial, storage, &p.PingMS); err != nil {
			if tgerr.Is(err, "AUTH_KEY_UNREGISTERED", "AUTH_KEY_INVALID", "AUTH_KEY_DUPLICATED") {
				invalidKey.Store(true)
			}
			if *sample {
				log.Printf("%s (%s): %s", p.Server, p.Via, strings.ReplaceAll(err.Error(), p.Secret, "[redacted]"))
			}
			return false
		}
		p.CheckMS = time.Since(start).Milliseconds()
		if ip := endpoint.Load(); ip != nil {
			if code := lookupCountry(db, *ip); code != "" {
				p.Country = code
			}
		}
		p.CheckedAt = time.Now().UTC().Format(time.RFC3339)
		mu.Lock()
		working = append(working, p)
		mu.Unlock()
		return true
	}
	if _, err := storage.LoadSession(ctx); errors.Is(err, session.ErrNotFound) {
		// A fresh DC key costs several round trips and modular exponentiations.
		// Bootstrap serially, then reuse the accountless key for independent connections.
		bootstrap := append(append([]entry(nil), web[:min(1, len(web))]...), mt[:min(3, len(mt))]...)
		for _, p := range bootstrap {
			if check(ctx, p, storage, 35*time.Second) {
				break
			}
		}
		if len(working) > 0 {
			key := working[0].key()
			mt = filterOut(mt, key)
			web = filterOut(web, key)
		}
	}
	jobs := make(chan entry, len(mt))
	for _, p := range mt {
		jobs <- p
	}
	close(jobs)
	for range *workers {
		wg.Go(func() {
			for p := range jobs {
				if ctx.Err() != nil {
					return
				}
				check(ctx, p, storage, *mtTimeout)
			}
		})
	}
	webJobs := make(chan entry, len(web))
	for _, p := range web {
		webJobs <- p
	}
	close(webJobs)
	for range min(*webWorkers, len(web)) {
		wg.Go(func() {
			for p := range webJobs {
				if ctx.Err() != nil {
					return
				}
				check(ctx, p, storage, *webTimeout)
			}
		})
	}
	wg.Wait()
	if errors.Is(ctx.Err(), context.Canceled) {
		return ctx.Err()
	}
	if ctx.Err() != nil {
		log.Print("cycle time budget exhausted")
	}
	log.Printf("verified %d of %d", len(working), total)
	if *sessionPath != "" {
		if len(working) == 0 && invalidKey.Load() {
			if err := os.Remove(*sessionPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			log.Print("Telegram DC key was invalid; next cycle will generate a new key")
		} else if data, err := storage.LoadSession(ctx); err == nil {
			if err = writeAtomic(*sessionPath, data, 0600); err != nil {
				return err
			}
		}
	}

	sort.Slice(working, func(i, j int) bool {
		if working[i].PingMS != working[j].PingMS {
			return working[i].PingMS < working[j].PingMS
		}
		if working[i].CheckMS != working[j].CheckMS {
			return working[i].CheckMS < working[j].CheckMS
		}
		return working[i].key() < working[j].key()
	})
	data, err := json.MarshalIndent(working, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(*output, append(data, '\n'), 0644)
}
