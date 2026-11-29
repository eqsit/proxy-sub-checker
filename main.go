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
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gotd/td/mtproxy"
	"github.com/gotd/td/session"
	"github.com/gotd/td/telegram"
	"github.com/gotd/td/telegram/dcs"
)

const maxFeedBytes = 2 << 20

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
	return result
}

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, block := range forbiddenIPs {
		if block.Contains(ip) {
			return false
		}
	}
	return true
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
			return conn, nil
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
	for i, source := range urls {
		wg.Go(func() {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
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
			feeds[i] = parseFeed(data)
			log.Printf("source %d: %d parsed", i+1, len(feeds[i]))
		})
	}
	wg.Wait()
	seen := make(map[string]bool)
	maxWeb := min(12, max/4)
	// Recheck published candidates first, then fill the budget round-robin across the feeds.
	if data, err := os.ReadFile(output); err == nil {
		var previous []entry
		if json.Unmarshal(data, &previous) == nil {
			seenInFeeds := make(map[string]bool)
			for _, feed := range feeds {
				for _, p := range feed {
					seenInFeeds[p.key()] = true
				}
			}
			sort.SliceStable(previous, func(i, j int) bool { return previous[i].CheckMS < previous[j].CheckMS })
			for _, p := range previous {
				if !seenInFeeds[p.key()] || seen[p.key()] {
					continue
				}
				if p.Via == "" && len(mt) < max*3/4 {
					mt = append(mt, p)
					seen[p.key()] = true
				}
				if p.Via != "" && len(web) < maxWeb {
					web = append(web, p)
					seen[p.key()] = true
				}
			}
		}
	}
	// Keep short feeds in priority order and rotate longer feeds across runs.
	slot := int(time.Now().UTC().Unix() / 300)
	for row := 0; len(mt)+len(web) < max; row++ {
		hasMore := false
		for _, feed := range feeds {
			if row >= len(feed) {
				continue
			}
			hasMore = true
			offset := 0
			if len(feed) > 40 {
				offset = (slot * 13) % len(feed)
			}
			p := feed[(offset+row)%len(feed)]
			key := p.key()
			if seen[key] || (p.Via != "" && len(web) >= maxWeb) {
				continue
			}
			if p.Via == "" {
				mt = append(mt, p)
			} else {
				web = append(web, p)
			}
			seen[key] = true
			if len(mt)+len(web) >= max {
				break
			}
		}
		if !hasMore {
			break
		}
	}
	return mt, web
}

func telegramCheck(ctx context.Context, p entry, dial dcs.DialFunc, storage session.Storage) error {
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
	client := telegram.NewClient(2040, "", telegram.Options{DC: 2, Resolver: resolver, NoUpdates: true, SessionStorage: storage})
	return client.Run(ctx, func(ctx context.Context) error {
		cfg, err := client.API().HelpGetConfig(ctx)
		if err == nil && (cfg.ThisDC != 2 || cfg.TestMode || len(cfg.DCOptions) == 0) {
			return errors.New("invalid Telegram config response")
		}
		return err
	})
}

func writeAtomic(path string, data []byte) error {
	output, err := os.CreateTemp(filepath.Dir(path), ".proxy-feed-*")
	if err != nil {
		return err
	}
	defer os.Remove(output.Name())
	if _, err = output.Write(data); err != nil {
		output.Close()
		return err
	}
	if err = output.Chmod(0644); err != nil {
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

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	sources := flag.String("sources", "sources.txt", "ordered list of feed URLs, one per line")
	output := flag.String("output", "proxies.json", "destination JSON")
	limit := flag.Int("limit", 160, "maximum candidates per cycle")
	workers := flag.Int("workers", 4, "maximum concurrent MTProto checks")
	webOnly := flag.Bool("web-only", false, "check only WebProxy candidates for diagnostics")
	sample := flag.Bool("sample", false, "log detailed diagnostic probe errors")
	flag.Parse()
	if *limit < 4 || *limit > 200 || *workers < 1 || *workers > 8 {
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
	mt, web := collect(ctx, urls, *limit, *output)
	if *webOnly {
		mt = nil
	}
	if len(mt)+len(web) == 0 {
		return errors.New("no candidates parsed from sources")
	}
	log.Printf("checking %d MTProto and %d WebProxy candidates", len(mt), len(web))
	working := make([]entry, 0, len(mt)+len(web))
	var wg sync.WaitGroup
	var mu sync.Mutex
	check := func(parent context.Context, p entry, dial dcs.DialFunc, timeout time.Duration) {
		probe, cancel := context.WithTimeout(parent, timeout)
		defer cancel()
		start := time.Now()
		if err := telegramCheck(probe, p, dial, &session.StorageMemory{}); err != nil {
			if *sample {
				log.Printf("%s (%s): %s", p.Server, p.Via, strings.ReplaceAll(err.Error(), p.Secret, "[redacted]"))
			}
			return
		}
		p.CheckMS = time.Since(start).Milliseconds()
		p.CheckedAt = time.Now().UTC().Format(time.RFC3339)
		mu.Lock()
		working = append(working, p)
		mu.Unlock()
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
				check(ctx, p, publicDial, 6*time.Second)
			}
		})
	}
	if len(web) > 0 {
		wg.Go(func() {
			for _, p := range web {
				if ctx.Err() != nil {
					return
				}
				check(ctx, p, webDial(p), 12*time.Second)
			}
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	log.Printf("verified %d of %d", len(working), len(mt)+len(web))

	sort.Slice(working, func(i, j int) bool {
		if working[i].CheckMS == working[j].CheckMS {
			return working[i].key() < working[j].key()
		}
		return working[i].CheckMS < working[j].CheckMS
	})
	data, err := json.MarshalIndent(working, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(*output, append(data, '\n'))
}
