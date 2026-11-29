package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/gotd/td/telegram/dcs"
	"golang.org/x/net/idna"
)

const (
	frameOpen     = 1
	frameData     = 2
	frameClose    = 3
	frameWindow   = 4
	framePing     = 5
	framePong     = 6
	frameHello    = 16
	frameWelcome  = 17
	maxFrame      = 1 << 20
	maxChunk      = 32 << 10
	initialWindow = 4 << 20
)

var bridgeConfig = regexp.MustCompile(`const\s+relayBase="([^"\\]{1,512})",\s*bootstrap="([A-Za-z0-9_-]{16,128})",\s*carrierMode="(websocket(?:-lanes)?|https(?:-lanes)?)"`)
var tokenFormat = regexp.MustCompile(`^[A-Za-z0-9_-]{16,256}$`)
var pathFormat = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func webURL(server string, secret []byte) (*url.URL, error) {
	u, err := url.Parse("https://" + server)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid WebProxy address")
	}
	host, err := idna.Lookup.ToASCII(strings.ToLower(u.Host))
	if err != nil || !strings.Contains(host, ".") {
		return nil, errors.New("invalid WebProxy host")
	}
	path := strings.Trim(u.Path, "/")
	if path != "" && !pathFormat.MatchString(path) {
		return nil, errors.New("invalid WebProxy path")
	}
	label := "tdesktop-web-proxy-bridge-v1\n" + host
	if path != "" {
		label = "tdesktop-web-proxy-bridge-v2\n" + host + "\n" + path
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(label))
	query := url.Values{"bridge": {base64.RawURLEncoding.EncodeToString(mac.Sum(nil))}}
	u.Host = host
	u.Path = "/"
	u.RawPath = ""
	if path != "" {
		u.Path = "/" + path + "/"
	}
	u.RawQuery = query.Encode()
	return u, nil
}

func webFrame(kind, stream byte, payload []byte) []byte {
	frame := make([]byte, 8+len(payload))
	frame[0] = kind
	frame[3] = stream
	binary.BigEndian.PutUint32(frame[4:8], uint32(len(payload)))
	copy(frame[8:], payload)
	return frame
}

type webCarrier struct {
	public      *http.Client
	base        *url.URL
	mode, token string
	socket      *websocket.Conn
	sequence    int
	cursor      string
}

func (c *webCarrier) request(ctx context.Context, method, path, token string, data []byte, headers http.Header) (*http.Response, error) {
	u := c.base.JoinPath("api/v1", path)
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	for name, values := range headers {
		req.Header[name] = values
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Origin", "https://"+c.base.Host)
	if len(data) > 0 {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	return c.public.Do(req)
}

func openWeb(ctx context.Context, p entry, dial dcs.DialFunc) (c *webCarrier, err error) {
	secret, err := decodeSecret(p.Secret)
	if err != nil {
		return nil, err
	}
	u, err := webURL(p.Server, secret)
	if err != nil {
		return nil, err
	}
	c = &webCarrier{public: &http.Client{Transport: &http.Transport{DialContext: dial, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 2}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, sequence: 1, cursor: "0"}
	carrier := c
	defer func() {
		if err != nil {
			carrier.close()
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.public.Do(req)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		return nil, errors.New("WebProxy bridge page unavailable")
	}
	m := bridgeConfig.FindSubmatch(body)
	if m == nil {
		return nil, errors.New("unsupported WebProxy bridge page")
	}
	base, err := url.Parse(string(m[1]))
	if err != nil || base.Scheme != "https" || base.Host != u.Host || base.Path != u.Path || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("WebProxy relay differs from bridge origin or path")
	}
	c.base = base
	c.mode = string(m[3])
	resp, err = c.request(ctx, http.MethodPost, "session", string(m[2]), webFrame(frameHello, 0, []byte{1}), nil)
	if err != nil {
		return nil, err
	}
	welcome, err := io.ReadAll(io.LimitReader(resp.Body, 9))
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || resp.Header.Get("X-Carrier-Mode") != c.mode || !bytes.Equal(welcome, webFrame(frameWelcome, 0, nil)) {
		return nil, errors.New("WebProxy session rejected")
	}
	c.token = resp.Header.Get("X-Session-Token")
	if !tokenFormat.MatchString(c.token) {
		return nil, errors.New("invalid WebProxy session token")
	}
	if value := resp.Header.Get("X-Down-Cursor"); value != "" && !strings.HasSuffix(c.mode, "-lanes") {
		c.cursor = value
	}
	if strings.HasPrefix(c.mode, "websocket") {
		endpoint := c.base.JoinPath("api/v1/ws")
		endpoint.Scheme = "wss"
		protocol := "tproxy-v1." + c.token
		if c.mode == "websocket-lanes" {
			protocol = "tproxy-lane-v1." + c.token + ".1"
		}
		c.socket, _, err = websocket.Dial(ctx, endpoint.String(), &websocket.DialOptions{HTTPClient: c.public, HTTPHeader: http.Header{"Origin": {"https://" + c.base.Host}}, Subprotocols: []string{protocol}})
		if err != nil {
			return nil, err
		}
		c.socket.SetReadLimit(2 * maxFrame)
	}
	if err = c.send(ctx, frameOpen, 1, nil); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *webCarrier) close() {
	if c.socket != nil {
		c.socket.CloseNow()
	}
	if c.base != nil && tokenFormat.MatchString(c.token) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if resp, err := c.request(ctx, http.MethodDelete, "session", c.token, nil, nil); err == nil {
			resp.Body.Close()
		}
	}
	c.public.CloseIdleConnections()
}

func (c *webCarrier) send(ctx context.Context, kind, stream byte, data []byte) error {
	frame := webFrame(kind, stream, data)
	if c.socket != nil {
		return c.socket.Write(ctx, websocket.MessageBinary, frame)
	}
	seq := strconv.Itoa(c.sequence)
	headers := http.Header{"X-Up-Seq": {seq}}
	if c.mode == "https-lanes" {
		headers.Set("X-Lane-ID", "1")
	}
	resp, err := c.request(ctx, http.MethodPost, "up", c.token, frame, headers)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("X-Up-Ack") != seq {
		return errors.New("WebProxy uplink rejected")
	}
	c.sequence++
	return nil
}

func (c *webCarrier) receive(ctx context.Context) ([]byte, error) {
	if c.socket != nil {
		kind, data, err := c.socket.Read(ctx)
		if err == nil && kind != websocket.MessageBinary {
			return nil, errors.New("non-binary WebProxy response")
		}
		return data, err
	}
	for {
		headers := http.Header{"X-Down-Cursor": {c.cursor}}
		if c.mode == "https-lanes" {
			headers.Set("X-Lane-ID", "1")
		}
		resp, err := c.request(ctx, http.MethodPost, "down", c.token, nil, headers)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusNoContent {
			resp.Body.Close()
			if resp.Header.Get("X-Lane-Closed") == "1" {
				return nil, io.EOF
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(50 * time.Millisecond):
				continue
			}
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, errors.New("WebProxy downlink rejected")
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 2*maxFrame+1))
		resp.Body.Close()
		next := resp.Header.Get("X-Down-Cursor")
		if err != nil || len(data) == 0 || len(data) > 2*maxFrame || next == "" || len(next) > 32 || next == c.cursor {
			return nil, errors.New("invalid WebProxy downlink batch")
		}
		c.cursor = next
		return data, nil
	}
}

func webDial(probe context.Context, p entry, mode *string, dial dcs.DialFunc) dcs.DialFunc {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		carrier, err := openWeb(ctx, p, dial)
		if err != nil {
			return nil, err
		}
		*mode = carrier.mode
		client, tunnel := net.Pipe()
		if deadline, ok := ctx.Deadline(); ok {
			tunnel.SetDeadline(deadline)
		}
		go func() { defer carrier.close(); defer tunnel.Close(); carrier.transfer(probe, tunnel) }()
		return client, nil
	}
}

func (c *webCarrier) transfer(parent context.Context, tunnel net.Conn) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	outbound := make(chan []byte)
	inbound := make(chan []byte)
	go func() {
		defer cancel()
		buf := make([]byte, maxChunk)
		for {
			n, err := tunnel.Read(buf)
			if n > 0 {
				select {
				case outbound <- bytes.Clone(buf[:n]):
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		defer cancel()
		for {
			data, err := c.receive(ctx)
			if err != nil || len(data) == 0 {
				return
			}
			select {
			case inbound <- data:
			case <-ctx.Done():
				return
			}
		}
	}()
	var pending []byte
	window := uint64(initialWindow)
	for {
		if len(pending) > 0 && window > 0 {
			count := min(len(pending), int(window))
			if c.send(ctx, frameData, 1, pending[:count]) != nil {
				return
			}
			pending = pending[count:]
			window -= uint64(count)
		}
		var read <-chan []byte
		if len(pending) == 0 {
			read = outbound
		}
		select {
		case <-ctx.Done():
			return
		case data := <-read:
			pending = data
		case data := <-inbound:
			for len(data) > 0 {
				if len(data) < 8 || data[1] != 0 || data[2] != 0 {
					return
				}
				kind, stream, size := data[0], data[3], int(binary.BigEndian.Uint32(data[4:8]))
				if size > maxFrame || size > len(data)-8 {
					return
				}
				payload := data[8 : 8+size]
				data = data[8+size:]
				switch {
				case kind == framePing && stream == 0 && size <= 64:
					if c.send(ctx, framePong, 0, payload) != nil {
						return
					}
				case kind == frameData && stream == 1 && size > 0:
					if _, err := tunnel.Write(payload); err != nil {
						return
					}
					credit := make([]byte, 4)
					binary.BigEndian.PutUint32(credit, uint32(size))
					if c.send(ctx, frameWindow, 1, credit) != nil {
						return
					}
				case kind == frameWindow && stream == 1 && size == 4:
					window += uint64(binary.BigEndian.Uint32(payload))
					if window > 0xffffffff {
						return
					}
				case kind == frameClose && stream == 1:
					return
				default:
					return
				}
			}
		}
	}
}
