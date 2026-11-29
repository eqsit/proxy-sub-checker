package main

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

const maxCountryDB = 16 << 20

func countryDB(parent context.Context, path string) *maxminddb.Reader {
	if path == "" {
		return nil
	}
	now := time.Now().UTC()
	current := now.Format("2006-01")
	attemptPath := path + ".attempt"
	existing, err := maxminddb.Open(path)
	if err == nil {
		if mod, err := os.Stat(path); err == nil && mod.ModTime().UTC().Format("2006-01") == current {
			return existing
		}
	}
	if mod, err := os.Stat(attemptPath); err == nil && now.Sub(mod.ModTime()) < 12*time.Hour {
		return existing
	}
	if err := writeAtomic(attemptPath, []byte(current), 0600); err != nil {
		log.Printf("GeoIP update state: %v", err)
		return existing
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	if err := downloadCountryDB(ctx, path, current); err != nil {
		log.Printf("GeoIP update: %v", err)
		return existing
	}
	db, err := maxminddb.Open(path)
	if err != nil {
		log.Printf("GeoIP open: %v", err)
		return existing
	}
	if existing != nil {
		existing.Close()
	}
	log.Printf("GeoIP database: %s", current)
	return db
}

func downloadCountryDB(ctx context.Context, path, month string) error {
	client := &http.Client{Transport: &http.Transport{DialContext: publicDial}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	endpoint := fmt.Sprintf("https://download.db-ip.com/free/dbip-country-lite-%s.mmdb.gz", month)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	zip, err := gzip.NewReader(io.LimitReader(resp.Body, maxCountryDB))
	if err != nil {
		return err
	}
	defer zip.Close()
	data, err := io.ReadAll(io.LimitReader(zip, maxCountryDB+1))
	if err != nil {
		return err
	}
	if len(data) > maxCountryDB {
		return errors.New("country database exceeds size limit")
	}
	db, err := maxminddb.OpenBytes(data)
	if err != nil {
		return err
	}
	db.Close()
	return writeAtomic(path, data, 0644)
}

func lookupCountry(db *maxminddb.Reader, ip netip.Addr) string {
	if db == nil || !ip.IsValid() {
		return ""
	}
	var country struct {
		Country struct {
			Code string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	if db.Lookup(ip.Unmap()).Decode(&country) != nil {
		return ""
	}
	code := strings.ToUpper(country.Country.Code)
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return ""
	}
	return code
}
