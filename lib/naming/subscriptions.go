package naming

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-i2p/common/destination"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// DefaultSubscriptions are the lists that an address book uses when it has no
// subscriptions.txt. The first list that has a name wins.
var DefaultSubscriptions = []string{
	"http://reg.i2p/export/hosts.txt",
	"http://stats.i2p/cgi-bin/newhosts.txt",
	"http://notbob.i2p/hosts.txt",
}

// SubscriptionInterval is how often a list is downloaded, as in Java I2P.
const SubscriptionInterval = 12 * time.Hour

const (
	// subscriptionsFile lists the user's subscriptions, one URL per line.
	subscriptionsFile = "subscriptions.txt"
	// subscriptionsDir holds the downloaded lists.
	subscriptionsDir = "subscriptions"
	// maxSubscriptionSize limits a downloaded list. The full lists have less than 1 MB.
	maxSubscriptionSize = 8 << 20
	// The headers of the last download are kept in comments of the list.
	etagComment         = "#etag="
	lastModifiedComment = "#last-modified="
)

// SubscriptionsDue reports whether a list of the address book in dir is due for a download.
func SubscriptionsDue(dir string) bool {
	for _, url := range subscriptionURLs(dir) {
		if subscriptionDue(dir, url) {
			return true
		}
	}
	return false
}

// UpdateSubscriptions downloads the lists that are due into the address book in
// dir, all at once so that an unreachable server doesn't delay the other lists.
// Resolvers that use the address book notice the new names by themselves.
// The client must connect over I2P.
func UpdateSubscriptions(ctx context.Context, dir string, client *http.Client) error {
	urls := subscriptionURLs(dir)
	errs := make([]error, len(urls))
	var wg sync.WaitGroup
	for i, url := range urls {
		if !subscriptionDue(dir, url) {
			continue
		}
		wg.Go(func() {
			if err := updateSubscription(ctx, dir, url, client); err != nil {
				errs[i] = oops.Wrapf(err, "failed to update %s", url)
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

// subscriptionURLs returns the subscriptions of the address book in dir. An
// empty subscriptions.txt turns them off.
func subscriptionURLs(dir string) []string {
	data, err := os.ReadFile(filepath.Join(dir, subscriptionsFile))
	if os.IsNotExist(err) {
		return DefaultSubscriptions
	}
	var urls []string
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			urls = append(urls, line)
		}
	}
	return urls
}

// subscriptionFile returns where the list from url is kept.
func subscriptionFile(dir, url string) string {
	name := strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' {
			return c
		}
		return '_'
	}, strings.TrimPrefix(url, "http://"))
	return filepath.Join(dir, subscriptionsDir, name)
}

func subscriptionDue(dir, url string) bool {
	info, err := os.Stat(subscriptionFile(dir, url))
	return err != nil || time.Since(info.ModTime()).Abs() >= SubscriptionInterval
}

func updateSubscription(ctx context.Context, dir, url string, client *http.Client) error {
	path := subscriptionFile(dir, url)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	// The same headers as other routers send.
	req.Header.Set("User-Agent", "Wget/1.11.4")
	req.Header.Set("Accept-Encoding", "identity")
	etag, lastModified := subscriptionHeaders(path)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastModified != "" {
		req.Header.Set("If-Modified-Since", lastModified)
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		now := time.Now()
		return os.Chtimes(path, now, now)
	}
	if resp.StatusCode != http.StatusOK {
		return oops.Errorf("server answered %s", resp.Status)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSubscriptionSize+1))
	if err != nil {
		return err
	}
	if len(data) > maxSubscriptionSize {
		return oops.Errorf("list is larger than %d bytes", maxSubscriptionSize)
	}
	hosts, names := cleanHosts(data)
	if names == 0 {
		return oops.Errorf("list has no valid names")
	}

	header := etagComment + resp.Header.Get("ETag") + "\n" +
		lastModifiedComment + resp.Header.Get("Last-Modified") + "\n"
	if err := replaceFile(path, append([]byte(header), hosts...)); err != nil {
		return err
	}
	log.WithFields(logger.Fields{
		"at":    "naming.updateSubscription",
		"url":   url,
		"names": names,
	}).Info("address_book_subscription_updated")
	return nil
}

// subscriptionHeaders returns the ETag and Last-Modified headers of a downloaded list.
func subscriptionHeaders(path string) (etag, lastModified string) {
	file, err := os.Open(path)
	if err != nil {
		return "", ""
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() && strings.HasPrefix(scanner.Text(), "#") {
		if value, ok := strings.CutPrefix(scanner.Text(), etagComment); ok {
			etag = value
		}
		if value, ok := strings.CutPrefix(scanner.Text(), lastModifiedComment); ok {
			lastModified = value
		}
	}
	return etag, lastModified
}

// cleanHosts keeps the valid lines of a downloaded list and counts them.
func cleanHosts(data []byte) ([]byte, int) {
	var hosts bytes.Buffer
	names := 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, destBytes, err := parseHostsLine(line)
		if err != nil || !validHostname(name) {
			continue
		}
		if _, rest, err := destination.ReadDestination(destBytes); err != nil || len(rest) > 0 {
			continue
		}
		dest, _, _ := strings.Cut(line[strings.IndexByte(line, '=')+1:], "#!")
		hosts.WriteString(name + "=" + strings.TrimSpace(dest) + "\n")
		names++
	}
	return hosts.Bytes(), names
}

// validHostname reports whether a list may contain name.
func validHostname(name string) bool {
	if !strings.HasSuffix(name, ".i2p") || strings.HasSuffix(name, B32Suffix) {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	return true
}

// replaceFile writes a file without readers ever seeing a part of it.
func replaceFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".download-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	_, err = temp.Write(data)
	if err = errors.Join(err, temp.Close()); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}
