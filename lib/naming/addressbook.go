package naming

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// AddressBookDir is the folder of the address book in the router's working directory.
const AddressBookDir = "addressbook"

// addressBook holds the names of an address book folder: the user's own .txt
// files, and the lists downloaded from its subscriptions.
type addressBook struct {
	dir        string
	state      string // the files that were loaded, to notice changes
	user       map[string][]byte
	subscribed map[string][]byte
}

// LoadAddressBooksFromDir loads the address book in dir: all .txt files in
// alphabetical order, with later files overriding earlier entries for the same
// hostname, and the lists of its subscriptions. Files that change later are
// read again at the next lookup.
func (r *HostsTxtResolver) LoadAddressBooksFromDir(dir string) error {
	if _, err := os.ReadDir(dir); err != nil && !os.IsNotExist(err) {
		return oops.Wrapf(err, "failed to read address book directory %s", dir)
	}

	r.mu.Lock()
	r.book = addressBook{dir: dir}
	r.mu.Unlock()

	r.reloadAddressBook()
	return nil
}

// lookupName finds a name in the user's files, the built-in list or the
// subscriptions, in this order. The caller holds r.mu.
func (r *HostsTxtResolver) lookupName(hostname string) ([]byte, bool) {
	for _, hosts := range []map[string][]byte{r.book.user, r.hosts, r.book.subscribed} {
		if dest, ok := hosts[hostname]; ok {
			return dest, true
		}
	}
	return nil, false
}

// reloadAddressBook reads the address book again if its files have changed.
func (r *HostsTxtResolver) reloadAddressBook() {
	r.mu.RLock()
	dir, loaded := r.book.dir, r.book.state
	r.mu.RUnlock()
	if dir == "" {
		return
	}

	state := addressBookState(dir)
	if state == loaded {
		return
	}

	book := addressBook{
		dir:        dir,
		state:      state,
		user:       make(map[string][]byte),
		subscribed: make(map[string][]byte),
	}
	for _, path := range userHostsFiles(dir) {
		loadHostsFile(book.user, path)
	}
	// The first list that has a name wins.
	urls := subscriptionURLs(dir)
	for i := len(urls) - 1; i >= 0; i-- {
		loadHostsFile(book.subscribed, subscriptionFile(dir, urls[i]))
	}

	r.mu.Lock()
	r.book = book
	r.mu.Unlock()

	log.WithFields(logger.Fields{
		"at":         "naming.reloadAddressBook",
		"dir":        dir,
		"user":       len(book.user),
		"subscribed": len(book.subscribed),
	}).Info("address_book_loaded")
}

// userHostsFiles returns the user's own hosts.txt files in dir.
func userHostsFiles(dir string) []string {
	entries, _ := os.ReadDir(dir)
	var files []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".txt") && entry.Name() != subscriptionsFile {
			files = append(files, filepath.Join(dir, entry.Name()))
		}
	}
	return files
}

// loadHostsFile adds the names of a hosts.txt file to hosts.
func loadHostsFile(hosts map[string][]byte, path string) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return
	}
	if err == nil {
		_, err = readHosts(hosts, data, path)
	}
	if err != nil {
		log.WithFields(logger.Fields{
			"at":    "naming.loadHostsFile",
			"path":  path,
			"error": err.Error(),
		}).Warn("failed_to_load_address_book_file")
	}
}

// addressBookState describes the files of an address book, so that a change shows.
func addressBookState(dir string) string {
	var state strings.Builder
	for _, folder := range []string{dir, filepath.Join(dir, subscriptionsDir)} {
		entries, _ := os.ReadDir(folder)
		for _, entry := range entries {
			if info, err := entry.Info(); err == nil && !entry.IsDir() {
				fmt.Fprintf(&state, "%s %d %d\n", entry.Name(), info.Size(), info.ModTime().UnixNano())
			}
		}
		state.WriteByte('\n')
	}
	return state.String()
}
