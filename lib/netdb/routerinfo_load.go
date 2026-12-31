package netdb

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-i2p/common/base64"
	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_info"
	"github.com/go-i2p/crypto/rand"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

const (
	// routerInfosToStart is how many RouterInfos that can be used in tunnels the
	// router starts with. The rest load in the background.
	routerInfosToStart = 500

	// routerInfoLoadWorkers is how many files are read at a time until then.
	routerInfoLoadWorkers = 8

	// routerInfosNearTarget is how many of the files closest to a target are read
	// when floodfills are selected during the load. About a third of all routers
	// are floodfills. Many selections run at the start, so more would keep a slow
	// disk busy and delay the first tunnels.
	routerInfosNearTarget = 32
)

type routerInfoFile struct {
	path string
	hash common.Hash
}

// routerInfoLoad is a load of the RouterInfo files that is still running. It has a
// context of its own, because a NetDB can be started again after Stop.
type routerInfoLoad struct {
	files  []routerInfoFile
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
}

func newRouterInfoLoad(ctx context.Context, files []routerInfoFile) *routerInfoLoad {
	load := &routerInfoLoad{files: files, done: make(chan struct{})}
	load.ctx, load.cancel = context.WithCancel(ctx)
	return load
}

// loadExistingRouterInfos loads all RouterInfo files into memory. It returns once
// routerInfosToStart usable ones are loaded and leaves the rest to the background.
func (db *StdNetDB) loadExistingRouterInfos() error {
	log.WithField("path", db.Path()).Info("Loading existing RouterInfos from NetDB")
	files := db.listRouterInfoFiles()
	// In a random order: the first ones should come from the whole network and
	// differ between routers that start from the same files.
	rand.Shuffle(len(files), func(i, j int) { files[i], files[j] = files[j], files[i] })
	db.loadRouterInfoFiles(files)
	return nil
}

// loadRouterInfoFiles reads files until there are enough RouterInfos to start and
// the rest in the background, one at a time to leave room for the first tunnels.
func (db *StdNetDB) loadRouterInfoFiles(files []routerInfoFile) {
	load := newRouterInfoLoad(context.Background(), files)
	db.riLoad.Store(load)
	read := db.readRouterInfoFiles(load.ctx, files, routerInfoLoadWorkers, routerInfosToStart)
	go func() {
		defer close(load.done)
		defer load.cancel()
		db.readRouterInfoFiles(load.ctx, files[read:], 1, len(files))
		db.riLoad.CompareAndSwap(load, nil)
		log.WithFields(logger.Fields{
			"files":  len(files),
			"loaded": db.Size(),
		}).Info("Completed loading RouterInfos from NetDB")
	}()
}

// listRouterInfoFiles returns the RouterInfo files of the root directory, where
// some implementations store them, and of the skiplist directories.
func (db *StdNetDB) listRouterInfoFiles() (files []routerInfoFile) {
	dirs := []string{db.Path()}
	for _, c := range base64.I2PEncodeAlphabet {
		dirs = append(dirs, filepath.Join(db.Path(), fmt.Sprintf("r%c", c)))
	}
	// Where case does not matter, rA and ra are one directory and list twice.
	seen := make(map[string]bool)
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			path := filepath.Join(dir, entry.Name())
			if !db.isValidRouterInfoFile(entry) || seen[strings.ToLower(path)] {
				continue
			}
			seen[strings.ToLower(path)] = true
			hash, err := db.extractHashFromFilename(entry.Name())
			if err != nil {
				log.WithError(err).WithField("filename", entry.Name()).Debug("Failed to decode hash from filename")
				continue
			}
			files = append(files, routerInfoFile{path: path, hash: hash})
		}
	}
	return files
}

// readRouterInfoFiles loads files with several workers until enough usable ones are
// loaded or ctx is cancelled. It returns how many files it has gone through.
func (db *StdNetDB) readRouterInfoFiles(ctx context.Context, files []routerInfoFile, workers, enough int) int {
	var next, usable atomic.Int64
	var wg sync.WaitGroup
	for range min(workers, len(files)) {
		wg.Go(func() {
			for usable.Load() < int64(enough) && ctx.Err() == nil {
				i := next.Add(1) - 1
				if i >= int64(len(files)) {
					return
				}
				if ri := db.loadRouterInfoFile(files[i]); ri != nil && isUsableInTunnels(ri) {
					usable.Add(1)
				}
			}
		})
	}
	wg.Wait()
	return min(int(next.Load()), len(files))
}

// isUsableInTunnels applies the rules of the hop selection. RouterInfos that are
// too old do not count, so a router that was off for days waits for all files.
func isUsableInTunnels(ri *router_info.RouterInfo) bool {
	if !capsAllowsTunnelParticipation(ri.RouterCapabilities()) {
		return false
	}
	if published := ri.Published(); published != nil && time.Since(published.Time()) > maxRouterInfoAge {
		return false
	}
	direct, viaIntroducer := hasReachableAddress(ri)
	return direct || viaIntroducer
}

// loadRouterInfoFile loads one RouterInfo file and returns it if it was added.
// A RouterInfo in memory stays, as does the gap left by a refresh request.
func (db *StdNetDB) loadRouterInfoFile(file routerInfoFile) *router_info.RouterInfo {
	if db.isRouterInfoAlreadyLoaded(file.hash) || db.isRouterInfoRefreshCoolingDown(file.hash) {
		return nil
	}
	ri, err := db.loadAndParseRouterInfo(file.path)
	if err != nil {
		log.WithError(err).WithField("file", file.path).Debug("Failed to load RouterInfo")
		return nil
	}
	hash, err := ri.IdentHash()
	if err != nil || !db.addRouterInfoToCache(hash, *ri) {
		return nil
	}
	return ri
}

// loadStoredRouterInfo reads the file of one router if the load has not reached
// it yet, so that a RouterInfo from the network is compared with it.
func (db *StdNetDB) loadStoredRouterInfo(hash common.Hash) {
	if db.riLoad.Load() != nil {
		db.loadRouterInfoFile(routerInfoFile{path: db.SkiplistFile(hash), hash: hash})
	}
}

// loadRouterInfosNear reads the files of the routers closest to target if the load
// is still running. The closest floodfills would otherwise be missing.
func (db *StdNetDB) loadRouterInfosNear(target common.Hash) {
	load := db.riLoad.Load()
	if load == nil {
		return
	}
	getHash := func(file routerInfoFile) common.Hash { return file.hash }
	nearest := selectClosestByDistance(load.files, getHash, target, routerInfosNearTarget)
	db.readRouterInfoFiles(load.ctx, nearest, 1, routerInfosNearTarget)
}

// waitForRouterInfos waits until all RouterInfo files are loaded.
func (db *StdNetDB) waitForRouterInfos(ctx context.Context) error {
	load := db.riLoad.Load()
	if load == nil {
		return nil
	}
	select {
	case <-load.done:
		return nil
	case <-ctx.Done():
		return oops.Errorf("stopped while loading RouterInfos: %w", ctx.Err())
	}
}
