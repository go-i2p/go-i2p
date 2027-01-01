// Tests that a floodfill answers LeaseSet lookups from its own store only.

package netdb

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	common "github.com/go-i2p/common/data"
	"github.com/go-i2p/common/destination"
	"github.com/go-i2p/common/encrypted_leaseset"
	"github.com/go-i2p/common/key_certificate"
	"github.com/go-i2p/common/keys_and_cert"
	"github.com/go-i2p/common/lease"
	"github.com/go-i2p/common/lease_set"
	"github.com/go-i2p/common/lease_set2"
	"github.com/go-i2p/common/meta_leaseset"
	elg "github.com/go-i2p/crypto/elg"
	"github.com/go-i2p/go-i2p/lib/i2np"
	"github.com/go-i2p/go-i2p/lib/keys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// localLeaseSetCase is one LeaseSet type; build returns a signed one that
// expires at the given time.
type localLeaseSetCase struct {
	name      string
	storeType byte
	build     func(t *testing.T, expires time.Time) (common.Hash, Entry)
}

func localLeaseSetCases() []localLeaseSetCase {
	return []localLeaseSetCase{
		{"LeaseSet", i2np.DatabaseStoreTypeLeaseSet, buildLeaseSetEntry},
		{"LeaseSet2", i2np.DatabaseStoreTypeLeaseSet2, buildLeaseSet2Entry},
		{"EncryptedLeaseSet", i2np.DatabaseStoreTypeEncryptedLeaseSet, buildEncryptedLeaseSetEntry},
		{"MetaLeaseSet", i2np.DatabaseStoreTypeMetaLeaseSet, buildMetaLeaseSetEntry},
	}
}

func buildLeaseSetEntry(t *testing.T, expires time.Time) (common.Hash, Entry) {
	t.Helper()
	encPub, _, err := elg.GenerateKeyPair()
	require.NoError(t, err)
	keyStore, err := keys.NewDestinationKeyStore()
	require.NoError(t, err)
	sigKey, err := keyStore.SigningPublicKey()
	require.NoError(t, err)
	cert, err := key_certificate.NewKeyCertificateWithTypes(
		key_certificate.KEYCERT_SIGN_ED25519, key_certificate.KEYCERT_CRYPTO_ELG)
	require.NoError(t, err)
	padding := make([]byte, keys_and_cert.ExpectedPaddingSize(cert.CryptoSize(), cert.SigningPublicKeySize()))
	kac, err := keys_and_cert.NewKeysAndCert(cert, encPub, padding, sigKey)
	require.NoError(t, err)
	dest, err := destination.NewDestination(kac)
	require.NoError(t, err)
	l, err := lease.NewLease(common.Hash{1}, 1, expires)
	require.NoError(t, err)

	ls, err := lease_set.NewLeaseSet(*dest, encPub, sigKey, []lease.Lease{*l}, keyStore.SigningPrivateKey())
	require.NoError(t, err)
	key, err := dest.Hash()
	require.NoError(t, err)
	return key, Entry{LeaseSet: ls}
}

func buildLeaseSet2Entry(t *testing.T, expires time.Time) (common.Hash, Entry) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	dest := destWithSigningKey(t, pub)
	l, err := lease.NewLease2(common.Hash{1}, 1, expires)
	require.NoError(t, err)
	encKey := lease_set2.EncryptionKey{KeyType: key_certificate.KEYCERT_CRYPTO_X25519, KeyLen: 32, KeyData: make([]byte, 32)}

	ls2, err := lease_set2.NewLeaseSet2(dest, uint32(expires.Add(-10*time.Minute).Unix()), 600, 0, nil,
		common.Mapping{}, []lease_set2.EncryptionKey{encKey}, []lease.Lease2{*l}, priv)
	require.NoError(t, err)
	key, err := dest.Hash()
	require.NoError(t, err)
	return key, Entry{LeaseSet2: &ls2}
}

func buildEncryptedLeaseSetEntry(t *testing.T, expires time.Time) (common.Hash, Entry) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	els, err := encrypted_leaseset.NewEncryptedLeaseSet(key_certificate.KEYCERT_SIGN_REDDSA_ED25519, pub,
		uint32(expires.Add(-10*time.Minute).Unix()), 600, 0, nil, make([]byte, 80), priv)
	require.NoError(t, err)
	return els.DHTKey(), Entry{EncryptedLeaseSet: els}
}

func buildMetaLeaseSetEntry(t *testing.T, expires time.Time) (common.Hash, Entry) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	dest := destWithSigningKey(t, pub)
	target := common.Hash{1}
	entry, err := meta_leaseset.NewMetaLeaseSetEntry(target[:], meta_leaseset.META_LEASESET_ENTRY_TYPE_LEASESET2, 1, uint32(expires.Unix()))
	require.NoError(t, err)

	mls, err := meta_leaseset.NewMetaLeaseSet(dest, uint32(expires.Add(-10*time.Minute).Unix()), 600, 0, nil,
		common.Mapping{}, []meta_leaseset.MetaLeaseSetEntry{entry}, nil, priv)
	require.NoError(t, err)
	key, err := dest.Hash()
	require.NoError(t, err)
	return key, Entry{MetaLeaseSet: &mls}
}

// answerLeaseSetLookup asks a floodfill backed by db for key and returns its
// only reply. The floodfill must not search the network for it.
func answerLeaseSetLookup(t *testing.T, db *StdNetDB, key common.Hash, lookupType byte) i2np.Message {
	t.Helper()
	searched := false
	db.SetLeaseSetNetworkLookup(func(common.Hash) bool {
		searched = true
		return false
	})
	transport := &mockFloodfillTransport{}
	fs := NewFloodfillServer(db, transport, FloodfillConfig{Enabled: true})
	defer fs.Stop()

	require.NoError(t, fs.HandleDatabaseLookup(i2np.NewDatabaseLookup(key, common.Hash{9}, lookupType, nil)))
	assert.False(t, searched, "a floodfill must not search the network for another router")
	sent := transport.getMessages()
	require.Len(t, sent, 1)
	return sent[0].msg
}

// TestFloodfillLookup_UnknownKeyIsNotSearched verifies that a key we don't hold
// is answered with other floodfills right away, for every lookup type.
func TestFloodfillLookup_UnknownKeyIsNotSearched(t *testing.T) {
	for name, lookupType := range map[string]byte{
		"any":         i2np.DatabaseLookupFlagTypeNormal,
		"leaseset":    i2np.DatabaseLookupFlagTypeLS,
		"routerinfo":  i2np.DatabaseLookupFlagTypeRI,
		"exploration": i2np.DatabaseLookupFlagTypeExploration,
	} {
		t.Run(name, func(t *testing.T) {
			reply := answerLeaseSetLookup(t, newTestNetDB(t), common.Hash{0xAB}, lookupType)
			assert.IsType(t, &i2np.DatabaseSearchReply{}, reply)
		})
	}
}

// TestFloodfillLookup_ServesStoredLeaseSets verifies that every LeaseSet type is
// served with its own type code, from memory and from disk.
func TestFloodfillLookup_ServesStoredLeaseSets(t *testing.T) {
	for _, tc := range localLeaseSetCases() {
		t.Run(tc.name, func(t *testing.T) {
			db := newTestNetDB(t)
			key, entry := tc.build(t, time.Now().Add(9*time.Minute))
			want, err := db.serializeEntry(&entry)
			require.NoError(t, err)
			require.NoError(t, db.StoreLeaseSet(key, want, tc.storeType))

			for _, from := range []string{"memory", "disk"} {
				if from == "disk" {
					db.lsCache.delete(key)
				}
				store, ok := answerLeaseSetLookup(t, db, key, i2np.DatabaseLookupFlagTypeLS).(*i2np.DatabaseStore)
				require.True(t, ok, "expected the LeaseSet from %s", from)
				assert.Equal(t, tc.storeType, store.StoreType)
				assert.Equal(t, want, store.Data)
			}
		})
	}
}

// TestFloodfillLookup_ExpiredLeaseSetIsNotServed verifies that a LeaseSet that
// has expired but is not cleaned up yet is answered like an unknown one.
func TestFloodfillLookup_ExpiredLeaseSetIsNotServed(t *testing.T) {
	for _, tc := range localLeaseSetCases() {
		t.Run(tc.name, func(t *testing.T) {
			db := newTestNetDB(t)
			key, entry := tc.build(t, time.Now().Add(-5*time.Second))
			db.cacheLeaseSetEntry(key, &entry)
			require.NoError(t, db.persistLeaseSetEntryToFile(key, &entry, tc.name))

			for _, from := range []string{"memory", "disk"} {
				if from == "disk" {
					db.lsCache.delete(key)
				}
				reply := answerLeaseSetLookup(t, db, key, i2np.DatabaseLookupFlagTypeLS)
				assert.IsType(t, &i2np.DatabaseSearchReply{}, reply, "expired LeaseSet served from %s", from)
			}
		})
	}
}
