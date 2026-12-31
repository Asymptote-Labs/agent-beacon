package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/sysacl"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/handoff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/filelock"
)

// How a shared trace names its events. beacon.sh upserts a trace's events by id, and a refresh,
// --follow and the pre-push share send only what follows the last id it holds, so a trace has to
// name every event the same way on every upload for as long as it exists; the endpoint's
// forwarding settings, which can change at any time, must not decide it.
//
// A trace's events are named either by their own ids (asymptoteobserve.ShareEventID: plain) or
// under a key of the trace's (keyed). Plain ids are derived from the whole event, text included,
// so a trace is keyed whenever this endpoint's Metadata-only forwarding keys its own ids (keyed or
// omit hashes). Its key is chosen when the trace is first shared and kept in the person's own
// share-keys file, so every later upload names events the same way whatever forwarding has done
// since (a new key, another hash mode, a key this account cannot read). The key is the endpoint's
// forwarding key when this account can read it, so the trace's ids are the ones forwarding sends
// and Beacon Cloud's own shares of the session (dashboard, auto-share) land on the same events;
// otherwise it is a new random key, which no one else holds either. Content digests in a keyed
// trace are keyed under the same key.
//
// What an existing trace holds decides over the file: before adding to one, the upload finds the
// copy of the session and the key under which the trace's last event is named (alignShare), and
// keeps that key from then on. A trace named by plain ids is never continued once forwarding keys
// ids, since adding to it would publish plain ids.

// shareKeysFileName is the file in ~/.beacon/endpoint holding the key of each keyed shared trace.
const shareKeysFileName = "share-keys.json"

const shareKeysSchemaVersion = "1"

// shareKeysPath is the share-keys file of the account running the command.
func shareKeysPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", fmt.Errorf("find the home directory for %s: %v", shareKeysFileName, err)
	}
	return filepath.Join(home, ".beacon", "endpoint", shareKeysFileName), nil
}

// shareKeysDoc is the share-keys file: each keyed trace's key by external id, as the 64 hex
// digits asymptoteobserve.ParseMetadataHashKey reads.
type shareKeysDoc struct {
	SchemaVersion string                   `json:"schema_version"`
	Traces        map[string]shareKeyEntry `json:"traces"`
}

type shareKeyEntry struct {
	Key        string `json:"key,omitempty"`
	Deidentify bool   `json:"deidentify,omitempty"`
}

func loadShareKeys(path string) (shareKeysDoc, error) {
	doc := shareKeysDoc{SchemaVersion: shareKeysSchemaVersion, Traces: map[string]shareKeyEntry{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return doc, nil
	}
	if err != nil {
		return doc, err
	}
	// A damaged file is an error, never an empty one: the keys it holds name traces already
	// published, and replacing them would make every later upload duplicate those traces.
	if err := json.Unmarshal(data, &doc); err != nil {
		return doc, fmt.Errorf("%s: %w", path, err)
	}
	if doc.Traces == nil {
		doc.Traces = map[string]shareKeyEntry{}
	}
	return doc, nil
}

// recordedShareKey is the key recorded for externalID's trace, or nil.
func recordedShareKey(externalID string) ([]byte, error) {
	path, err := shareKeysPath()
	if err != nil {
		return nil, err
	}
	doc, err := loadShareKeys(path)
	if err != nil {
		return nil, err
	}
	entry, ok := doc.Traces[externalID]
	if !ok || entry.Key == "" {
		return nil, nil
	}
	key, err := asymptoteobserve.ParseMetadataHashKey([]byte(entry.Key))
	if err != nil {
		return nil, fmt.Errorf("%s: the key of %s: %w", path, externalID, err)
	}
	return key, nil
}

// recordedShareDeidentify reports whether externalID (or any earlier external ID for the same
// session) was previously shared with --deidentify, so subsequent refreshes, --follow runs, and
// pre-push uploads keep de-identifying the trace even without the flag.
func recordedShareDeidentify(externalID string, earlierIDs ...string) (bool, error) {
	path, err := shareKeysPath()
	if err != nil {
		return false, err
	}
	doc, err := loadShareKeys(path)
	if err != nil {
		return false, err
	}
	if doc.Traces[externalID].Deidentify {
		return true, nil
	}
	for _, id := range earlierIDs {
		if doc.Traces[id].Deidentify {
			return true, nil
		}
	}
	return false, nil
}

// recordShareDeidentify persists that externalID's shared trace is de-identified, preserving
// any recorded event-ID key for the trace.
func recordShareDeidentify(externalID string) (err error) {
	path, err := shareKeysPath()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	lockFile, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := lockFile.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	lock, err := filelock.Exclusive(lockFile)
	if err != nil {
		return err
	}
	defer lock.Release()

	doc, err := loadShareKeys(path)
	if err != nil {
		return err
	}
	entry := doc.Traces[externalID]
	if entry.Deidentify {
		return nil
	}
	entry.Deidentify = true
	doc.Traces[externalID] = entry
	doc.SchemaVersion = shareKeysSchemaVersion
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := sysacl.WriteUserSecretFile(path, append(data, '\n')); err != nil {
		return fmt.Errorf("record deidentify setting for shared trace %s: %w", externalID, err)
	}
	return nil
}

// recordShareKey records key as externalID's key, under the file's lock, and returns the key the
// trace has afterwards. Unless replace is set, a key recorded meanwhile (by a --follow or pre-push
// share of the same session) is kept and returned instead. A nil key with replace removes the
// key record: the trace is named by plain ids (while keeping any recorded Deidentify flag).
func recordShareKey(externalID string, key []byte, replace bool) (_ []byte, err error) {
	path, err := shareKeysPath()
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	lockFile, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := lockFile.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	lock, err := filelock.Exclusive(lockFile)
	if err != nil {
		return nil, err
	}
	defer lock.Release()

	doc, err := loadShareKeys(path)
	if err != nil {
		return nil, err
	}
	entry, exists := doc.Traces[externalID]
	if exists && entry.Key != "" && !replace {
		return asymptoteobserve.ParseMetadataHashKey([]byte(entry.Key))
	}
	if key == nil {
		if !exists || entry.Key == "" {
			return nil, nil
		}
		entry.Key = ""
		if !entry.Deidentify {
			delete(doc.Traces, externalID)
		} else {
			doc.Traces[externalID] = entry
		}
	} else {
		entry.Key = string(key)
		doc.Traces[externalID] = entry
	}
	doc.SchemaVersion = shareKeysSchemaVersion
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := sysacl.WriteUserSecretFile(path, append(data, '\n')); err != nil {
		return nil, fmt.Errorf("record the key of shared trace %s: %w", externalID, err)
	}
	return key, nil
}

// proposedShareKey is the key an upload of externalID's trace names events under before beacon.sh
// is asked what the trace holds: the recorded one; else, when forwarding keys ids or the share is
// de-identified (keyIDs), the forwarding key this account can read, or a new one, recorded at once
// so --print, --follow, the pre-push share and a re-share all agree; else nil (plain ids).
func proposedShareKey(externalID string, fwd shareForwarding, keyIDs bool) ([]byte, error) {
	key, err := recordedShareKey(externalID)
	if err != nil || key != nil || (!fwd.keysIDs() && !keyIDs) {
		return key, err
	}
	key = fwd.key
	if key == nil {
		minted, err := asymptoteobserve.NewMetadataHashKey()
		if err != nil {
			return nil, fmt.Errorf("make a key for shared trace %s: %w", externalID, err)
		}
		key = []byte(minted)
	}
	return recordShareKey(externalID, key, false)
}

// shareIDDigest is what names a trace's events under key: nil (plain) for no key.
func shareIDDigest(key []byte) (*asymptoteobserve.MetadataDigest, error) {
	if key == nil {
		return nil, nil
	}
	return asymptoteobserve.NewMetadataDigest(asymptoteobserve.MetadataHashKeyed, key)
}

// shareNamesEvent reports whether events, named under key (nil: plain), include one named id.
func shareNamesEvent(events []schema.Event, key []byte, id string) (bool, error) {
	return shareIDsName(asymptoteobserve.ShareEventIDs(events), key, id)
}

// shareIDsName reports whether ids (ShareEventIDs), named under key (nil: plain), include id.
func shareIDsName(ids []string, key []byte, id string) (bool, error) {
	digest, err := shareIDDigest(key)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(ids, func(own string) bool { return digest.EventID(own) == id }), nil
}

// alignShare settles, for a trace beacon.sh already holds, which copy of the session and which
// key the upload continues: the ones under which the trace's last event is named. The same session
// read from its runtime's store and from Beacon's runtime log has different event ids, and a trace
// may be named by plain ids or under a key, so every pair of the two copies and the candidate keys
// (the planned one, plain, this endpoint's forwarding key) is tried, the planned pair first. A
// runtime whose store Beacon has read two ways (handoff.AlternateEvents) has its store copy tried
// the other way last: a Grok session shared before Beacon read its updates.jsonl is named by its
// chat_history.jsonl lines. The key found is recorded for the trace. When none names that event,
// the upload is refused rather than duplicated; so is continuing a trace named by plain ids once
// forwarding keys ids. changed reports that the plan was replaced.
func alignShare(plan sharePlan, externalID string, state *asymptoteobserve.ShareTraceStateV1) (_ sharePlan, changed bool, err error) {
	if state == nil || state.LastEventID == "" {
		return plan, false, nil
	}
	// Keys are 64 hex digits, never empty, so bytes.Equal tells nil (plain) from every key.
	keys := [][]byte{plan.key}
	for _, candidate := range [][]byte{nil, plan.fwd.key} {
		if !slices.ContainsFunc(keys, func(k []byte) bool { return bytes.Equal(k, candidate) }) {
			keys = append(keys, candidate)
		}
	}
	match := func(events []schema.Event) ([]byte, bool, error) {
		ids := asymptoteobserve.ShareEventIDs(events)
		for _, key := range keys {
			if ok, err := shareIDsName(ids, key, state.LastEventID); err != nil || ok {
				return key, ok, err
			}
		}
		return nil, false, nil
	}
	found := plan
	key, ok, err := match(plan.events)
	if err != nil {
		return plan, false, err
	}
	if !ok {
		if other, otherOK := otherShareCopy(plan.subject); otherOK {
			if subject, events, err := shareEvents(other); err == nil {
				if key, ok, err = match(events); err != nil {
					return plan, false, err
				}
				found.subject, found.events = subject, events
			}
		}
	}
	if !ok {
		store, storeOK := plan.subject, !plan.subject.fromLog
		if !storeOK {
			store, storeOK = otherShareCopy(plan.subject)
		}
		if storeOK {
			store.alternate = !store.alternate
			// A store that cannot be read that way reads the way already tried, or the log.
			if subject, events, err := shareEvents(store); err == nil && !subject.fromLog && subject.alternate == store.alternate {
				if key, ok, err = match(events); err != nil {
					return plan, false, err
				}
				if ok {
					found.subject, found.events = subject, events
				}
			}
		}
	}
	switch {
	case !ok:
		if shareKeyedIDShape(state.LastEventID) {
			return plan, false, fmt.Errorf("%s on beacon.sh names its events under a key Beacon does not hold here: it was shared from another machine or account, or built by Beacon Cloud from events forwarded under an endpoint key this account cannot read or that has been replaced since. Uploading this copy would add every event a second time; refresh it from where it was shared, or delete the shared trace and share it again to start over", externalID)
		}
		return plan, false, fmt.Errorf("%s on beacon.sh was built from a different copy of this session than Beacon can read now (its store and the runtime log name events differently), so uploading it would duplicate every event; delete the shared trace and share it again to start over", externalID)
	case key == nil && plan.fwd.keysIDs():
		return plan, false, fmt.Errorf("%s on beacon.sh names its events by their plain ids, and this endpoint's Metadata-only forwarding now writes %s hashes and keyed ids: a plain id is derived from the whole event, text included, so adding to the trace would publish ids that confirm guessed prompts and output. Delete the shared trace on beacon.sh and share the session again to publish it with keyed ids", externalID, plan.fwd.hash)
	case key == nil && plan.deidentify:
		return plan, false, fmt.Errorf("%s on beacon.sh names its events by their plain ids, and this share is de-identified: a plain id is derived from the raw event before de-identification, so adding to the trace would publish ids that confirm guessed personal or business data. Delete the shared trace on beacon.sh and share the session again to publish it with keyed ids", externalID)
	}
	if !bytes.Equal(key, plan.key) {
		if _, err := recordShareKey(externalID, key, true); err != nil {
			return plan, false, err
		}
		found.key = key
	}
	if !found.deidentify {
		deid, err := recordedShareDeidentify(externalID)
		if err != nil {
			return plan, false, err
		}
		found.deidentify = deid
	}
	return found, found.subject.fromLog != plan.subject.fromLog || found.subject.alternate != plan.subject.alternate || !bytes.Equal(found.key, plan.key) || found.deidentify != plan.deidentify, nil
}

// otherShareCopy is the other copy of subject's session: the runtime log's for a session read from
// its store, and the store's for one read from the log.
func otherShareCopy(subject shareSubject) (shareSubject, bool) {
	if subject.fromLog {
		// A session found in the log carries no store path, which store readers match on, so the
		// store's own listing has to name it.
		dirs, err := shareStoreDirs()
		if err != nil {
			return shareSubject{}, false
		}
		session, err := handoff.Find(handoffSources(dirs), subject.session.Harness, subject.session.ID)
		if err != nil {
			return shareSubject{}, false
		}
		return shareSubject{session: session, selectedBy: subject.selectedBy}, true
	}
	logSubject, err := resolveShareLog(subject.session)
	if err != nil {
		return shareSubject{}, false
	}
	logSubject.selectedBy = subject.selectedBy
	return logSubject, true
}

// shareKeyedIDShape reports whether id has the shape of a keyed event id
// (asymptoteobserve.MetadataDigest.EventID: a version 8 UUID with variant a), which Beacon's own
// event ids (version 5) never have. It only chooses the wording of an error.
func shareKeyedIDShape(id string) bool {
	return len(id) == 36 && id[8] == '-' && id[13] == '-' && id[14] == '8' && id[18] == '-' && id[19] == 'a' && id[23] == '-'
}
