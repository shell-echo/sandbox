package securityprofile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Slice6ReceiptRecorderV2 durably collects bounded, non-secret raw observations
// for one complete ProfileV2 (82-principal) Slice 6 gate run and seals the
// manifest after independently reopening the bundle via VerifySlice6EvidenceBundleV2.
type Slice6ReceiptRecorderV2 struct {
	mu               sync.Mutex
	root             string
	runID            string
	profileDigest    string
	sourceRevision   string
	sourceTreeDigest string
	entries          map[string]Slice6ReceiptIndexEntry
	finalized        bool
}

func NewSlice6ReceiptRecorderV2(root string, e Slice6EvidenceV2) (*Slice6ReceiptRecorderV2, error) {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" ||
		!slice6RunIDPattern.MatchString(e.RunID) || e.ID != Slice6EvidenceID || e.Version != Slice6EvidenceVersionV2 ||
		e.Profile.Validate() != nil || !slice6RevisionPattern.MatchString(e.RuntimeRevision) ||
		!digestPattern.MatchString(e.RuntimeTreeDigest) {
		return nil, ErrInvalidSlice6Evidence
	}
	for _, path := range []string{root, filepath.Join(root, "receipts"),
		filepath.Join(root, "receipts", "raw"), filepath.Join(root, "receipts", "envelopes")} {
		if err := os.Mkdir(path, 0o700); err != nil {
			return nil, ErrInvalidSlice6Evidence
		}
	}
	return &Slice6ReceiptRecorderV2{root: root, runID: e.RunID,
		profileDigest: e.Profile.ProfileDigest, sourceRevision: e.RuntimeRevision,
		sourceTreeDigest: e.RuntimeTreeDigest, entries: make(map[string]Slice6ReceiptIndexEntry)}, nil
}

func (r *Slice6ReceiptRecorderV2) bound(e Slice6EvidenceV2) bool {
	return r != nil && e.ID == Slice6EvidenceID && e.Version == Slice6EvidenceVersionV2 &&
		e.RunID == r.runID && e.Profile.ProfileDigest == r.profileDigest &&
		e.RuntimeRevision == r.sourceRevision && e.RuntimeTreeDigest == r.sourceTreeDigest
}

func (r *Slice6ReceiptRecorderV2) Record(e Slice6EvidenceV2, key string, raw []byte, observedAt time.Time) (string, error) {
	if r == nil || len(raw) == 0 || len(raw) > maxSlice6ReceiptSize ||
		observedAt.IsZero() || observedAt.Location() != time.UTC {
		return "", ErrInvalidSlice6Evidence
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finalized || !r.bound(e) || r.entries[key].Key != "" {
		return "", ErrInvalidSlice6Evidence
	}
	proj := e.validatedV1Projection()
	rawDigest := digestSlice6Receipt(raw)
	if expectedSlice6RunReceipts(proj)[key] != rawDigest {
		return "", ErrInvalidSlice6Evidence
	}
	kind, subject, hasSubject := strings.Cut(key, "/")
	if !hasSubject {
		return "", ErrInvalidSlice6Evidence
	}
	subject, _, hasField := strings.Cut(subject, "/")
	if !hasField || subject == "" ||
		(kind == "scenario" && !validSlice6ScenarioReceipt(raw, proj, subject)) ||
		(kind == "cleanup" && !validSlice6CleanupReceipt(raw, e.RunID, subject)) ||
		(kind == "process" && strings.HasSuffix(key, "/inspect") && !validSlice6ProcessInspectRaw(raw, proj, key)) {
		return "", ErrInvalidSlice6Evidence
	}
	token := sha256.Sum256([]byte(key))
	name := hex.EncodeToString(token[:]) + ".json"
	rawPath := "receipts/raw/" + name
	envelopePath := "receipts/envelopes/" + name
	envelope := Slice6RunReceipt{Protocol: slice6ReceiptProtocol, Version: 1, RunID: r.runID,
		Key: key, Kind: kind, Subject: subject, ProfileDigest: r.profileDigest,
		ConfigDigest: slice6ReceiptConfigDigest(proj, kind, subject, key), SourceRevision: r.sourceRevision,
		SourceTreeDigest: r.sourceTreeDigest, ObservedAt: observedAt.Format(time.RFC3339Nano),
		Outcome: slice6ReceiptOutcome(kind), RawDigest: rawDigest}
	if kind == "cleanup" {
		envelope.OwnershipRunID = r.runID
	}
	if kind == "process" {
		process, ok := slice6ProcessForReceipt(proj, key)
		if !ok {
			return "", ErrInvalidSlice6Evidence
		}
		envelope.ProcessSequence = process.Sequence
		envelope.ProcessContainer = process.ContainerID
		envelope.ProcessStartedAt = process.StartedAt
		envelope.ProcessFinishedAt = process.FinishedAt
		if !validSlice6ReceiptProcessBinding(proj, key, kind, envelope) {
			return "", ErrInvalidSlice6Evidence
		}
	}
	envelopeDocument, err := json.Marshal(envelope)
	if err != nil || !validSlice6ReceiptPath(rawPath) || !validSlice6ReceiptPath(envelopePath) ||
		writeNewSlice6ReceiptFile(filepath.Join(r.root, rawPath), raw) != nil ||
		writeNewSlice6ReceiptFile(filepath.Join(r.root, envelopePath), envelopeDocument) != nil {
		return "", ErrInvalidSlice6Evidence
	}
	r.entries[key] = Slice6ReceiptIndexEntry{Key: key, RawPath: rawPath, RawDigest: rawDigest,
		EnvelopePath: envelopePath, EnvelopeDigest: digestSlice6Receipt(envelopeDocument)}
	return rawDigest, nil
}

func (r *Slice6ReceiptRecorderV2) Finalize(e *Slice6EvidenceV2) error {
	if r == nil || e == nil {
		return ErrInvalidSlice6Evidence
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finalized || !r.bound(*e) {
		return ErrInvalidSlice6Evidence
	}
	proj := e.validatedV1Projection()
	expected := expectedSlice6RunReceipts(proj)
	if len(r.entries) != len(expected) {
		return ErrInvalidSlice6Evidence
	}
	keys := make([]string, 0, len(r.entries))
	for key, entry := range r.entries {
		if expected[key] != entry.RawDigest {
			return ErrInvalidSlice6Evidence
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	entries := make([]Slice6ReceiptIndexEntry, 0, len(keys))
	for _, key := range keys {
		entries = append(entries, r.entries[key])
	}
	index := Slice6ReceiptIndex{Protocol: slice6ReceiptIndexProtocol, Version: 1, RunID: r.runID,
		ProfileDigest: r.profileDigest, SourceRevision: r.sourceRevision, SourceTreeDigest: r.sourceTreeDigest,
		Entries: entries}
	indexDocument, err := json.Marshal(index)
	if err != nil || len(indexDocument) > maxSlice6ReceiptIndexSize {
		return ErrInvalidSlice6Evidence
	}
	candidate := *e
	candidate.ReceiptIndexDigest = digestSlice6Receipt(indexDocument)
	candidate.ManifestDigest = Slice6EvidenceV2Digest(candidate)
	if candidate.Validate() != nil {
		return ErrInvalidSlice6Evidence
	}
	manifestDocument, err := json.Marshal(candidate)
	if err != nil || len(manifestDocument) > maxSlice6EvidenceSize {
		return ErrInvalidSlice6Evidence
	}
	if writeNewSlice6ReceiptFile(filepath.Join(r.root, "receipt-index.json"), indexDocument) != nil ||
		writeNewSlice6ReceiptFile(filepath.Join(r.root, "manifest.json"), manifestDocument) != nil {
		return ErrInvalidSlice6Evidence
	}
	if _, err := VerifySlice6EvidenceBundleV2(filepath.Join(r.root, "manifest.json"), r.root); err != nil {
		return ErrInvalidSlice6Evidence
	}
	r.finalized = true
	*e = candidate
	return nil
}
