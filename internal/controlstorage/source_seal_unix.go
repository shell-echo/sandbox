//go:build darwin || linux

package controlstorage

import (
	"bytes"
	"encoding/json"
)

const sourceSealMaxBytes = 4096

type sourceRecord struct {
	Protocol           string `json:"protocol"`
	Namespace          string `json:"namespace"`
	LoopDevice         string `json:"loop_device"`
	FileDevice         uint64 `json:"file_device"`
	FileInode          uint64 `json:"file_inode"`
	Bytes              int64  `json:"bytes"`
	InitialImageSHA256 string `json:"initial_image_sha256"`
	ControlGID         uint32 `json:"control_gid,omitempty"`
}

// VerifySourceSeal checks the original canonical seal bytes against the
// frozen source intent and the Profile's seal pin. Live backing and loop identity
// are verified separately by the Store.
func VerifySourceSeal(raw []byte, digest, namespace, device string, gid uint32) error {
	_, err := decodeSourceSeal(raw, digest, namespace, device, gid)
	return err
}

func decodeSourceSeal(raw []byte, digest, namespace, device string, gid uint32) (sourceRecord, error) {
	var record sourceRecord
	if len(raw) == 0 || len(raw) > sourceSealMaxBytes || sum(raw) != digest || json.Unmarshal(raw, &record) != nil {
		return sourceRecord{}, ErrInvalid
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(raw, canonical) || record.Protocol != SourceProvisionProtocol ||
		record.Namespace != namespace || !identifier.MatchString(namespace) ||
		record.LoopDevice != device || !loopDevice.MatchString(device) ||
		record.ControlGID != gid || gid < 10000 || gid > 60000 || record.FileInode == 0 ||
		record.Bytes != DedicatedBackendBytes || !hashPattern.MatchString(record.InitialImageSHA256) {
		return sourceRecord{}, ErrInvalid
	}
	return record, nil
}
