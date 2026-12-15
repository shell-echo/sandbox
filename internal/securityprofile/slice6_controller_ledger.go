package securityprofile

import (
	"slices"
	"strings"
)

const Slice6ControllerLedgerMaxBytes int64 = 20 << 20

// Slice6ControllerLedgerMount is the closed persistent state allocation for
// the two live issuers and the independent break-glass authority. The bootstrap operator creates only the empty volume;
// the corresponding non-root controller creates and replaces its ledger.
func Slice6ControllerLedgerMount(deployment string) (Mount, string, error) {
	var directory, storage string
	maxBytes := Slice6ControllerLedgerMaxBytes
	switch deployment {
	case "certificate-controller":
		directory, storage = "/var/lib/phase6-certificate-controller", "certificate-controller-ledger"
	case "workload-credential-controller":
		directory, storage = "/var/lib/phase6-credential-controller", "credential-controller-ledger"
	case "break-glass-controller":
		directory, storage = "/var/lib/phase6-break-glass-controller", "break-glass-controller-ledger-audit"
		maxBytes = 128 << 20
	default:
		return Mount{}, "", errSlice6DesiredInventory
	}
	return Mount{Target: directory, Kind: "persistent_ledger", MaxBytes: maxBytes,
		StorageID: storage}, directory + "/ledger.json", nil
}

func Slice6BreakGlassAuditPath() (string, error) {
	mount, _, err := Slice6ControllerLedgerMount("break-glass-controller")
	if err != nil {
		return "", err
	}
	return mount.Target + "/audit.ndjson", nil
}

// AttachSlice6ControllerLedgerMounts is used by both the synthetic final
// target and the source-bound finalizer, so neither can freeze a partial R.
func AttachSlice6ControllerLedgerMounts(principals []Principal) ([]Principal, error) {
	result := slices.Clone(principals)
	found := 0
	for index := range result {
		if result[index].Name != "certificate-controller" && result[index].Name != "workload-credential-controller" &&
			result[index].Name != "break-glass-controller" {
			continue
		}
		mount, _, err := Slice6ControllerLedgerMount(result[index].Name)
		if err != nil {
			return nil, err
		}
		result[index].Mounts = append(slices.Clone(result[index].Mounts), mount)
		found++
	}
	if found != 3 || VerifySlice6ControllerLedgerMounts(Profile{Principals: result}) != nil {
		return nil, errSlice6DesiredInventory
	}
	return result, nil
}

// VerifySlice6ControllerLedgerMounts rejects aliases and path nesting across
// every principal, not just a missing mount on the two owners.
func VerifySlice6ControllerLedgerMounts(profile Profile) error {
	return verifyControllerLedgerMountsFields(profile.Principals, controllerLedgerOwners())
}

func controllerLedgerOwners() map[string]Mount {
	owners := make(map[string]Mount, 3)
	for _, owner := range []string{"break-glass-controller", "certificate-controller", "workload-credential-controller"} {
		mount, _, _ := Slice6ControllerLedgerMount(owner)
		owners[owner] = mount
	}
	return owners
}

func verifyControllerLedgerMountsFields(principals []Principal, owners map[string]Mount) error {
	for _, principal := range principals {
		for _, mount := range principal.Mounts {
			if mount.Kind != "persistent_ledger" {
				continue
			}
			// Egress policy authorities have their own separately reviewed
			// ledger allocation. The three controller ledgers are otherwise
			// the entire approved persistent state surface for Slice 6.
			policyAuthority := false
			for _, spec := range slice6DesiredEgress {
				if spec.authority == principal.Name && mount.Target == spec.ledgerTarget &&
					mount.StorageID == spec.ledgerStorageID && mount.MaxBytes == 1<<20 && !mount.ReadOnly {
					policyAuthority = true
					break
				}
			}
			if policyAuthority {
				continue
			}
			want, ok := owners[principal.Name]
			if !ok || mount != want {
				return errSlice6DesiredInventory
			}
		}
	}
	for owner, want := range owners {
		found := 0
		for _, principal := range principals {
			for _, mount := range principal.Mounts {
				if mount.StorageID == want.StorageID || mount.Target == want.Target ||
					strings.HasPrefix(mount.Target, want.Target+"/") ||
					strings.HasPrefix(want.Target, mount.Target+"/") {
					if principal.Name != owner || mount != want {
						return errSlice6DesiredInventory
					}
					found++
				}
			}
		}
		if found != 1 {
			return errSlice6DesiredInventory
		}
	}
	return nil
}
