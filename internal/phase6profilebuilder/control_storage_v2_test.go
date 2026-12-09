package phase6profilebuilder

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
)

func TestSlice6V2ControlStorageOriginalsMatchIntentAndSeal(t *testing.T) {
	digest := func(value string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(value))) }
	image := digest("selected Control index")
	p := phase6security.Principal{Name: "provider-docker-control", Kind: "docker_control", UID: 57010, GID: 57011,
		PrincipalDigest: digest("principal"), ImageLocation: "local", ImageIdentityKind: phase6security.ImageIdentityOCIIndex,
		ImageReference: image, ImageDigest: image, ImagePlatform: "linux/arm64/v8",
		ImageSelectedManifestDigest: digest("selected manifest"), ImageConfigDigest: digest("config")}
	namespace := strings.Repeat("1", 32)
	intent, err := phase6security.NewControlSourceIntentV1(namespace, p, "/var/run/docker.sock")
	if err != nil {
		t.Fatal(err)
	}
	original, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	intentDigest, err := intent.Digest()
	if err != nil {
		t.Fatal(err)
	}
	seal := fmt.Sprintf(`{"protocol":"sandbox-runtime.control-backend-source-provision.v2","namespace":%q,"loop_device":"/dev/loop7","file_device":123,"file_inode":456,"bytes":1073741824,"initial_image_sha256":%q,"control_gid":57011}`,
		namespace, digest("initial backing"))
	expected := phase6security.ControlSourceAccessV1{Intent: intent, IntentDigest: intentDigest, SealDigest: digest(seal)}
	if err := verifySlice6V2ControlStorage(expected, original, []byte(seal)); err != nil {
		t.Fatal("matching storage originals rejected", err)
	}
	freshNamespace := strings.Repeat("2", 32)
	substitute, err := phase6security.NewControlSourceIntentV1(freshNamespace, p, "/var/run/docker.sock")
	if err != nil {
		t.Fatal(err)
	}
	substituteRaw, err := json.Marshal(substitute)
	if err != nil {
		t.Fatal(err)
	}
	if verifySlice6V2ControlStorage(expected, substituteRaw, []byte(seal)) == nil {
		t.Fatal("different canonical intent was accepted")
	}
	if verifySlice6V2ControlStorage(expected, original, []byte(strings.Replace(seal, ":456", ":457", 1))) == nil {
		t.Fatal("digest-mismatched seal was accepted")
	}
	for name, bad := range map[string]string{
		"wrong namespace": strings.Replace(seal, namespace, freshNamespace, 1),
		"wrong device":    strings.Replace(seal, "/dev/loop7", "/dev/loop6", 1),
		"wrong gid":       strings.Replace(seal, "57011", "57012", 1),
		"wrong length":    strings.Replace(seal, "1073741824", "1073741825", 1),
		"zero inode":      strings.Replace(seal, ":456", ":0", 1),
		"duplicate key":   strings.Replace(seal, `"file_inode":456`, `"file_inode":456,"file_inode":456`, 1),
		"whitespace":      seal + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal([]byte(bad), []byte(seal)) {
				t.Fatal("fixture did not change the seal")
			}
			changed := expected
			changed.SealDigest = digest(bad)
			if verifySlice6V2ControlStorage(changed, original, []byte(bad)) == nil {
				t.Fatal("invalid original was accepted with a matching digest")
			}
		})
	}
}
