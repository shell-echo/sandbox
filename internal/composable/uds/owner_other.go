//go:build !unix

package uds

func verifySocketRootOwner(string) error {
	return nil
}
