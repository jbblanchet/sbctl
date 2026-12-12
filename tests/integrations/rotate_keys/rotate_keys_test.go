//go:build integration
// +build integration

package main

import (
	"crypto/md5"
	"encoding/hex"
	"io"
	"os"
	"testing"

	"github.com/foxboron/go-uefi/efi"
	"github.com/foxboron/sbctl/tests/utils"
	"github.com/hugelgupf/vmtest/guest"
	. "github.com/onsi/gomega"
)

func TestRotateKeys(t *testing.T) {
	g := NewWithT(t)

	guest.SkipIfNotInVM(t)
	g.Expect(os.Setenv("GOCOVERDIR", "/testdata/coverage")).To(Succeed())

	beforeHash, _ := md5File("/testdata/bzImage.signed")

	g.Expect(efi.GetSecureBoot()).To(BeTrue(), "should be in secure boot mode")
	g.Expect(efi.GetSetupMode()).To(BeFalse(), "should not be in setup mode")

	out, err := utils.ExecWithOutput("sbctl rotate-keys --config /testdata/sbctl.conf --backup-dir /testdata/backup-keys")
	g.Expect(err).ToNot(HaveOccurred(), out)
	g.Expect(out).To(Equal("Backed up keys to /testdata/backup-keys\nCreating secure boot keys...✓ \nSecure boot keys created!\n✓ Enrolled new keys into UEFI!\n✓ Signed /testdata/bzImage.signed\n"))

	afterHash, _ := md5File("/testdata/bzImage.signed")
	// Signed file should have changed
	g.Expect(afterHash).ToNot(Equal(beforeHash))

	backupExists := allExist("/testdata/backup-keys/db/db.key", "/testdata/backup-keys/db/db.pem",
		"/testdata/backup-keys/KEK/KEK.key", "/testdata/backup-keys/KEK/KEK.pem",
		"/testdata/backup-keys/PK/PK.key", "/testdata/backup-keys/PK/PK.pem")

	g.Expect(backupExists).To(BeTrue())
}

func md5File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err // only read errors can surface here; hash Write never fails
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func allExist(paths ...string) bool {
	for _, p := range paths {
		if _, err := os.Stat(p); err != nil {
			return false
		}
	}
	return true
}
