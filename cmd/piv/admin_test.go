package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/smartcard-go/iso7816/tlv"
	"github.com/smartcard-go/pcsc/pcsctest"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

func managementKey(t *testing.T) {
	t.Helper()
	t.Setenv("PIV_ADMIN_KEY", hex.EncodeToString(pivtest.DefaultAdministrationKey))
}

func TestKeyGenerate(t *testing.T) {
	card := readers(t)
	managementKey(t)
	out, err := execute(t, "keys", "generate", "--reader", "Reader 0", "--algorithm", "eccp384", "9d")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(out))
	if block == nil || block.Type != "PUBLIC KEY" {
		t.Fatalf("generate wrote %q", out)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !card.Key(piv.SlotKeyManagement).Public().(*ecdsa.PublicKey).Equal(pub) {
		t.Error("the public key is not the card's")
	}
}

func TestAWrongManagementKey(t *testing.T) {
	readers(t)
	t.Setenv("PIV_ADMIN_KEY", strings.Repeat("ab", 16))
	_, err := execute(t, "keys", "generate", "--reader", "Reader 0", "9d")
	if err == nil || err.Error() != "the card does not take that administration key" {
		t.Errorf("err = %v", err)
	}
	t.Setenv("PIV_ADMIN_KEY", "not hex")
	if _, err := execute(t, "keys", "generate", "--reader", "Reader 0", "9d"); err == nil || !strings.Contains(err.Error(), "hex") {
		t.Errorf("err = %v", err)
	}
}

// A 24-byte key is AES-192 or 3DES; the card says which.
func TestA24ByteManagementKeyIsTriedAsBoth(t *testing.T) {
	for _, alg := range []piv.Algorithm{piv.AES192, piv.TripleDES} {
		t.Run(alg.String(), func(t *testing.T) {
			card := readers(t)
			key := bytes.Repeat([]byte{0x5A, 0xA5, 0x3C}, 8)
			card.SetAdministrationKey(alg, key)
			t.Setenv("PIV_ADMIN_KEY", hex.EncodeToString(key))
			if _, err := execute(t, "keys", "generate", "--reader", "Reader 0", "9e"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Some cards refuse another algorithm with 6A80 rather than §3.2.4's 6A86.
func TestAnotherAlgorithmRefusedWith6A80IsPassedOver(t *testing.T) {
	svc := pcsctest.Use(t)
	card := pivtest.NewCard()
	key := bytes.Repeat([]byte{0x11, 0x22, 0x33}, 8)
	card.SetAdministrationKey(piv.TripleDES, key)
	svc.AddReader("Reader 0", &pcsctest.Card{ATR: "\x3B\xFD", Respond: func(command []byte) ([]byte, error) {
		answer, err := card.Respond(command)
		if n := len(answer); err == nil && n >= 2 && answer[n-2] == 0x6A && answer[n-1] == 0x86 {
			answer[n-1] = 0x80
		}
		return answer, err
	}})
	t.Setenv("PIV_ADMIN_KEY", hex.EncodeToString(key))
	if _, err := execute(t, "keys", "generate", "--reader", "Reader 0", "9e"); err != nil {
		t.Fatal(err)
	}
}

func TestTheManagementKeyIsAskedFor(t *testing.T) {
	readers(t)
	answer(t, hex.EncodeToString(pivtest.DefaultAdministrationKey))
	if _, err := execute(t, "keys", "generate", "--reader", "Reader 0", "9c"); err != nil {
		t.Fatal(err)
	}
}

func TestCertPutAndDelete(t *testing.T) {
	readers(t)
	managementKey(t)
	cert := certificate(t, "bob")
	path := file(t, "cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	out, err := execute(t, "certificates", "import", "--reader", "Reader 0", "--compress", "signature", path)
	if err != nil || !strings.Contains(out, "CN=bob") {
		t.Fatalf("put = %q, %v", out, err)
	}
	if out, err := execute(t, "certificates", "export", "--reader", "Reader 0", "signature"); err != nil || !strings.Contains(out, "CERTIFICATE") {
		t.Errorf("get = %q, %v", out, err)
	}
	if _, err := execute(t, "certificates", "delete", "--reader", "Reader 0", "--force", "signature"); err != nil {
		t.Fatal(err)
	}
	if _, err := execute(t, "certificates", "export", "--reader", "Reader 0", "signature"); err == nil {
		t.Error("the certificate is still there")
	}
}

func TestObjectPutGetAndList(t *testing.T) {
	card := readers(t)
	card.SetObject(piv.ObjectPrintedInformation, tlv.Append(nil, 0x01, []byte("A. Person")))
	managementKey(t)
	value := []byte{0xC1, 0x01, 0x00, 0xC2, 0x01, 0x00}
	if _, err := execute(t, "objects", "import", "--reader", "Reader 0", "key-history", file(t, "kh", value)); err != nil {
		t.Fatal(err)
	}
	out, err := execute(t, "objects", "export", "--reader", "Reader 0", "5fc10c")
	if err != nil || !bytes.Equal([]byte(out), value) {
		t.Errorf("get = % X, %v", out, err)
	}
	out, err = execute(t, "objects", "list", "--reader", "Reader 0")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"5FC10C key-history 6 bytes", "5FC109 printed-information the PIN guards it", "7E discovery"} {
		if !says(out, want) {
			t.Errorf("list does not say %q:\n%s", want, out)
		}
	}
	if _, err := execute(t, "objects", "export", "--reader", "Reader 0", "nonsense"); err == nil {
		t.Error("an unknown object name was taken")
	}
}

func TestObjectShowAndPutJSON(t *testing.T) {
	card := readers(t)
	managementKey(t)
	card.Set(piv.KeyHistory{OnCardCerts: 1})
	out, err := execute(t, "objects", "show", "--reader", "Reader 0", "key-history")
	if err != nil {
		t.Fatal(err)
	}
	if !says(out, "keys with certificates on the card 1: retired slot 82 holds its certificate") {
		t.Errorf("show:\n%s", out)
	}
	if out, err := execute(t, "--json", "objects", "show", "--reader", "Reader 0", "key-history"); err != nil || !says(out, `"OnCardCerts": 1`) {
		t.Errorf("show --json = %q, %v", out, err)
	}
	path := file(t, "printed.json", []byte(`{"Name": "A. Person", "Expiry": "2030-01-01T00:00:00Z", "IssuerIdentification": "NIST"}`))
	if _, err := execute(t, "objects", "import", "--reader", "Reader 0", "--from-json", path, "printed-information"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PIV_PIN", "123456") // the PIN guards it
	out, err = execute(t, "objects", "show", "--reader", "Reader 0", "printed-information")
	if err != nil || !says(out, "name A. Person") {
		t.Errorf("show = %q, %v", out, err)
	}
	// get verifies the PIN as show does.
	out, err = execute(t, "objects", "export", "--reader", "Reader 0", "printed-information")
	if err != nil || !strings.Contains(out, "A. Person") {
		t.Errorf("get = %q, %v", out, err)
	}
	bad := file(t, "bad.json", []byte(`{"Code": "1234"}`))
	if _, err := execute(t, "objects", "import", "--reader", "Reader 0", "--from-json", bad, "pairing-code"); err == nil {
		t.Error("a pairing code of four digits was written")
	}
}

// TestTheOlderNamesAreTaken is PIV_MANAGEMENT_KEY and --management-algorithm,
// the names other tools give the administration key, taken still.
func TestTheOlderNamesAreTaken(t *testing.T) {
	readers(t)
	t.Setenv("PIV_MANAGEMENT_KEY", hex.EncodeToString(pivtest.DefaultAdministrationKey))
	if _, err := execute(t, "access", "check-admin-key", "--management-algorithm", "aes128"); err != nil {
		t.Error(err)
	}
}

// A 24-byte key is AES-192's or 3DES's: authentication tries both, one-way
// as mutual does, and a key of another length is a mistake of usage either
// way.
func TestTheAdministrationKeysAlgorithmFromItsLength(t *testing.T) {
	key := bytes.Repeat([]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}, 3)
	for _, oneWay := range []bool{false, true} {
		card := readers(t)
		card.SetAdministrationKey(piv.TripleDES, key)
		t.Setenv("PIV_ADMIN_KEY", hex.EncodeToString(key))
		args := []string{"access", "check-admin-key"}
		if oneWay {
			args = append(args, "--one-way")
		}
		if out, err := execute(t, args...); err != nil {
			t.Errorf("one-way %v, a 3DES key: %v\n%s", oneWay, err, out)
		}
		t.Setenv("PIV_ADMIN_KEY", strings.Repeat("ab", 20))
		if _, err := execute(t, args...); exitCode(err) != exitUsage {
			t.Errorf("one-way %v, a key of 20 bytes: %v, exit %d, want %d", oneWay, err, exitCode(err), exitUsage)
		}
	}
}
