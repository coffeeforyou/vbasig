package vbaproject

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"encoding/xml"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAddRelsPreservesExistingRelationships(t *testing.T) {
	input := []byte(`<?xml version="1.0"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId2" Type="urn:existing" Target="other.bin" TargetMode="External"/>
  <Relationship Id="rId5" Type="urn:other" Target="third.bin"/>
</Relationships>`)
	output, err := AddRels(input, "xl", SignOptions{IncludeV3: true})
	if err != nil {
		t.Fatal(err)
	}
	var rels Relationships
	if err := xml.Unmarshal(output, &rels); err != nil {
		t.Fatal(err)
	}
	if len(rels.Relationships) != 3 ||
		rels.Relationships[0].ID != "rId2" || rels.Relationships[0].TargetMode != "External" ||
		rels.Relationships[1].ID != "rId5" ||
		rels.Relationships[2].ID != "rId1" ||
		rels.Relationships[2].Target != "vbaProjectSignatureV3.bin" ||
		rels.Relationships[2].Type != "http://schemas.microsoft.com/office/2020/07/relationships/vbaProjectSignatureV3" {
		t.Fatalf("relationships not preserved: %+v", rels.Relationships)
	}
	repeated, err := AddRels(output, "xl", SignOptions{IncludeV3: true})
	if err != nil {
		t.Fatal(err)
	}
	rels = Relationships{}
	if err := xml.Unmarshal(repeated, &rels); err != nil {
		t.Fatal(err)
	}
	if len(rels.Relationships) != 3 {
		t.Fatalf("duplicate signature relationship: %+v", rels.Relationships)
	}
}

func TestAddRelsUpdatesExistingSignature(t *testing.T) {
	input := []byte(`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId9" Type="urn:wrong" Target="vbaProjectSignatureV3.bin"/>
</Relationships>`)
	output, err := AddRels(input, "xl", SignOptions{IncludeV3: true})
	if err != nil {
		t.Fatal(err)
	}
	var rels Relationships
	if err := xml.Unmarshal(output, &rels); err != nil {
		t.Fatal(err)
	}
	if len(rels.Relationships) != 1 || rels.Relationships[0].ID != "rId9" ||
		rels.Relationships[0].Type != "http://schemas.microsoft.com/office/2020/07/relationships/vbaProjectSignatureV3" {
		t.Fatalf("signature relationship not updated: %+v", rels.Relationships)
	}
}

func packageParts(t *testing.T, path string) map[string][]byte {
	t.Helper()
	z, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	parts := make(map[string][]byte)
	for _, entry := range z.File {
		reader, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		if _, duplicate := parts[entry.Name]; duplicate {
			t.Fatalf("duplicate part: %s", entry.Name)
		}
		parts[entry.Name] = data
	}
	return parts
}

func TestSignXlsbPreservesPackageParts(t *testing.T) {
	fixture := os.Getenv("VBASIG_XLSB_FIXTURE")
	if fixture == "" {
		t.Skip("set VBASIG_XLSB_FIXTURE to the unsigned XLSB fixture")
	}
	original := packageParts(t, fixture)
	for _, part := range []string{"xl/workbook.bin", "xl/vbaProject.bin",
		"xl/_rels/workbook.bin.rels", "xl/worksheets/_rels/sheet1.bin.rels"} {
		if len(original[part]) == 0 {
			t.Fatalf("fixture missing %s", part)
		}
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Disposable XLSB Test"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	input := filepath.Join(work, "input.xlsb")
	cert := filepath.Join(work, "cert.pem")
	privateKey := filepath.Join(work, "key.pem")
	document, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{
		input:      document,
		cert:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		privateKey: pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
	} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	SignVbaProject(input, cert, privateKey, "", SignOptions{IncludeV3: true})
	signed := packageParts(t, filepath.Join(work, "input-signed.xlsb"))
	if len(signed["xl/vbaProjectSignatureV3.bin"]) == 0 {
		t.Fatal("missing V3 VBA signature")
	}
	var types Types
	if err := xml.Unmarshal(signed["[Content_Types].xml"], &types); err != nil {
		t.Fatal(err)
	}
	hasType := false
	for _, override := range types.Overrides {
		hasType = hasType || override.PartName == "/xl/vbaProjectSignatureV3.bin" &&
			override.ContentType == "application/vnd.ms-office.vbaProjectSignatureV3"
	}
	if !hasType {
		t.Fatal("missing V3 signature content type")
	}
	var relationships Relationships
	if err := xml.Unmarshal(signed["xl/_rels/vbaProject.bin.rels"], &relationships); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, rel := range relationships.Relationships {
		found = found || rel.Target == "vbaProjectSignatureV3.bin" &&
			rel.Type == "http://schemas.microsoft.com/office/2020/07/relationships/vbaProjectSignatureV3"
	}
	if !found {
		t.Fatal("missing V3 signature relationship")
	}
	delete(original, "[Content_Types].xml")
	delete(original, "xl/_rels/vbaProject.bin.rels")
	delete(signed, "[Content_Types].xml")
	delete(signed, "xl/_rels/vbaProject.bin.rels")
	delete(signed, "xl/vbaProjectSignatureV3.bin")
	if len(original) != len(signed) {
		t.Fatalf("package part count changed: %d -> %d", len(original), len(signed))
	}
	for name, before := range original {
		after, ok := signed[name]
		if !ok || !bytes.Equal(before, after) {
			t.Errorf("package part changed or lost: %s", name)
		}
	}
}
