package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/mail"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/youmark/pkcs8"
)

// caKeyOpts replaces pkcs8.DefaultOpts (10,000 PBKDF2 rounds, 8-byte salt),
// which is far below OWASP's 600,000 rounds for PBKDF2-HMAC-SHA256.
var caKeyOpts = &pkcs8.Opts{
	Cipher: pkcs8.AES256CBC,
	KDFOpts: pkcs8.PBKDF2Opts{
		SaltSize:       16,
		IterationCount: 600000,
		HMACHash:       crypto.SHA256,
	},
}

// hostnameRegexp is mkcert's check for DNS SANs, with an optional leading wildcard label.
var hostnameRegexp = regexp.MustCompile(`(?i)^(\*\.)?[0-9a-z_-]([0-9a-z._-]*[0-9a-z_-])?$`)

// checkSAN accepts the entry kinds makeCert turns into SANs: IP, email, URI or hostname.
func checkSAN(h string) error {
	if net.ParseIP(h) != nil {
		return nil
	}
	if email, err := mail.ParseAddress(h); err == nil && email.Address == h {
		return nil
	}
	if uriName, err := url.Parse(h); err == nil && uriName.Scheme != "" && uriName.Host != "" {
		return nil
	}
	if hostnameRegexp.MatchString(h) {
		return nil
	}
	return fmt.Errorf("%q is not a valid hostname, IP, URL or email", h)
}

func (m *mkcert) makeCert(hosts []string) {
	if m.caKey == nil {
		log.Fatalln("ERROR: can't create new certificates because the CA key (rootCA-key.pem) is missing")
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	fatalIfErr(err, "failed to generate certificate key")
	pub := priv.Public()

	// Certificates last for 2 years and 3 months, which is always less than
	// 825 days, the limit that macOS/iOS apply to all certificates,
	// including custom roots. See https://support.apple.com/en-us/HT210176.
	expiration := time.Now().AddDate(2, 3, 0)
	if expiration.After(m.caCert.NotAfter) {
		// A leaf can't outlive its issuer; clients reject it once the CA expires.
		expiration = m.caCert.NotAfter
	}

	tpl := &x509.Certificate{
		SerialNumber: randomSerialNumber(),
		Subject:      m.subject(m.commonName),

		NotBefore: time.Now(), NotAfter: expiration,

		KeyUsage: x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
	}

	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else if email, err := mail.ParseAddress(h); err == nil && email.Address == h {
			tpl.EmailAddresses = append(tpl.EmailAddresses, h)
		} else if uriName, err := url.Parse(h); err == nil && uriName.Scheme != "" && uriName.Host != "" {
			tpl.URIs = append(tpl.URIs, uriName)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, h)
		}
	}

	if len(tpl.IPAddresses) > 0 || len(tpl.DNSNames) > 0 || len(tpl.URIs) > 0 {
		tpl.ExtKeyUsage = append(tpl.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
	}
	if len(tpl.EmailAddresses) > 0 {
		tpl.ExtKeyUsage = append(tpl.ExtKeyUsage, x509.ExtKeyUsageEmailProtection)
	}

	cert, err := x509.CreateCertificate(rand.Reader, tpl, m.caCert, pub, m.caKey)
	fatalIfErr(err, "failed to generate certificate")

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	fatalIfErr(err, "failed to encode certificate key")
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})

	err = os.WriteFile(certName, certPEM, 0644)
	fatalIfErr(err, "failed to save certificate")
	err = os.WriteFile(certKeyName, privPEM, 0600)
	fatalIfErr(err, "failed to save certificate key")

	log.Printf("\nThe certificate is at \"%s\" and the key at \"%s\" ✅\n", certName, certKeyName)
	log.Printf("It will expire on %s 🗓\n\n", expiration.Format("2 January 2006"))
}

func (m *mkcert) loadCA() {
	if !pathExists(rootName) {
		log.Fatalf("ERROR: %s is missing", rootName)
	}

	certPEMBlock, err := os.ReadFile(rootName)
	fatalIfErr(err, "failed to read the CA certificate")
	certDERBlock, _ := pem.Decode(certPEMBlock)
	if certDERBlock == nil || certDERBlock.Type != "CERTIFICATE" {
		log.Fatalln("ERROR: failed to read the CA certificate: unexpected content")
	}
	m.caCert, err = x509.ParseCertificate(certDERBlock.Bytes)
	fatalIfErr(err, "failed to parse the CA certificate")
	if time.Now().After(m.caCert.NotAfter) {
		log.Fatalf("ERROR: the CA expired on %s; remove %s and %s and run 'ssc init' to create a new one", m.caCert.NotAfter.Format("2 January 2006"), rootName, rootKeyName)
	}

	if m.country == "" && len(m.caCert.Subject.Country) > 0 {
		m.country = m.caCert.Subject.Country[0]
	}
	if m.state == "" && len(m.caCert.Subject.Province) > 0 {
		m.state = m.caCert.Subject.Province[0]
	}
	if m.org == "" && len(m.caCert.Subject.Organization) > 0 {
		m.org = m.caCert.Subject.Organization[0]
	}
	if m.commonName == "" {
		if m.caCert.Subject.CommonName != "" {
			m.commonName = strings.TrimSuffix(m.caCert.Subject.CommonName, " CA")
		} else {
			h, _ := os.Hostname()
			if h == "" {
				h = "unknown"
			}
			m.commonName = "ssc " + h
		}
	}

	if !pathExists(rootKeyName) {
		log.Fatalf("ERROR: %s is missing", rootKeyName)
	}

	keyPEMBlock, err := os.ReadFile(rootKeyName)
	fatalIfErr(err, "failed to read the CA key")
	keyDERBlock, _ := pem.Decode(keyPEMBlock)
	if keyDERBlock == nil || (!strings.Contains(keyDERBlock.Type, "PRIVATE KEY")) {
		log.Fatalln("ERROR: failed to read the CA key: unexpected content")
	}

	if keyDERBlock.Type == "ENCRYPTED PRIVATE KEY" {
		if m.caPassphrase == "" && isTerminal() {
			m.caPassphrase = promptPassphrase("CA Passphrase: ")
		}
		caKeyInterface, err := pkcs8.ParsePKCS8PrivateKey(keyDERBlock.Bytes, []byte(m.caPassphrase))
		fatalIfErr(err, "failed to decrypt CA key (incorrect passphrase?)")
		m.caKey = caKeyInterface
	} else {
		m.caKey, err = x509.ParsePKCS8PrivateKey(keyDERBlock.Bytes)
		if err != nil {
			m.caKey, err = x509.ParsePKCS1PrivateKey(keyDERBlock.Bytes)
		}
		fatalIfErr(err, "failed to parse the CA key")
	}
}

func (m *mkcert) newCA() {
	priv, err := rsa.GenerateKey(rand.Reader, 3072)
	fatalIfErr(err, "failed to generate the CA key")
	pub := priv.Public()

	spkiASN1, err := x509.MarshalPKIXPublicKey(pub)
	fatalIfErr(err, "failed to encode public key")

	var spki struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	_, err = asn1.Unmarshal(spkiASN1, &spki)
	fatalIfErr(err, "failed to decode public key")

	skid := sha1.Sum(spki.SubjectPublicKey.Bytes)

	tpl := &x509.Certificate{
		SerialNumber: randomSerialNumber(),
		Subject:      m.subject(m.commonName + " CA"),
		SubjectKeyId: skid[:],

		NotAfter:  time.Now().AddDate(0, 0, m.days),
		NotBefore: time.Now(),

		KeyUsage: x509.KeyUsageCertSign,

		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}

	cert, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	fatalIfErr(err, "failed to generate CA certificate")

	var privDER []byte
	var pemBlock *pem.Block
	if m.caPassphrase != "" {
		privDER, err = pkcs8.MarshalPrivateKey(priv, []byte(m.caPassphrase), caKeyOpts)
		fatalIfErr(err, "failed to encrypt CA key")
		pemBlock = &pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: privDER}
	} else {
		privDER, err = x509.MarshalPKCS8PrivateKey(priv)
		fatalIfErr(err, "failed to encode CA key")
		pemBlock = &pem.Block{Type: "PRIVATE KEY", Bytes: privDER}
	}

	err = os.WriteFile(rootKeyName, pem.EncodeToMemory(pemBlock), 0400)
	fatalIfErr(err, "failed to save CA key")

	m.caCert, err = x509.ParseCertificate(cert)
	fatalIfErr(err, "failed to parse generated CA cert")
	m.caKey = priv

	err = os.WriteFile(rootName, pem.EncodeToMemory(
		&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0644)
	fatalIfErr(err, "failed to save CA certificate")

	log.Printf("Created a new local CA 💥\n")
}

// subject leaves out empty attributes: RFC 5280 forbids zero-length DirectoryStrings.
func (m *mkcert) subject(commonName string) pkix.Name {
	name := pkix.Name{CommonName: commonName}
	if m.country != "" {
		name.Country = []string{m.country}
	}
	if m.state != "" {
		name.Province = []string{m.state}
	}
	if m.org != "" {
		name.Organization = []string{m.org}
	}
	return name
}

func randomSerialNumber() *big.Int {
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	fatalIfErr(err, "failed to generate serial number")
	return serialNumber
}
