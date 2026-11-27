package main

import (
	"bufio"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var Version string

const rootName = "rootCA.pem"
const rootKeyName = "rootCA-key.pem"
const certName = "cert.pem"
const certKeyName = "cert-key.pem"
const sansFile = "sans.txt"

type mkcert struct {
	country      string
	state        string
	org          string
	commonName   string
	days         int
	caPassphrase string

	caCert *x509.Certificate
	caKey  crypto.PrivateKey
}

var m mkcert
var cleanupYes bool

var rootCmd = &cobra.Command{
	Use:   "ssc",
	Short: "SSC (Self-Signed Certificate) is a zero-configuration tool for generating production-grade self-signed certificates quickly and flexibly.",
}

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Generate CA and certificate",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		if pathExists(rootName) || pathExists(rootKeyName) {
			log.Fatalf("ERROR: %s or %s already exists; run 'ssc regen' to reuse the CA, or remove both files to create a new one", rootName, rootKeyName)
		}

		if isTerminal() {
			if !cmd.Flags().Changed("country") {
				m.country = promptString("Country Name", m.country)
			}
			if !cmd.Flags().Changed("state") {
				m.state = promptString("State", m.state)
			}
			if !cmd.Flags().Changed("org") {
				m.org = promptString("Organization", m.org)
			}
			if !cmd.Flags().Changed("common-name") {
				h, _ := os.Hostname()
				if h == "" {
					h = "unknown"
				}
				defCN := "ssc " + h
				m.commonName = promptString("Common Name (domain)", defCN)
			}
			if !cmd.Flags().Changed("days") {
				m.days = promptInt("CA expires in days", m.days)
			}
		}

		if m.days <= 0 {
			log.Fatalf("ERROR: the CA validity must be a positive number of days, got %d", m.days)
		}

		setupCommonName()

		if !pathExists(sansFile) {
			defaultSans := "# Domains\nlocalhost\n\n# IPs\n127.0.0.1\n"
			err := os.WriteFile(sansFile, []byte(defaultSans), 0644)
			if err != nil {
				log.Fatalf("ERROR: failed to create default %s: %v", sansFile, err)
			}
			fmt.Printf("Created default %s.\n", sansFile)
			fmt.Println("You can change the SANs in this file later and run 'ssc regen' to update your certificate.")
		}

		m.Init()
	},
}

var regenCmd = &cobra.Command{
	Use:   "regen",
	Short: "Regenerate certificate using existing CA",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		if !cmd.Flags().Changed("country") {
			m.country = ""
		}
		if !cmd.Flags().Changed("state") {
			m.state = ""
		}
		if !cmd.Flags().Changed("org") {
			m.org = ""
		}
		if !cmd.Flags().Changed("common-name") {
			m.commonName = ""
		}
		m.Regen()
	},
}

var cleanupCmd = &cobra.Command{
	Use:   "cleanup",
	Short: "Remove all generated certificates and keys",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		if !cleanupYes {
			fmt.Print("Are you sure you want to delete all generated files? [y/N]: ")
			reader := bufio.NewReader(os.Stdin)
			response, err := reader.ReadString('\n')
			if err != nil {
				log.Fatalf("ERROR: failed to read input: %v", err)
			}
			response = strings.TrimSpace(strings.ToLower(response))
			if response != "y" && response != "yes" {
				fmt.Println("Cleanup cancelled.")
				return
			}
		}

		failed := false
		for _, f := range []string{rootName, rootKeyName, certName, certKeyName, sansFile} {
			err := os.Remove(f)
			switch {
			case errors.Is(err, fs.ErrNotExist):
			case err != nil:
				log.Printf("ERROR: failed to remove %s: %v", f, err)
				failed = true
			default:
				fmt.Printf("Removed %s\n", f)
			}
		}
		if failed {
			os.Exit(1)
		}
		fmt.Println("Cleanup complete.")
	},
}

func setupCommonName() {
	if m.commonName == "" {
		h, _ := os.Hostname()
		if h == "" {
			h = "unknown"
		}
		m.commonName = "ssc " + h
	}
}

func main() {
	log.SetFlags(0)

	rootCmd.PersistentFlags().StringVar(&m.country, "country", "TR", "Country name for subjects")
	rootCmd.PersistentFlags().StringVar(&m.state, "state", "Istanbul", "State or province for subjects")
	rootCmd.PersistentFlags().StringVar(&m.org, "org", "Homelab", "Organization for subjects")
	rootCmd.PersistentFlags().StringVar(&m.commonName, "common-name", "", "Common name base (defaults to ssc <hostname>)")
	rootCmd.PersistentFlags().IntVar(&m.days, "days", 3650, "Validity in days for the CA")
	rootCmd.PersistentFlags().StringVar(&m.caPassphrase, "ca-passphrase", "", "Passphrase for CA private key (visible to other local users; prefer $SSC_CA_PASSPHRASE)")
	// Assigned after the flag is defined so --ca-passphrase still wins, and the secret never shows up as the flag default in --help.
	m.caPassphrase = os.Getenv("SSC_CA_PASSPHRASE")

	cleanupCmd.Flags().BoolVarP(&cleanupYes, "yes", "y", false, "Skip confirmation prompt")

	rootCmd.AddCommand(initCmd)
	rootCmd.AddCommand(regenCmd)
	rootCmd.AddCommand(cleanupCmd)

	if Version == "" {
		Version = "dev"
	}
	rootCmd.Version = Version
	rootCmd.Long = fmt.Sprintf("SSC (Self-Signed Certificate) - Version %s\nA zero-configuration tool for generating production-grade self-signed certificates quickly and flexibly.", Version)

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func (m *mkcert) Init() {
	hosts := m.readSANs()

	if m.caPassphrase == "" && isTerminal() {
		m.caPassphrase = promptPassphraseTwice("CA Passphrase (leave empty for no passphrase): ")
	}

	m.newCA()
	m.makeCert(hosts)
}

func (m *mkcert) Regen() {
	hosts := m.readSANs()
	m.loadCA()
	m.makeCert(hosts)
}

func (m *mkcert) readSANs() []string {
	data, err := os.ReadFile(sansFile)
	if err != nil {
		log.Fatalf("ERROR: missing or unreadable %s: %v", sansFile, err)
	}

	var hosts []string
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := checkSAN(line); err != nil {
			log.Fatalf("ERROR: %s: %v", sansFile, err)
		}
		hosts = append(hosts, line)
	}

	if len(hosts) == 0 {
		log.Fatalf("ERROR: %s contains no valid entries", sansFile)
	}

	return hosts
}

func promptString(prompt, defaultValue string) string {
	fmt.Printf("%s [%s]: ", prompt, defaultValue)
	reader := bufio.NewReader(os.Stdin)
	response, _ := reader.ReadString('\n')
	response = strings.TrimSpace(response)
	if response == "" {
		return defaultValue
	}
	return response
}

func promptInt(prompt string, defaultValue int) int {
	fmt.Printf("%s [%d]: ", prompt, defaultValue)
	reader := bufio.NewReader(os.Stdin)
	response, _ := reader.ReadString('\n')
	response = strings.TrimSpace(response)
	if response == "" {
		return defaultValue
	}
	val, err := strconv.Atoi(response)
	if err != nil {
		fmt.Println("Invalid input, using default.")
		return defaultValue
	}
	return val
}

func promptPassphraseTwice(prompt string) string {
	for {
		fmt.Print(prompt)
		pass1, err := term.ReadPassword(int(syscall.Stdin))
		fmt.Println()
		if err != nil {
			log.Fatalf("ERROR: failed to read passphrase: %v", err)
		}

		if len(pass1) == 0 {
			return ""
		}

		fmt.Print("Confirm " + prompt)
		pass2, err := term.ReadPassword(int(syscall.Stdin))
		fmt.Println()
		if err != nil {
			log.Fatalf("ERROR: failed to read passphrase: %v", err)
		}

		if string(pass1) == string(pass2) {
			return string(pass1)
		}
		fmt.Println("Passphrases do not match, please try again.")
	}
}

func promptPassphrase(prompt string) string {
	fmt.Print(prompt)
	bytePassword, err := term.ReadPassword(int(syscall.Stdin))
	fmt.Println()
	if err != nil {
		log.Fatalf("ERROR: failed to read passphrase: %v", err)
	}
	return string(bytePassword)
}

func isTerminal() bool {
	return term.IsTerminal(int(syscall.Stdin))
}

func fatalIfErr(err error, msg string) {
	if err != nil {
		log.Fatalf("ERROR: %s: %s", msg, err)
	}
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
