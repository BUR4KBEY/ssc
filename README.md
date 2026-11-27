# ssc — Simple Self-signed Certificates

`ssc` (Self-Signed Certificate) is a zero-configuration tool for generating production-grade self-signed certificates quickly and flexibly. It is a specialized fork of [mkcert](https://github.com/FiloSottile/mkcert) designed for Homelab and development environments that require more flexibility in certificate metadata without sacrificing cryptographic correctness.

## Philosophy

The core mission of `ssc` is to provide **RFC 5280 compliant certificates** that just work.

Many developers use OpenSSL-based bash scripts to generate certificates, which often lead to subtle compliance issues (wrong criticality flags, missing extensions, or encoding quirks). Go's strict `crypto/x509` validator frequently rejects these certificates with the unhelpful error `"certificate is not standards compliant"`.

`ssc` inherits `mkcert`'s approach of using Go's own `crypto/x509` package to generate certificates, guaranteeing compatibility with Go-based TLS clients, `curl`, and standard browsers, while adding a user-friendly CLI for metadata customization.

## Key Features

- **Custom Metadata:** Set your own Organization (`O`), Common Name (`CN`), Country (`C`), and State (`ST`) for both the CA and leaf certificates.
- **SAN Management via `sans.txt`:** Define hostnames, IPs, emails and URIs in a simple text file. `ssc` automatically classifies them into DNS, IP, email and URI SANs.
- **`regen` Subcommand:** Re-generate your leaf certificate (e.g., to add a new IP) without changing your CA. Your clients stay trusting the same root.
- **Zero Global State:** Unlike `mkcert`, `ssc` does not use a global `CAROOT`. Everything is read from and written to the **current working directory**.
- **AES-256 Encryption:** Protect your CA private key with a passphrase (PBKDF2-HMAC-SHA256, 600,000 rounds).
- **Long-lived Defaults:** CA Certificates are valid for 10 years (3650 days) by default.
- **Supply Chain Security:** Official releases include **GitHub Artifact Attestations**, allowing you to cryptographically verify that the binary was built on GitHub Actions from this source.

## Installation

### From Source

Requires Go 1.27+ and [just](https://github.com/casey/just).

```bash
git clone https://github.com/bur4kbey/ssc
cd ssc
just build
mv build/ssc /usr/local/bin/
```

### Pre-built Binaries

Download the latest binary from the [Releases](https://github.com/bur4kbey/ssc/releases) page. You can verify the authenticity of the binary using the GitHub CLI:

```bash
gh attestation verify ssc-vX.X.X-linux-amd64 --owner bur4kbey
```

## Usage

### 1. Initialize CA and Leaf Cert

Run `init` to start an interactive prompt for your certificate metadata.

```bash
ssc init
```

This will create:

- `rootCA.pem` & `rootCA-key.pem`: Your new Certificate Authority.
- `cert.pem` & `cert-key.pem`: Your leaf certificate.
- `sans.txt`: A template file for your Subject Alternative Names.

`init` refuses to run when `rootCA.pem` or `rootCA-key.pem` already exists, so an existing CA is never replaced by accident. Use `regen` to reuse it, or remove both files to start over.

Leaf certificates are valid for 2 years and 3 months (below the 825-day limit of macOS/iOS), capped at the CA's expiry. `--days` must be positive.

To create an encrypted CA key without the prompt, set `SSC_CA_PASSPHRASE` instead of passing `--ca-passphrase`: a flag is visible to other local users in the process list and ends up in your shell history. `regen` reads the same variable.

### 2. Managing SANs

Edit `sans.txt` to include your domains and IPs, one per line. Lines starting with `#` are comments. Each entry must be a hostname (an optional leading `*.` wildcard is allowed), an IP address, an email address or a URI; `ssc` stops with an error on anything else, such as spaces or a trailing comment.

```text
# Domains
localhost
my-server.local
*.home.arpa

# IPs
127.0.0.1
192.168.1.100
```

### 3. Regenerating Certificates

If you need to add a new domain or IP, update `sans.txt` and run:

```bash
ssc regen
```

_Note: This reuses your existing CA to sign a new leaf certificate. It stops with an error if the CA has expired._

### 4. Cleanup

To remove all generated files in the current directory:

```bash
ssc cleanup
```

## Comparison with mkcert

| Feature                 | mkcert                 | ssc                          |
| :---------------------- | :--------------------- | :--------------------------- |
| **CA Storage**          | Global (`$CAROOT`)     | Local (Current Directory)    |
| **Trust Store Install** | Automatic (`-install`) | Manual (User responsibility) |
| **Custom Subject**      | No (Hardcoded)         | Yes (Interactive/Flags)      |
| **SAN Source**          | CLI Arguments          | `sans.txt` file              |
| **CA Encryption**       | No                     | Optional (AES-256)           |
| **Lifecycle**           | Single-shot            | `init` -> `regen` workflow   |

## Security

- **Private Keys:** `rootCA-key.pem` is the most sensitive file. If you provided a passphrase during `init`, it is encrypted with AES-256. Do not share it.
- **No Automatic Trust:** `ssc` does **not** modify your system trust store. You must manually add `rootCA.pem` to your OS or browser's trusted authorities.

## Acknowledgments

`ssc` is built upon the excellent work of [Filippo Valsorda](https://github.com/FiloSottile) and the `mkcert` contributors.
