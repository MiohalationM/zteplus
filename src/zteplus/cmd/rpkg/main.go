// Command rpkg packs, inspects, verifies, lints, signs, scaffolds, and previews Router Package (.rpkg) v1 archives.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"zteplus/internal/rpkg"
)

const keyPrefix = "rpkg-v1-seed "

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "rpkg: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: rpkg keygen|pack|verify|lint|init|dev [flags]")
	}
	switch args[0] {
	case "keygen":
		return cmdKeygen(args[1:], stdout)
	case "pack":
		return cmdPack(args[1:], stdout)
	case "verify":
		return cmdVerify(args[1:], stdout)
	case "lint":
		return cmdLint(args[1:], stdout)
	case "init":
		return cmdInit(args[1:], stdout)
	case "dev":
		return cmdDev(args[1:], stdout)
	default:
		return fmt.Errorf("unknown subcommand %q (expected keygen, pack, verify, lint, init, or dev)", args[0])
	}
}

func cmdKeygen(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	keyPath := fs.String("key", "", "output private seed file (0600)")
	pubPath := fs.String("pub", "", "output public key file (0644)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *pubPath == "" {
		return errors.New("keygen requires -key and -pub")
	}
	pub, priv, err := rpkg.GenerateKeypair()
	if err != nil {
		return err
	}
	if err := os.WriteFile(*keyPath, []byte(keyPrefix+hex.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(*pubPath, []byte(rpkg.FormatPublicKey(pub)), 0o644); err != nil {
		return err
	}
	return writeJSON(stdout, map[string]string{
		"publisher":  rpkg.Digest(pub),
		"public_key": strings.TrimSpace(rpkg.FormatPublicKey(pub)),
	})
}

type multiFlag map[string]string

func (m multiFlag) String() string { return "" }
func (m multiFlag) Set(v string) error {
	k, p, ok := strings.Cut(v, "=")
	if !ok || strings.TrimSpace(k) == "" || strings.TrimSpace(p) == "" {
		return fmt.Errorf("invalid -asset %q (want archive/path=local/path)", v)
	}
	m[strings.TrimSpace(k)] = strings.TrimSpace(p)
	return nil
}

func cmdPack(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	dir := fs.String("dir", "", "plugin source directory containing manifest.json")
	manifestPath := fs.String("manifest", "", "explicit manifest.json path (when not using -dir)")
	mainPath := fs.String("main", "", "optional override for manifest.entry binary")
	target := fs.String("target", "", "optional arch override (arm64 | armv5 | any)")
	format := fs.String("format", "tar.gz", "archive format: tar.gz (default) or tar")
	xzEntry := fs.Bool("xz-entry", false, "xz-compress entry binary inside tar (Lite-friendly)")
	keyPath := fs.String("key", "", "optional Ed25519 signing seed file")
	outPath := fs.String("out", "", "output .rpkg file path")
	assets := multiFlag{}
	fs.Var(assets, "asset", "extra archive file mapping: archive/path=local/path (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *outPath == "" {
		return errors.New("pack requires -out")
	}
	if *dir == "" && *manifestPath == "" {
		return errors.New("pack requires -dir or -manifest")
	}
	opts, err := buildPackOptions(*dir, *manifestPath, *mainPath, *target, *format, *xzEntry, *keyPath, assets)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	rep, err := rpkg.Pack(context.Background(), *dir, &buf, opts)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, buf.Bytes(), 0o644); err != nil {
		return err
	}
	return writeJSON(stdout, rep)
}

func cmdLint(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("lint", flag.ContinueOnError)
	dir := fs.String("dir", "", "plugin source directory")
	manifestPath := fs.String("manifest", "", "explicit manifest.json path")
	mainPath := fs.String("main", "", "optional entry binary")
	target := fs.String("target", "", "optional arch override")
	format := fs.String("format", "tar.gz", "archive format")
	xzEntry := fs.Bool("xz-entry", false, "xz-compress entry binary")
	assets := multiFlag{}
	fs.Var(assets, "asset", "extra archive file mapping")
	if err := fs.Parse(args); err != nil {
		return err
	}
	opts, err := buildPackOptions(*dir, *manifestPath, *mainPath, *target, *format, *xzEntry, "", assets)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	rep, err := rpkg.Pack(context.Background(), *dir, &buf, opts)
	if err != nil {
		return err
	}
	return writeJSON(stdout, map[string]any{
		"valid":          true,
		"id":             rep.Manifest.ID,
		"arch":           rep.Manifest.Arch,
		"package_bytes":  rep.PackageBytes,
		"expanded_bytes": rep.ExpandedBytes,
		"report":         rep,
	})
}

func cmdVerify(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	inPath := fs.String("in", "", "input .rpkg file")
	pubPath := fs.String("pub", "", "optional Ed25519 public key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inPath == "" {
		return errors.New("verify requires -in")
	}
	var pub ed25519.PublicKey
	if *pubPath != "" {
		raw, err := os.ReadFile(*pubPath)
		if err != nil {
			return err
		}
		pub, err = rpkg.ParsePublicKey(string(raw))
		if err != nil {
			return err
		}
	}
	f, err := os.Open(*inPath)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	rep, err := rpkg.Inspect(context.Background(), f, fi.Size(), pub)
	if err != nil {
		return err
	}
	if len(pub) > 0 && rep.SignatureStatus != rpkg.SigVerified {
		return fmt.Errorf("signature not verified (status=%s)", rep.SignatureStatus)
	}
	return writeJSON(stdout, rep)
}

func buildPackOptions(dir, manifestPath, mainPath, target, format string, xzEntry bool, keyPath string, assets multiFlag) (rpkg.PackOptions, error) {
	extra := map[string]string{}
	for k, v := range assets {
		extra[k] = v
	}
	if manifestPath != "" {
		extra["manifest.json"] = manifestPath
	}
	if mainPath != "" {
		mPath := manifestPath
		if mPath == "" && dir != "" {
			mPath = filepath.Join(dir, "manifest.json")
		}
		entry := "bin/main"
		if b, err := os.ReadFile(mPath); err == nil {
			if m, err := rpkg.ParseManifest(b); err == nil && m.Entry != "" {
				entry = m.Entry
			}
		}
		extra[entry] = mainPath
	}
	var priv ed25519.PrivateKey
	var keyFile os.FileInfo
	if keyPath != "" {
		var err error
		keyFile, err = os.Stat(keyPath)
		if err != nil {
			return rpkg.PackOptions{}, err
		}
		raw, err := os.ReadFile(keyPath)
		if err != nil {
			return rpkg.PackOptions{}, err
		}
		priv, err = parsePrivateSeed(string(raw))
		if err != nil {
			return rpkg.PackOptions{}, err
		}
	}
	return rpkg.PackOptions{
		Format:         format,
		XZEntry:        xzEntry,
		PrivateKey:     priv,
		SigningKeyFile: keyFile,
		ArchOverride:   target,
		ExtraFiles:     extra,
	}, nil
}

func parsePrivateSeed(raw string) (ed25519.PrivateKey, error) {
	s := strings.TrimSpace(raw)
	if rest, ok := strings.CutPrefix(s, keyPrefix); ok {
		s = strings.TrimSpace(rest)
	}
	seed, err := hex.DecodeString(s)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid Ed25519 private seed file")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
