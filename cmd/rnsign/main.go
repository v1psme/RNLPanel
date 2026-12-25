// rnsign — подпись SHA256SUMS релиза ключом ed25519 (для CI).
//
//	RNL_SIGNING_KEY=<base64 seed> rnsign dist/SHA256SUMS   → dist/SHA256SUMS.sig
//	rnsign -verify <base64 pub> dist/SHA256SUMS             → проверка
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"strings"
)

func main() {
	pubB64 := flag.String("verify", "", "проверить подпись открытым ключом (base64)")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: rnsign [-verify PUB] FILE")
		os.Exit(2)
	}
	f := flag.Arg(0)
	data, err := os.ReadFile(f)
	if err != nil {
		fail(err)
	}
	if *pubB64 != "" {
		pub, err := base64.StdEncoding.DecodeString(*pubB64)
		sigB, err2 := os.ReadFile(f + ".sig")
		sig, err3 := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigB)))
		if err != nil || err2 != nil || err3 != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, data, sig) {
			fail(fmt.Errorf("signature check failed"))
		}
		fmt.Println("signature OK")
		return
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("RNL_SIGNING_KEY")))
	if err != nil || len(seed) != ed25519.SeedSize {
		fail(fmt.Errorf("RNL_SIGNING_KEY is missing or not a base64 ed25519 seed"))
	}
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), data)
	if err := os.WriteFile(f+".sig", []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0644); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "rnsign:", err)
	os.Exit(1)
}
