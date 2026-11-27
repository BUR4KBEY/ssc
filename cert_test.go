package main

import "testing"

func TestCheckSAN(t *testing.T) {
	for h, ok := range map[string]bool{
		"localhost":            true,
		"my-server.local":      true,
		"*.home.arpa":          true,
		"127.0.0.1":            true,
		"::1":                  true,
		"admin@example.com":    true,
		"spiffe://example/svc": true,
		"my server":            false,
		"localhost # web":      false,
		"*.*.example.com":      false,
		"example.com.":         false,
		"bücher.example":       false,
		"<script>":             false,
	} {
		if err := checkSAN(h); (err == nil) != ok {
			t.Errorf("checkSAN(%q) = %v, want ok=%v", h, err, ok)
		}
	}
}
