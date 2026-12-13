package main

import "testing"

func TestCleartextRequiresNumericLoopback(t *testing.T) {
	for _, tt := range []struct {
		addr, cert, key string
		accept          bool
	}{
		{"127.0.0.1:8080", "", "", true},
		{"[::1]:8080", "", "", true},
		{"0.0.0.0:8080", "", "", false},
		{"service.example:8080", "", "", false},
		{":8443", "server.crt", "server.key", true},
		{":8443", "server.crt", "", false},
	} {
		if got := validateListener(tt.addr, tt.cert, tt.key) == nil; got != tt.accept {
			t.Errorf("listener %s accepted = %v", tt.addr, got)
		}
	}
}
