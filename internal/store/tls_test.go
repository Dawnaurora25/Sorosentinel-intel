package store_test

import (
	"testing"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/store"
)

func TestValidateDatabaseURLHostAndQueryVariants(t *testing.T) {
	cases := []struct {
		name    string
		url     string
		wantErr bool
	}{
		// Loopback and compose hosts match the documented local policy.
		{"localhost disable", "postgres://user:pass@localhost:5432/intel?sslmode=disable", false},
		{"localhost uppercase disable", "postgres://user:pass@LOCALHOST:5432/intel?sslmode=disable", false},
		{"127.0.0.1 disable", "postgres://user:pass@127.0.0.1:5432/intel?sslmode=disable", false},
		{"127.0.0.1 omitted sslmode", "postgres://user:pass@127.0.0.1:5432/intel", false},
		{"IPv6 loopback disable", "postgres://user:pass@[::1]:5432/intel?sslmode=disable", false},

		// Remote IPv4 hosts.
		{"remote IPv4 disable", "postgres://user:pass@10.0.0.5:5432/intel?sslmode=disable", true},
		{"remote IPv4 require", "postgres://user:pass@10.0.0.5:5432/intel?sslmode=require", true},
		{"remote IPv4 verify-ca", "postgres://user:pass@10.0.0.5:5432/intel?sslmode=verify-ca", false},
		{"remote IPv4 verify-full", "postgres://user:pass@10.0.0.5:5432/intel?sslmode=verify-full", false},
		{"remote IPv4 DSN disable", "host=192.0.2.10 user=intel dbname=intel sslmode=disable", true},
		{"remote IPv4 DSN verify-full", "host=192.0.2.10 user=intel dbname=intel sslmode=verify-full", false},

		// Remote IPv6 hosts.
		{"remote IPv6 disable", "postgres://user:pass@[2001:db8::1]:5432/intel?sslmode=disable", true},
		{"remote IPv6 require", "postgres://user:pass@[2001:db8::1]:5432/intel?sslmode=require", true},
		{"remote IPv6 verify-full", "postgres://user:pass@[2001:db8::1]:5432/intel?sslmode=verify-full", false},

		// Remote hostnames, including casing and the postgresql:// scheme.
		{"remote hostname disable", "postgres://user:pass@sql.example.com:5432/intel?sslmode=disable", true},
		{"remote hostname uppercase disable", "postgres://user:pass@SQL.EXAMPLE.COM:5432/intel?sslmode=disable", true},
		{"remote hostname require", "postgres://user:pass@sql.example.com:5432/intel?sslmode=require", true},
		{"remote hostname verify-full", "postgres://user:pass@sql.example.com:5432/intel?sslmode=verify-full", false},
		{"remote hostname postgresql scheme disable", "postgresql://user:pass@sql.example.com:5432/intel?sslmode=disable", true},

		// URL-encoded query parameters are decoded before policy checks.
		{"encoded remote disable", "postgres://user:pass@sql.example.com:5432/intel?sslmode=%64isable", true},
		{"encoded remote require", "postgres://user:pass@10.0.0.5:5432/intel?sslmode=%72equire", true},
		{"encoded remote verify-full", "postgres://user:pass@sql.example.com:5432/intel?sslmode=verify%2Dfull", false},
		{"encoded local disable", "postgres://user:pass@localhost:5432/intel?sslmode=%64isable", false},
		{"encoded remote host param disable", "postgres://intel:pass@/intel?host=10.0.0.5&sslmode=%64isable", true},
		{"encoded Cloud SQL socket disable", "postgres://intel:pass@/intel?host=%2Fcloudsql%2Fproj%3Aeurope-west1%3Aintel&sslmode=disable", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := store.ValidateDatabaseURL(tc.url)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateDatabaseURL(%q) err = %v, wantErr = %v", tc.url, err, tc.wantErr)
			}
		})
	}
}

func TestValidateDatabaseURL(t *testing.T) {
	cases := []struct {
		name    string
		url     string
		wantErr bool
	}{
		// Permitted local/compose connections
		{"localhost with disable", "postgres://user:pass@localhost:5432/intel?sslmode=disable", false},
		{"127.0.0.1 with disable", "postgres://user:pass@127.0.0.1:5432/intel?sslmode=disable", false},
		{"::1 with disable", "postgres://user:pass@[::1]:5432/intel?sslmode=disable", false},
		{"postgres compose host with disable", "postgres://user:pass@postgres:5432/intel?sslmode=disable", false},
		{"db compose host with disable", "postgres://user:pass@db:5432/intel?sslmode=disable", false},
		{"localhost DSN", "host=localhost user=intel dbname=intel sslmode=disable", false},

		// Remote hosts with insecure sslmode rejected
		{"remote host with sslmode=disable", "postgres://user:pass@10.0.0.5:5432/intel?sslmode=disable", true},
		{"remote host with sslmode=allow", "postgres://user:pass@sql.example.com:5432/intel?sslmode=allow", true},
		{"remote host with sslmode=prefer", "postgres://user:pass@sql.example.com:5432/intel?sslmode=prefer", true},
		{"remote host with omitted sslmode", "postgres://user:pass@sql.example.com:5432/intel", true},
		{"remote DSN with sslmode=disable", "host=10.0.0.5 sslmode=disable", true},
		{"remote DSN with sslmode=prefer", "host=sql.example.com sslmode=prefer", true},
		{"remote DSN without sslmode", "host=sql.example.com user=intel", true},

		// Remote hosts with TLS enforcement accepted
		{"remote host with sslmode=require (no certificate check)", "postgres://user:pass@10.0.0.5:5432/intel?sslmode=require", true},
		{"remote DSN with sslmode=require", "host=sql.example.com sslmode=require", true},
		{"Cloud SQL Unix socket in the URL", "postgres://intel:pass@/intel?host=/cloudsql/proj:europe-west1:intel", false},
		{"Unix socket DSN", "host=/var/run/postgresql user=intel dbname=intel", false},
		{"remote host with sslmode=verify-ca", "postgres://user:pass@sql.example.com:5432/intel?sslmode=verify-ca", false},
		{"remote host with sslmode=verify-full", "postgres://user:pass@sql.example.com:5432/intel?sslmode=verify-full", false},
		{"remote DSN with verify-full", "host=sql.example.com sslmode=verify-full", false},

		// Invalid inputs
		{"empty string", "", true},
		{"malformed url", "not-a-valid-url-or-dsn :///", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := store.ValidateDatabaseURL(tc.url)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateDatabaseURL(%q) err = %v, wantErr = %v", tc.name, err, tc.wantErr)
			}
		})
	}
}
