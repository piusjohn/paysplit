package main

import "testing"

func TestMigrationsEnabled(t *testing.T) {
	cases := []struct {
		name      string
		skip      string
		vercelEnv string
		want      bool
	}{
		{name: "unset runs migrations", want: true},
		{name: "local development runs migrations", vercelEnv: "development", want: true},
		{name: "vercel production runs migrations", vercelEnv: "production", want: true},
		{name: "vercel preview is skipped", vercelEnv: "preview", want: false},
		{name: "explicit skip wins in preview", skip: "1", vercelEnv: "preview", want: false},
		{name: "explicit run overrides preview", skip: "0", vercelEnv: "preview", want: true},
		{name: "explicit skip wins elsewhere", skip: "true", vercelEnv: "production", want: false},
		{name: "unrecognised value falls back to default", skip: "maybe", vercelEnv: "preview", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SKIP_MIGRATIONS", tc.skip)
			t.Setenv("VERCEL_ENV", tc.vercelEnv)
			if got := migrationsEnabled(); got != tc.want {
				t.Fatalf("migrationsEnabled() = %t, want %t", got, tc.want)
			}
		})
	}
}
