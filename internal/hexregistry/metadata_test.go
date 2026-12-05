package hexregistry

import "testing"

func TestDependencyMetadataDistinguishesErlangTypes(t *testing.T) {
	for _, tc := range []struct {
		name, fields string
		wantValid    bool
	}{
		{"atoms", `{<<"optional">>,true},{<<"repository">>,nil}`, true},
		{"binary repository", `{<<"optional">>,false},{<<"repository">>,<<"private">>}`, true},
		{"charlist optional", `{<<"optional">>,"true"}`, false},
		{"charlist repository", `{<<"repository">>,"nil"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseMetadata(`{<<"name">>,<<"parent">>}.{<<"version">>,<<"1.0.0">>}.
				{<<"requirements">>,[[{<<"name">>,<<"child">>},{<<"requirement">>,<<"~> 1.0">>},` + tc.fields + `]]}.`)
			if (err == nil) != tc.wantValid {
				t.Fatalf("parseMetadata returned %v; want valid=%v", err, tc.wantValid)
			}
		})
	}
}
