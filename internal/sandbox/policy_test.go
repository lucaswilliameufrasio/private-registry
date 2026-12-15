package sandbox

import (
	"strings"
	"testing"
)

func TestRules(t *testing.T) {
	empty, err := rules(nil)
	if err != nil || !strings.Contains(empty, "hook output priority filter; policy drop") ||
		!strings.Contains(empty, "ct direction reply ct state established meta l4proto tcp accept") ||
		strings.Contains(empty, "dport") {
		t.Fatalf("empty policy: %q, %v", empty, err)
	}
	program, err := rules(strings.NewReader("# fixture\n tcp 127.0.0.1:5432 # database\nudp [fd00::53]:53\ntcp [::ffff:192.0.2.1]:443\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ip daddr 127.0.0.1 tcp dport 5432 accept",
		"ip6 daddr fd00::53 udp dport 53 accept",
		"ip daddr 192.0.2.1 tcp dport 443 accept",
	} {
		if !strings.Contains(program, want) {
			t.Errorf("policy missing %q:\n%s", want, program)
		}
	}
	for _, bad := range []string{
		"tcp localhost:5432", "tcp 127.0.0.1:0", "udp 0.0.0.0:53",
		"tcp [fe80::1%tap0]:443", "udp [::ffff:224.0.0.1]:53",
		"udp 255.255.255.255:53", "icmp 127.0.0.1:53",
		"tcp 127.0.0.1:443; accept", "tcp 127.0.0.0/8:5432",
	} {
		if program, err := rules(strings.NewReader("tcp 127.0.0.1:443\n" + bad)); err == nil || program != "" {
			t.Errorf("accepted invalid allowlist line %q", bad)
		}
	}
}
