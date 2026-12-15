package sandbox

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

// rules compiles operator input into a single nftables transaction. Only
// validated numeric addresses and ports are interpolated into the program.
func rules(input io.Reader) (string, error) {
	var program strings.Builder
	program.WriteString(`create table inet registry_egress
add chain inet registry_egress output { type filter hook output priority filter; policy drop; }
add rule inet registry_egress output ct direction reply ct state established meta l4proto tcp accept
add rule inet registry_egress output ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
`)
	if input == nil {
		return program.String(), nil
	}

	scanner := bufio.NewScanner(input)
	for line := 1; scanner.Scan(); line++ {
		entry, _, _ := strings.Cut(scanner.Text(), "#")
		fields := strings.Fields(entry)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 || (fields[0] != "tcp" && fields[0] != "udp") {
			return "", fmt.Errorf("egress allowlist line %d: expected tcp or udp followed by IP:port", line)
		}
		endpoint, err := netip.ParseAddrPort(fields[1])
		address := endpoint.Addr().Unmap()
		if err != nil || endpoint.Port() == 0 || endpoint.Addr().Zone() != "" ||
			address.IsUnspecified() || address.IsMulticast() || address == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return "", fmt.Errorf("egress allowlist line %d: expected a numeric unicast IP and nonzero port", line)
		}
		family := "ip"
		if address.Is6() {
			family = "ip6"
		}
		fmt.Fprintf(&program, "add rule inet registry_egress output %s daddr %s %s dport %d accept\n",
			family, address, fields[0], endpoint.Port())
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("read egress allowlist: %w", err)
	}
	return program.String(), nil
}
