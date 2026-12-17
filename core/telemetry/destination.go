package telemetry

import (
	"fmt"
	"net/netip"
	"strings"
)

var (
	metadataAddrs = []netip.Addr{
		netip.MustParseAddr("169.254.169.254"),
		netip.MustParseAddr("fd00:ec2::254"),
	}
	privatePrefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("fc00::/7"),
	}
)

// DestinationClassifier assigns a coarse class to a destination address.
// ClusterCIDRs should hold the Pod and Service CIDRs of the cluster.
type DestinationClassifier struct {
	ClusterCIDRs []netip.Prefix
}

// ParseCIDRList parses a comma-separated list such as
// "10.42.0.0/16,10.43.0.0/16". Empty input yields no prefixes.
func ParseCIDRList(value string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix

	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		prefix, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("parse CIDR %q: %w", part, err)
		}

		prefixes = append(prefixes, prefix.Masked())
	}

	return prefixes, nil
}

func (d DestinationClassifier) Classify(ip string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return DestUnknown
	}
	addr = addr.Unmap()

	if addr.IsLoopback() {
		return DestLoopback
	}

	for _, metadata := range metadataAddrs {
		if addr == metadata {
			return DestMetadata
		}
	}

	if addr.IsLinkLocalUnicast() {
		return DestLinkLocal
	}

	for _, prefix := range d.ClusterCIDRs {
		if prefix.Contains(addr) {
			return DestCluster
		}
	}

	for _, prefix := range privatePrefixes {
		if prefix.Contains(addr) {
			return DestPrivate
		}
	}

	if addr.IsGlobalUnicast() {
		return DestWorld
	}

	return DestUnknown
}
