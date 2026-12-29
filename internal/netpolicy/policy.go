// Package netpolicy implements the deterministic egress checks shared by
// private Browser/Desktop roles. It does not perform DNS itself; callers must
// supply every resolved address for the dial attempt so rebinding cannot bypass
// the policy.
package netpolicy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"

	"golang.org/x/net/publicsuffix"
)

var (
	ErrDenied  = errors.New("network destination denied by policy")
	ErrInvalid = errors.New("invalid network policy")
	ErrDial    = errors.New("network destination could not be reached")
)

var hostPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]{0,253}[a-z0-9])?$`)

var blockedCIDRs = mustCIDRs([]string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24", "192.168.0.0/16",
	"192.175.48.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"::/96", "::/128", "::1/128", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
	"5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
})

type Policy struct {
	AllowedHosts      []string
	AllowedPorts      map[int]struct{}
	MaxAnswers        int
	AllowedServiceIPs map[string]netip.Addr
}

func New(allowedHosts []string, allowedPorts []int) (Policy, error) {
	return NewBounded(allowedHosts, allowedPorts, 32)
}

func NewBounded(allowedHosts []string, allowedPorts []int, maxAnswers int) (Policy, error) {
	if len(allowedHosts) == 0 || len(allowedHosts) > 256 || len(allowedPorts) == 0 || len(allowedPorts) > 64 {
		return Policy{}, ErrInvalid
	}
	if maxAnswers < 1 || maxAnswers > 32 {
		return Policy{}, ErrInvalid
	}
	hosts := make([]string, 0, len(allowedHosts))
	seenHosts := make(map[string]struct{}, len(allowedHosts))
	for _, value := range allowedHosts {
		host := strings.ToLower(strings.TrimSpace(value))
		if host != value || !hostPattern.MatchString(host) || strings.Contains(host, "..") || strings.HasPrefix(host, ".") || net.ParseIP(host) != nil {
			return Policy{}, fmt.Errorf("%w: host", ErrInvalid)
		}
		if _, exists := seenHosts[host]; exists {
			return Policy{}, ErrInvalid
		}
		seenHosts[host] = struct{}{}
		hosts = append(hosts, host)
	}
	ports := make(map[int]struct{}, len(allowedPorts))
	for _, port := range allowedPorts {
		if port < 1 || port > 65535 {
			return Policy{}, ErrInvalid
		}
		if _, duplicate := ports[port]; duplicate {
			return Policy{}, ErrInvalid
		}
		ports[port] = struct{}{}
	}
	return Policy{AllowedHosts: hosts, AllowedPorts: ports, MaxAnswers: maxAnswers}, nil
}

func (p Policy) Check(host string, port int, resolved []net.IP) error {
	normalized := strings.ToLower(strings.TrimSpace(host))
	if normalized == "" || normalized != host || !hostPattern.MatchString(normalized) || net.ParseIP(normalized) != nil ||
		p.MaxAnswers < 1 || p.MaxAnswers > 32 || len(resolved) > p.MaxAnswers {
		return ErrDenied
	}
	host = normalized
	allowedHost := false
	for _, candidate := range p.AllowedHosts {
		if host == candidate {
			allowedHost = true
			break
		}
	}
	if !allowedHost {
		return ErrDenied
	}
	if _, ok := p.AllowedPorts[port]; !ok {
		return ErrDenied
	}
	if len(resolved) == 0 {
		return ErrDenied
	}
	for _, address := range resolved {
		if address == nil {
			return ErrDenied
		}
		if isBlocked(address) {
			if pinned, ok := p.AllowedServiceIPs[host]; ok {
				if addr, ok4 := netip.AddrFromSlice(address.To4()); ok4 && addr == pinned &&
					!addr.IsLoopback() && !addr.IsLinkLocalUnicast() && !addr.IsUnspecified() {
					continue
				}
			}
			return ErrDenied
		}
	}
	return nil
}

// IPResolver is the only DNS capability accepted by DialContext. Callers
// must pass the same resolver used for the connection attempt so every
// returned address is checked before a socket is opened.
type IPResolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}

// ContextDialer is intentionally narrower than net.Dialer. A role can wrap
// it to enforce a network namespace or a service-account-specific socket
// policy without widening this package's authority.
type ContextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// DialContext resolves host once, validates the complete answer set, and
// then dials only one of those validated addresses. It never dials a name
// directly, which prevents a resolver answer from changing between policy
// evaluation and connection establishment.
func (p Policy) DialContext(ctx context.Context, resolver IPResolver, dialer ContextDialer, host string, port int) (net.Conn, error) {
	if ctx == nil || resolver == nil || dialer == nil {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	answers, err := resolver.LookupIPAddr(ctx, host)
	if err != nil || len(answers) == 0 {
		return nil, ErrDenied
	}
	resolved := make([]net.IP, 0, len(answers))
	for _, answer := range answers {
		resolved = append(resolved, answer.IP)
	}
	if err := p.Check(host, port, resolved); err != nil {
		return nil, err
	}
	for _, answer := range answers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		connection, dialErr := dialer.DialContext(ctx, "tcp", net.JoinHostPort(answer.IP.String(), fmt.Sprint(port)))
		if dialErr == nil {
			return connection, nil
		}
	}
	return nil, ErrDial
}

// IsBlockedIP reports whether address is nil or falls within any non-public,
// loopback, private, link-local, metadata, multicast, or NAT64 reserved range.
func IsBlockedIP(address net.IP) bool {
	if address == nil {
		return true
	}
	return isBlocked(address)
}

// IsUnsafeWildcardRoot reports whether base (the domain portion of "*.base")
// is itself a public suffix (ICANN or private section of the Public Suffix
// List, such as "co.uk", "github.io", "s3.amazonaws.com", or "cloudfront.net"),
// which would grant wildcard allowlist access across unrelated third-party
// tenants.
func IsUnsafeWildcardRoot(base string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(base), "."))
	if h == "" {
		return true
	}
	_, err := publicsuffix.EffectiveTLDPlusOne(h)
	return err != nil
}

func isBlocked(address net.IP) bool {
	for _, network := range blockedCIDRs {
		if network.Contains(address) {
			return true
		}
	}
	return false
}

func mustCIDRs(values []string) []*net.IPNet {
	result := make([]*net.IPNet, 0, len(values))
	for _, value := range values {
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			panic(err)
		}
		result = append(result, network)
	}
	return result
}
