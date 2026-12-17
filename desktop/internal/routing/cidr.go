package routing

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/Minc3/veilvpn/desktop/internal/model"
)

var LocalLanCIDRs = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16",
}

// IPv4Cidr represents an exact normalized IPv4 prefix.
type IPv4Cidr struct {
	Network   uint32
	PrefixLen int
}

func (c IPv4Cidr) Mask() uint32 {
	if c.PrefixLen <= 0 {
		return 0
	}
	return uint32(0xFFFFFFFF) << uint(32-c.PrefixLen)
}

func (c IPv4Cidr) NormalizedNetwork() uint32 {
	return c.Network & c.Mask()
}

func (c IPv4Cidr) EndAddress() uint32 {
	return c.NormalizedNetwork() | ^c.Mask()
}

func (c IPv4Cidr) Contains(other IPv4Cidr) bool {
	if other.PrefixLen < c.PrefixLen {
		return false
	}
	return (other.NormalizedNetwork() & c.Mask()) == c.NormalizedNetwork()
}

func (c IPv4Cidr) ContainsIP(ip uint32) bool {
	return (ip & c.Mask()) == c.NormalizedNetwork()
}

func (c IPv4Cidr) Overlaps(other IPv4Cidr) bool {
	return c.Contains(other) || other.Contains(c)
}

func (c IPv4Cidr) Split() (IPv4Cidr, IPv4Cidr) {
	nextLen := c.PrefixLen + 1
	bit := uint32(1) << uint(32-nextLen)
	left := IPv4Cidr{Network: c.NormalizedNetwork(), PrefixLen: nextLen}
	right := IPv4Cidr{Network: c.NormalizedNetwork() | bit, PrefixLen: nextLen}
	return left, right
}

func (c IPv4Cidr) AddressString() string {
	n := c.NormalizedNetwork()
	return fmt.Sprintf("%d.%d.%d.%d", (n>>24)&0xFF, (n>>16)&0xFF, (n>>8)&0xFF, n&0xFF)
}

func (c IPv4Cidr) MaskString() string {
	m := c.Mask()
	return fmt.Sprintf("%d.%d.%d.%d", (m>>24)&0xFF, (m>>16)&0xFF, (m>>8)&0xFF, m&0xFF)
}

func (c IPv4Cidr) String() string {
	return fmt.Sprintf("%s/%d", c.AddressString(), c.PrefixLen)
}

func ParseIPv4(raw string) (uint32, bool) {
	trimmed := strings.TrimSpace(raw)
	parts := strings.Split(trimmed, ".")
	if len(parts) != 4 {
		return 0, false
	}
	var out uint32
	for _, p := range parts {
		if len(p) == 0 || len(p) > 3 {
			return 0, false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return 0, false
			}
		}
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || v > 255 {
			return 0, false
		}
		out = (out << 8) | uint32(v)
	}
	return out, true
}

func IPv4FromAddr(addr netip.Addr) (uint32, bool) {
	if !addr.IsValid() || !addr.Is4() {
		return 0, false
	}
	b := addr.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), true
}

func HostCIDR(ip string) (IPv4Cidr, bool) {
	v, ok := ParseIPv4(ip)
	if !ok {
		return IPv4Cidr{}, false
	}
	return IPv4Cidr{Network: v, PrefixLen: 32}, true
}

func ParseIPv4Cidr(raw string) (IPv4Cidr, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return IPv4Cidr{}, false
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) > 2 {
		return IPv4Cidr{}, false
	}
	ip, ok := ParseIPv4(parts[0])
	if !ok {
		return IPv4Cidr{}, false
	}
	prefix := 32
	if len(parts) == 2 {
		pStr := parts[1]
		if len(pStr) == 0 || len(pStr) > 2 {
			return IPv4Cidr{}, false
		}
		for i := 0; i < len(pStr); i++ {
			if pStr[i] < '0' || pStr[i] > '9' {
				return IPv4Cidr{}, false
			}
		}
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 0 || p > 32 {
			return IPv4Cidr{}, false
		}
		prefix = p
	}
	c := IPv4Cidr{Network: ip, PrefixLen: prefix}
	c.Network = c.NormalizedNetwork()
	return c, true
}

func ParseListStrict(items []string) ([]IPv4Cidr, error) {
	var out []IPv4Cidr
	for _, item := range items {
		fields := strings.FieldsFunc(item, func(r rune) bool {
			return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
		})
		for _, tok := range fields {
			t := strings.TrimSpace(tok)
			if t == "" {
				continue
			}
			c, ok := ParseIPv4Cidr(t)
			if !ok {
				return nil, fmt.Errorf("invalid IPv4 CIDR or IP: %q", t)
			}
			out = append(out, c)
		}
	}
	return out, nil
}

// ComputeEffectiveRoutes computes the exact minimal set of disjoint IPv4 CIDRs representing:
// (union(included) \ union(excluded)) U forceIncludedHosts
func ComputeEffectiveRoutes(included, excluded, forceIncludedHosts []IPv4Cidr) []IPv4Cidr {
	base := included
	if len(base) == 0 {
		base = []IPv4Cidr{{Network: 0, PrefixLen: 0}}
	}
	current := Coalesce(base)
	for _, ex := range Coalesce(excluded) {
		var next []IPv4Cidr
		for _, inc := range current {
			subtractOne(inc, ex, &next)
		}
		current = next
	}
	if len(forceIncludedHosts) > 0 {
		combined := make([]IPv4Cidr, 0, len(current)+len(forceIncludedHosts))
		combined = append(combined, current...)
		combined = append(combined, forceIncludedHosts...)
		current = Coalesce(combined)
	}
	return Coalesce(current)
}

func subtractOne(target, exclude IPv4Cidr, out *[]IPv4Cidr) {
	if !target.Overlaps(exclude) {
		*out = append(*out, target)
		return
	}
	if exclude.Contains(target) {
		return
	}
	left, right := target.Split()
	subtractOne(left, exclude, out)
	subtractOne(right, exclude, out)
}

// Coalesce deduplicates, removes subsumed CIDRs, and merges adjacent sibling prefixes.
func Coalesce(cidrs []IPv4Cidr) []IPv4Cidr {
	if len(cidrs) == 0 {
		return nil
	}
	seen := make(map[IPv4Cidr]struct{}, len(cidrs))
	norm := make([]IPv4Cidr, 0, len(cidrs))
	for _, c := range cidrs {
		n := IPv4Cidr{Network: c.NormalizedNetwork(), PrefixLen: c.PrefixLen}
		if _, dup := seen[n]; !dup {
			seen[n] = struct{}{}
			norm = append(norm, n)
		}
	}
	sort.Slice(norm, func(i, j int) bool {
		if norm[i].Network != norm[j].Network {
			return norm[i].Network < norm[j].Network
		}
		return norm[i].PrefixLen < norm[j].PrefixLen
	})

	deduped := make([]IPv4Cidr, 0, len(norm))
	for _, c := range norm {
		if len(deduped) == 0 || !deduped[len(deduped)-1].Contains(c) {
			deduped = append(deduped, c)
		}
	}

	stack := make([]IPv4Cidr, 0, len(deduped))
	for _, c := range deduped {
		cur := c
		for len(stack) > 0 {
			prev := stack[len(stack)-1]
			if prev.PrefixLen == cur.PrefixLen && prev.PrefixLen > 0 {
				parentLen := prev.PrefixLen - 1
				var parentMask uint32
				if parentLen > 0 {
					parentMask = uint32(0xFFFFFFFF) << uint(32-parentLen)
				}
				if (prev.Network & parentMask) == (cur.Network & parentMask) {
					stack = stack[:len(stack)-1]
					cur = IPv4Cidr{Network: prev.Network & parentMask, PrefixLen: parentLen}
					continue
				}
			}
			break
		}
		stack = append(stack, cur)
	}
	return stack
}

// IsAlreadyFullRoute returns true when a routing config already sends all IPv4 traffic (0.0.0.0/0)
// without exclusions, without port-only restriction, and without DNS bypass.
func IsAlreadyFullRoute(r model.RoutingConfig) bool {
	if r.PortRoutingMode == model.PortRoutingOnlySelected {
		return false
	}
	if r.DnsRoutingMode == model.DnsRoutingBypassVpn {
		return false
	}
	inc, err := ParseListStrict(r.IncludedCidrs)
	if err != nil {
		return false
	}
	exc, err := ParseListStrict(r.ExcludedCidrs)
	if err != nil {
		return false
	}
	eff := ComputeEffectiveRoutes(inc, exc, nil)
	return len(eff) == 1 && eff[0].PrefixLen == 0
}

// ApplyFullRouteOverride returns a non-destructive full-route copy of r when override is enabled.
func ApplyFullRouteOverride(r model.RoutingConfig, override bool) model.RoutingConfig {
	if !override {
		return r
	}
	out := r
	out.IncludedCidrs = []string{"0.0.0.0/0"}
	out.ExcludedCidrs = nil
	out.PortRoutingMode = model.PortRoutingDisabled
	if out.DnsRoutingMode == model.DnsRoutingBypassVpn {
		out.DnsRoutingMode = model.DnsRoutingVpnServer
	}
	return out
}
