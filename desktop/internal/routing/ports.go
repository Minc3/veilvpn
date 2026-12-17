package routing

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

type PortProto string

const (
	ProtoBoth PortProto = "both"
	ProtoTCP  PortProto = "tcp"
	ProtoUDP  PortProto = "udp"
)

const MaxPortRules = 128

// PortRule defines a destination port or inclusive port range for port-based VPN routing.
type PortRule struct {
	Proto     PortProto
	StartPort uint16
	EndPort   uint16
}

func (r PortRule) String() string {
	rng := strconv.Itoa(int(r.StartPort))
	if r.EndPort != r.StartPort {
		rng = fmt.Sprintf("%d-%d", r.StartPort, r.EndPort)
	}
	if r.Proto == ProtoBoth || r.Proto == "" {
		return rng
	}
	return string(r.Proto) + "/" + rng
}

func (r PortRule) Matches(ipProto uint8, dstPort uint16) bool {
	if dstPort < r.StartPort || dstPort > r.EndPort {
		return false
	}
	switch r.Proto {
	case ProtoTCP:
		return ipProto == 6
	case ProtoUDP:
		return ipProto == 17
	case ProtoBoth, "":
		return ipProto == 6 || ipProto == 17
	default:
		return false
	}
}

// ParsePortRules strictly parses and canonicalizes port rule strings such as
// "22", "tcp/22", "udp/53", "tcp/8000-8080", "8000-8080".
func ParsePortRules(rawList []string) ([]PortRule, error) {
	seen := make(map[string]struct{})
	var out []PortRule
	for _, entry := range rawList {
		fields := strings.FieldsFunc(entry, func(r rune) bool {
			return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
		})
		for _, tok := range fields {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t == "" {
				continue
			}
			proto := ProtoBoth
			portPart := t
			if idx := strings.IndexByte(t, '/'); idx >= 0 {
				pStr := t[:idx]
				portPart = t[idx+1:]
				if strings.Contains(portPart, "/") {
					return nil, fmt.Errorf("invalid port rule %q", tok)
				}
				switch pStr {
				case "tcp":
					proto = ProtoTCP
				case "udp":
					proto = ProtoUDP
				case "both":
					proto = ProtoBoth
				default:
					return nil, fmt.Errorf("invalid port protocol %q in %q (expected tcp, udp, or both)", pStr, tok)
				}
			}
			var startP, endP uint16
			if dash := strings.IndexByte(portPart, '-'); dash >= 0 {
				if strings.Contains(portPart[dash+1:], "-") {
					return nil, fmt.Errorf("invalid port range %q", tok)
				}
				s, err1 := parsePortNumber(portPart[:dash])
				e, err2 := parsePortNumber(portPart[dash+1:])
				if err1 != nil || err2 != nil || s > e {
					return nil, fmt.Errorf("invalid port range %q (must be 1..65535 with start <= end)", tok)
				}
				startP, endP = s, e
			} else {
				p, err := parsePortNumber(portPart)
				if err != nil {
					return nil, fmt.Errorf("invalid port %q: %w", tok, err)
				}
				startP, endP = p, p
			}
			rule := PortRule{Proto: proto, StartPort: startP, EndPort: endP}
			canon := rule.String()
			if _, exists := seen[canon]; !exists {
				seen[canon] = struct{}{}
				out = append(out, rule)
				if len(out) > MaxPortRules {
					return nil, fmt.Errorf("too many port rules (max %d)", MaxPortRules)
				}
			}
		}
	}
	return out, nil
}

func CanonicalPortRuleStrings(rawList []string) ([]string, error) {
	rules, err := ParsePortRules(rawList)
	if err != nil {
		return nil, err
	}
	res := make([]string, len(rules))
	for i, r := range rules {
		res[i] = r.String()
	}
	return res, nil
}

func parsePortNumber(s string) (uint16, error) {
	if len(s) == 0 || len(s) > 5 {
		return 0, fmt.Errorf("port out of range")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-numeric port")
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 1 || v > 65535 {
		return 0, fmt.Errorf("port must be 1..65535")
	}
	return uint16(v), nil
}

// InspectIPv4Packet extracts destination IPv4, IP protocol, and (for TCP/UDP non-fragments) destination port.
func InspectIPv4Packet(pkt []byte) (dstIP uint32, proto uint8, dstPort uint16, hasPort bool, ok bool) {
	if len(pkt) < 20 {
		return 0, 0, 0, false, false
	}
	if pkt[0]>>4 != 4 {
		return 0, 0, 0, false, false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl {
		return 0, 0, 0, false, false
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl || totalLen > len(pkt) {
		return 0, 0, 0, false, false
	}
	proto = pkt[9]
	dstIP = binary.BigEndian.Uint32(pkt[16:20])
	fragOff := binary.BigEndian.Uint16(pkt[6:8]) & 0x1FFF
	if fragOff == 0 && (proto == 6 || proto == 17) && totalLen >= ihl+4 && len(pkt) >= ihl+4 {
		dstPort = binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
		hasPort = true
	}
	return dstIP, proto, dstPort, hasPort, true
}

// InspectIPv4FragmentInfo returns fragment identification fields for IPv4 fragment routing continuity.
func InspectIPv4FragmentInfo(pkt []byte) (srcIP, dstIP uint32, ipID uint16, proto uint8, fragOff uint16, moreFrags bool, ok bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return 0, 0, 0, 0, 0, false, false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl {
		return 0, 0, 0, 0, 0, false, false
	}
	flagsFrag := binary.BigEndian.Uint16(pkt[6:8])
	fragOff = flagsFrag & 0x1FFF
	moreFrags = (flagsFrag & 0x2000) != 0
	ipID = binary.BigEndian.Uint16(pkt[4:6])
	proto = pkt[9]
	srcIP = binary.BigEndian.Uint32(pkt[12:16])
	dstIP = binary.BigEndian.Uint32(pkt[16:20])
	return srcIP, dstIP, ipID, proto, fragOff, moreFrags, true
}

// MatchesAnyPortRule returns true if ipProto + dstPort matches any rule in rules.
func MatchesAnyPortRule(rules []PortRule, ipProto uint8, dstPort uint16) bool {
	for _, r := range rules {
		if r.Matches(ipProto, dstPort) {
			return true
		}
	}
	return false
}
