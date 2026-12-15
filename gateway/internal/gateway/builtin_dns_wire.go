package gateway

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

var dnsBE = binary.BigEndian
var errDNSWire = errors.New("invalid DNS message")

const (
	dnsA     = 1
	dnsCNAME = 5
	dnsAAAA  = 28
	dnsOPT   = 41
	dnsTC    = 0x0200
)

type dnsQuestion struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Class string `json:"class"`
}

type dnsAnswer struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl"`
}

type dnsMessage struct {
	id, flags, qtype, class uint16
	name                    string
	end                     int // end of the question in the original packet
	udpSize, do             uint16
	answers                 []dnsAnswer
}

func dnsType(t uint16) string {
	switch t {
	case dnsA:
		return "A"
	case dnsAAAA:
		return "AAAA"
	case dnsCNAME:
		return "CNAME"
	case 2:
		return "NS"
	case 6:
		return "SOA"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 33:
		return "SRV"
	case 65:
		return "HTTPS"
	case 255:
		return "ANY"
	}
	return fmt.Sprintf("TYPE%d", t)
}

func (m dnsMessage) question() dnsQuestion {
	class := "IN"
	if m.class != 1 {
		class = fmt.Sprintf("CLASS%d", m.class)
	}
	return dnsQuestion{m.name, dnsType(m.qtype), class}
}

func dnsRCode(code uint16) string {
	names := [...]string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE"}
	if int(code) < len(names) {
		return names[code]
	}
	return fmt.Sprintf("RCODE%d", code)
}

// Return the offset after the encoded name, even when expansion jumps elsewhere.
// Each pointer must refer to an earlier name. Also bound work and expanded length.
func readDNSName(pkt []byte, pos int) (string, int, error) {
	var name strings.Builder
	next, ceiling := 0, pos
	for jumps := 0; pos < len(pkt) && jumps <= 32; {
		n := int(pkt[pos])
		pos++
		if n == 0 {
			if next == 0 {
				next = pos
			}
			return name.String(), next, nil
		}
		if n&0xc0 == 0xc0 {
			if pos >= len(pkt) {
				break
			}
			ptr := (n&63)<<8 | int(pkt[pos])
			if ptr < 12 || ptr >= ceiling {
				break
			}
			if next == 0 {
				next = pos + 1
			}
			pos, ceiling = ptr, ptr
			jumps++
			continue
		}
		if n > 63 || pos+n > len(pkt) {
			break
		}
		if name.Len() > 0 {
			name.WriteByte('.')
		}
		if name.Len()+n > 253 {
			break
		}
		for _, b := range pkt[pos : pos+n] {
			// Never let a literal dot inside one label change suffix matching.
			if b == '.' || b == '\\' || b < 32 || b > 126 {
				return "", 0, errDNSWire
			}
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			name.WriteByte(b)
		}
		pos += n
	}
	return "", 0, errDNSWire
}

func appendDNSName(buf []byte, name string) []byte {
	if name != "" {
		for _, label := range strings.Split(name, ".") {
			buf = append(buf, byte(len(label)))
			buf = append(buf, label...)
		}
	}
	return append(buf, 0)
}

func parseDNS(pkt []byte, response bool) (dnsMessage, error) {
	var m dnsMessage
	if len(pkt) < 12 || dnsBE.Uint16(pkt[4:]) != 1 {
		return m, errDNSWire
	}
	m.id, m.flags = dnsBE.Uint16(pkt), dnsBE.Uint16(pkt[2:])
	if (m.flags&0x8000 != 0) != response || m.flags&0x7800 != 0 {
		return m, errDNSWire
	}
	name, pos, err := readDNSName(pkt, 12)
	if err != nil || pos+4 > len(pkt) {
		return m, errDNSWire
	}
	m.name, m.end = name, pos+4
	m.qtype, m.class = dnsBE.Uint16(pkt[pos:]), dnsBE.Uint16(pkt[pos+2:])
	pos = m.end
	for section := 6; section <= 10; section += 2 {
		count := int(dnsBE.Uint16(pkt[section:]))
		if !response && section == 6 && count != 0 {
			return m, errDNSWire
		}
		for i := 0; i < count; i++ {
			owner, start, err := readDNSName(pkt, pos)
			if err != nil || start+10 > len(pkt) {
				return m, errDNSWire
			}
			typ, class := dnsBE.Uint16(pkt[start:]), dnsBE.Uint16(pkt[start+2:])
			ttl := dnsBE.Uint32(pkt[start+4:])
			size := int(dnsBE.Uint16(pkt[start+8:]))
			pos = start + 10 + size
			if pos > len(pkt) {
				return m, errDNSWire
			}
			data := pkt[start+10 : pos]
			var value string
			switch typ {
			case dnsOPT:
				if section != 10 || owner != "" || m.udpSize != 0 {
					return m, errDNSWire
				}
				m.udpSize = max(class, 512)
				m.do = uint16(ttl) & 0x8000
				for len(data) > 0 {
					if len(data) < 4 {
						return m, errDNSWire
					}
					end := 4 + int(dnsBE.Uint16(data[2:]))
					if end > len(data) {
						return m, errDNSWire
					}
					data = data[end:]
				}
				continue
			case dnsA, dnsAAAA:
				if (typ == dnsA && size != 4) || (typ == dnsAAAA && size != 16) {
					return m, errDNSWire
				}
				ip, _ := netip.AddrFromSlice(data)
				value = ip.String()
			case dnsCNAME:
				target, end, err := readDNSName(pkt, start+10)
				if err != nil || end != pos {
					return m, errDNSWire
				}
				value = target
			default:
				continue
			}
			// Bound retained log data independently of the upstream packet size.
			if section == 6 && len(m.answers) < 32 {
				m.answers = append(m.answers, dnsAnswer{dnsType(typ), value, ttl})
			}
		}
	}
	if pos != len(pkt) {
		return m, errDNSWire
	}
	return m, nil
}

// Only copy the question. In particular, don't echo client EDNS options or
// leave ARCOUNT pointing to the first answer.
func (q dnsMessage) reply(pkt []byte, flags uint16, answers []dnsAnswer) []byte {
	buf := append([]byte(nil), pkt[:q.end]...)
	dnsBE.PutUint16(buf[2:], 0x8080|(q.flags&0x0110)|flags) // QR, RA, RD and CD
	dnsBE.PutUint16(buf[6:], uint16(len(answers)))
	clear(buf[8:12])
	for _, a := range answers {
		buf = append(buf, 0xc0, 12)
		typ := uint16(dnsCNAME)
		var data []byte
		if ip, err := netip.ParseAddr(a.Value); err == nil {
			typ = dnsAAAA
			if ip.Is4() {
				typ = dnsA
			}
			data = ip.AsSlice()
		} else {
			data = appendDNSName(nil, a.Value)
		}
		buf = dnsBE.AppendUint16(buf, typ)
		buf = dnsBE.AppendUint16(buf, 1)
		buf = dnsBE.AppendUint32(buf, a.TTL)
		buf = dnsBE.AppendUint16(buf, uint16(len(data)))
		buf = append(buf, data...)
	}
	if q.udpSize != 0 {
		buf[11] = 1
		buf = append(buf, 0, 0, dnsOPT)
		buf = dnsBE.AppendUint16(buf, 1232)
		buf = dnsBE.AppendUint32(buf, uint32(q.do))
		buf = append(buf, 0, 0)
	}
	return buf
}
