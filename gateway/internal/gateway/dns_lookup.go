package gateway

import (
	"context"
	"crypto/rand"
	"time"
)

// LookupDNS uses the same wire validation, transaction checks and UDP to TCP
// fallback as the gateway forwarder. It never consults the system resolver.
func LookupDNS(ctx context.Context, addr, host string, ipv6 bool) (string, []string, error) {
	if !validDNSDomain(host) {
		return "", nil, errDNSWire
	}
	ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	packet := make([]byte, 12)
	if _, err := rand.Read(packet[:2]); err != nil {
		return "", nil, err
	}
	packet[2], packet[5] = 1, 1
	kind := uint16(dnsA)
	if ipv6 {
		kind = dnsAAAA
	}
	packet = dnsBE.AppendUint16(appendDNSName(packet, host), kind)
	packet = dnsBE.AppendUint16(packet, 1)
	question := dnsMessage{id: dnsBE.Uint16(packet), name: host, class: 1, qtype: kind}
	_, reply, err := queryDNS(ctx, addr, "udp", packet, question)
	if err != nil || reply.flags&dnsTC != 0 {
		return "", nil, errDNSWire
	}
	ips := []string{}
	for _, answer := range reply.answers {
		if answer.Type == dnsType(kind) {
			ips = append(ips, answer.Value)
		}
	}
	return dnsRCode(reply.flags & 15), ips, nil
}
