//go:build !linux

package gateway

import (
	"context"
	"net"
	"net/netip"
)

func (arpAnnouncer) AnnounceVIP(string, netip.Addr) error { return errHALinux }
func (arpAnnouncer) ProbeConflict(context.Context, string, netip.Addr, []net.HardwareAddr) (bool, string, error) {
	return false, "", errHALinux
}
func (arpAnnouncer) ProbeWitness(context.Context, string, netip.Addr) (bool, error) {
	return false, errHALinux
}
