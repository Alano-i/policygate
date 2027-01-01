package gateway

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net"
	"time"
)

const (
	MsgHeartbeat byte = 1 + iota
	MsgResign
	MsgDrillYield
)
const (
	FlagReloadHold uint16 = 1 << iota
	FlagShadowStandby
	FlagMaintenance
	FlagWitnessOK
	FlagPreemptReq
)
const haSize = 104

type haPacket struct {
	MsgType                                   byte
	Flags                                     uint16
	ClusterIDHash, NodeIDHash, BootEpoch, Seq uint64
	UnixSec                                   int64
	State, EffectivePriority                  byte
	VIPGroupHash, DrillID                     uint64
	ConfigGen                                 uint32
}

func haNonce() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return binary.BigEndian.Uint64(b[:])
}
func haMAC(psk string, b []byte) []byte {
	h := hmac.New(sha256.New, []byte(psk))
	h.Write(b)
	return h.Sum(nil)
}
func (p haPacket) encode(psk string) []byte {
	b := make([]byte, haSize)
	copy(b, "PGHA")
	b[4] = 1
	b[5] = p.MsgType
	be := binary.BigEndian
	be.PutUint16(b[6:], p.Flags)
	be.PutUint64(b[8:], p.ClusterIDHash)
	be.PutUint64(b[16:], p.NodeIDHash)
	be.PutUint64(b[24:], p.BootEpoch)
	be.PutUint64(b[32:], p.Seq)
	be.PutUint64(b[40:], uint64(p.UnixSec))
	b[48], b[49] = p.State, p.EffectivePriority
	be.PutUint64(b[52:], p.VIPGroupHash)
	be.PutUint64(b[60:], p.DrillID)
	be.PutUint32(b[68:], p.ConfigGen)
	copy(b[72:], haMAC(psk, b[:72]))
	return b
}
func decodeHA(b []byte, psk string) (haPacket, error) {
	if len(b) != haSize || string(b[:4]) != "PGHA" || b[4] != 1 || b[5] < 1 || b[5] > 3 || b[48] > 6 || b[50] != 0 || b[51] != 0 || subtle.ConstantTimeCompare(haMAC(psk, b[:72]), b[72:]) != 1 {
		return haPacket{}, errors.New("invalid HA packet")
	}
	be := binary.BigEndian
	return haPacket{b[5], be.Uint16(b[6:]), be.Uint64(b[8:]), be.Uint64(b[16:]), be.Uint64(b[24:]), be.Uint64(b[32:]), int64(be.Uint64(b[40:])), b[48], b[49], be.Uint64(b[52:]), be.Uint64(b[60:]), be.Uint32(b[68:])}, nil
}

// Keep retired boot epochs until every packet signed before restart is stale.
type haReplay struct {
	epoch, seq uint64
	retired    map[uint64]time.Time
}

func (r *haReplay) accept(p haPacket, now time.Time) bool {
	if p.UnixSec < now.Unix()-30 || p.UnixSec > now.Unix()+30 || p.Seq == 0 || p.BootEpoch == 0 {
		return false
	}
	if p.BootEpoch == r.epoch && p.Seq <= r.seq {
		return false
	}
	if p.BootEpoch != r.epoch {
		if r.retired == nil {
			r.retired = map[uint64]time.Time{}
		}
		for id, until := range r.retired {
			if now.After(until) {
				delete(r.retired, id)
			}
		}
		if _, ok := r.retired[p.BootEpoch]; ok {
			return false
		}
		r.retired[r.epoch] = now.Add(61 * time.Second)
	}
	r.epoch, r.seq = p.BootEpoch, p.Seq
	return true
}
func listenHA(ctx context.Context, addr string) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: haMark}
	pc, e := lc.ListenPacket(ctx, "udp4", addr)
	if e != nil {
		return nil, e
	}
	return pc.(*net.UDPConn), nil
}
