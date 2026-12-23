package testutil

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/ssh"
)

const (
	// kexInitMessage is the number of an SSH_MSG_KEXINIT packet.
	kexInitMessage = 20

	// kexInitHeader is the length of the message number and the cookie that
	// precede the name lists.
	kexInitHeader = 1 + 16
)

// KexInit holds what a party of an SSH connection offers: the name lists of its
// SSH_MSG_KEXINIT packet, each in the order it was sent. The fields stand in
// the order of the packet (RFC 4253, section 7.1).
type KexInit struct {
	KeyExchange               []string
	HostKey                   []string
	CipherClientToServer      []string
	CipherServerToClient      []string
	MACClientToServer         []string
	MACServerToClient         []string
	CompressionClientToServer []string
	CompressionServerToClient []string
	LanguageClientToServer    []string
	LanguageServerToClient    []string
	FirstKexPacketFollows     bool
	Reserved                  uint32
}

// ReadKexInit exchanges the version lines with the party at the other end of rw
// and returns the offer it sends next, before anything is negotiated or
// encrypted. It answers no offer, so the connection goes no further.
func ReadKexInit(rw io.ReadWriter) (KexInit, error) {
	if _, err := io.WriteString(rw, "SSH-2.0-strike_test\r\n"); err != nil {
		return KexInit{}, fmt.Errorf("write version: %w", err)
	}
	r := bufio.NewReader(rw)
	if _, err := r.ReadString('\n'); err != nil {
		return KexInit{}, fmt.Errorf("read version: %w", err)
	}
	// A packet is its length, the length of its padding, the payload and the
	// padding; the length counts all but itself.
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return KexInit{}, fmt.Errorf("read packet header: %w", err)
	}
	length, padding := binary.BigEndian.Uint32(header[:4]), int(header[4])
	packet, err := io.ReadAll(io.LimitReader(r, int64(length)-1))
	if err != nil {
		return KexInit{}, fmt.Errorf("read packet: %w", err)
	}
	if len(packet) < kexInitHeader+padding || packet[0] != kexInitMessage {
		return KexInit{}, errors.New("the first packet is no SSH_MSG_KEXINIT")
	}
	var offer KexInit
	if err := ssh.Unmarshal(packet[kexInitHeader:len(packet)-padding], &offer); err != nil {
		return KexInit{}, fmt.Errorf("parse SSH_MSG_KEXINIT: %w", err)
	}
	return offer, nil
}
