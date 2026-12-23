package testutil_test

import (
	"bytes"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/testutil"
)

// kexPacket returns an SSH packet that holds payload and four bytes of padding.
func kexPacket(payload []byte) string {
	body := slices.Concat([]byte{4}, payload, make([]byte, 4))
	return string(ssh.Marshal(struct{ Body []byte }{body}))
}

func TestReadKexInit(t *testing.T) {
	want := testutil.KexInit{
		KeyExchange:               []string{"kex-a", "kex-b"},
		HostKey:                   []string{"key"},
		CipherClientToServer:      []string{"cipher-c"},
		CipherServerToClient:      []string{"cipher-s"},
		MACClientToServer:         []string{"mac-c"},
		MACServerToClient:         []string{"mac-s"},
		CompressionClientToServer: []string{"none"},
		CompressionServerToClient: []string{"none"},
		LanguageClientToServer:    []string{"en"},
		LanguageServerToClient:    []string{"de"},
	}
	payload := append(bytes.Repeat([]byte{20}, 17), ssh.Marshal(want)...)
	tests := []struct {
		name    string
		in      string
		wantErr string
	}{
		{name: "offer", in: "SSH-2.0-peer\r\n" + kexPacket(payload)},
		{name: "no version", in: "", wantErr: "read version"},
		{name: "no packet", in: "SSH-2.0-peer\r\n", wantErr: "read packet header"},
		{name: "another message", in: "SSH-2.0-peer\r\n" + kexPacket(bytes.Repeat([]byte{21}, 40)), wantErr: "no SSH_MSG_KEXINIT"},
		{name: "lists cut off", in: "SSH-2.0-peer\r\n" + kexPacket(payload[:40]), wantErr: "parse SSH_MSG_KEXINIT"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var sent bytes.Buffer
			got, err := testutil.ReadKexInit(struct {
				io.Reader
				io.Writer
			}{strings.NewReader(tt.in), &sent})
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("ReadKexInit error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ReadKexInit: %v", err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("ReadKexInit = %+v, want %+v", got, want)
			}
			if !strings.HasPrefix(sent.String(), "SSH-2.0-") {
				t.Errorf("sent %q, want a version line", sent.String())
			}
		})
	}
}
