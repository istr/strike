package executor

import (
	"archive/tar"
	"bytes"
	"sort"

	"golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/capsule"
	"github.com/istr/strike/internal/endpoint"
)

// RenderKnownHosts renders the container's ssh_known_hosts: for every declared
// SSH peer host, one line per lane-wide synthetic host key of the front
// (ADR-038 D5, ADR-062 D9). The container connects to the peer hostname, which
// DNS points at the front; it validates the key the front proves here. The real
// peer's host key is not in the container -- the capsule validates it when it
// dials the peer. Output is byte-deterministic: the hosts are sorted, and the
// lines of a host follow frontKey, the front's public host keys, in its order.
// Returns nil when no SSH peers are present.
func RenderKnownHosts(peers []endpoint.Endpoint, frontKey []ssh.PublicKey) []byte {
	var hosts []string
	for _, p := range peers {
		if sp, ok := p.(endpoint.SSH); ok {
			hosts = append(hosts, sp.Address.BracketedHostPort())
		}
	}
	if len(hosts) == 0 {
		return nil
	}
	sort.Strings(hosts)

	var buf bytes.Buffer
	for _, h := range hosts {
		for _, key := range frontKey {
			buf.WriteString(h)
			buf.WriteByte(' ')
			// MarshalAuthorizedKey ends the line.
			buf.Write(ssh.MarshalAuthorizedKey(key))
		}
	}
	return buf.Bytes()
}

// SSHTrustContent returns the per-step SSH trust volume content: known_hosts
// (carrying the front's synthetic host keys for every SSH peer) and ssh_config
// (rendered by the step's capsule, which owns the per-peer capability
// tokens). Returns nil when the step has no SSH peers; caps and frontKey may
// be nil/zero in that case.
func SSHTrustContent(peers []endpoint.Endpoint, caps *capsule.NetworkCapsule, frontKey []ssh.PublicKey) (knownHosts, sshConfig []byte) {
	kh := RenderKnownHosts(peers, frontKey)
	if len(kh) == 0 {
		return nil, nil
	}
	return kh, caps.SSHConfig()
}

// SSHTrustEnv returns the env vars an SSH-enabled step needs. With the
// ssh_config and known_hosts delivered at the system-wide paths via the
// /etc/ssh trust volume, the client reads them without -F; the env set
// is therefore empty in the volume-delivery world.
func SSHTrustEnv() map[string]string {
	return map[string]string{}
}

// SSHTrustTar builds the tar payload SeedVolumes extracts into the SSH
// trust volume. The two files land at the volume root and the volume is
// mounted at /etc/ssh, so the in-container paths are
// /etc/ssh/ssh_known_hosts and /etc/ssh/ssh_config -- system-wide
// defaults read without an -F override.
func SSHTrustTar(knownHosts, sshConfig []byte) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range []struct {
		name string
		data []byte
		mode int64
	}{
		{"ssh_known_hosts", knownHosts, 0o644},
		{"ssh_config", sshConfig, 0o644},
	} {
		if err := tw.WriteHeader(&tar.Header{
			Name:     e.name,
			Mode:     e.mode,
			Size:     int64(len(e.data)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(e.data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
