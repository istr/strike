// The SSH and TLS algorithms strike admits (ADR-062 D1, D2, D3, D8).
//
// Each list is ordered tier by tier. Tier 1 is quantum-safe, tier 2 is
// recommended by BSI TR-02102 (part 4 for SSH, part 2 for TLS), tier 3 is
// admissible beyond it. Within a tier the stronger algorithm comes first.
// strike offers the values of an SSH list to a peer in this order; crypto/tls
// follows an order of its own, so in TLS the lists decide membership alone.
// Each enum is derived from its list, so membership and order have one home.
// Changing a list is an amendment of ADR-062.
package endpoint

// sshKeyExchangeOrder lists the key exchanges. Tier 1 is the ML-KEM hybrid,
// tier 3 is curve25519-sha256, and tier 2 is what stands between them.
sshKeyExchangeOrder: [
	"mlkem768x25519-sha256",
	"ecdh-sha2-nistp521",
	"ecdh-sha2-nistp384",
	"diffie-hellman-group16-sha512",
	"ecdh-sha2-nistp256",
	"curve25519-sha256",
] @go(SSHKeyExchangeOrder,type=[]SSHKeyExchange)

// #SSHKeyExchange is a key exchange strike admits in SSH.
#SSHKeyExchange: or(sshKeyExchangeOrder)

// sshCipherOrder lists the ciphers. No cipher is in tier 1, the AES ciphers are
// tier 2, and ChaCha20-Poly1305 is tier 3.
sshCipherOrder: [
	"aes256-gcm@openssh.com",
	"aes128-gcm@openssh.com",
	"aes256-ctr",
	"aes192-ctr",
	"aes128-ctr",
	"chacha20-poly1305@openssh.com",
] @go(SSHCipherOrder,type=[]SSHCipher)

// #SSHCipher is a cipher strike admits in SSH.
#SSHCipher: or(sshCipherOrder)

// sshMACOrder lists the message authentication codes. All of them are tier 2;
// the encrypt-then-MAC forms come first.
sshMACOrder: [
	"hmac-sha2-512-etm@openssh.com",
	"hmac-sha2-256-etm@openssh.com",
	"hmac-sha2-512",
	"hmac-sha2-256",
] @go(SSHMACOrder,type=[]SSHMAC)

// #SSHMAC is a message authentication code strike admits in SSH.
#SSHMAC: or(sshMACOrder)

// sshSignatureAlgorithmOrder lists the signature algorithms, for the host key
// of a peer and for the key strike authenticates itself with alike (ADR-062,
// amendment 2026-12-23). The ML-DSA algorithms are tier 1, the ECDSA algorithms
// tier 2, and Ed25519 and RSA with SHA-2 tier 3.
sshSignatureAlgorithmOrder: [
	"ssh-mldsa-87",
	"ssh-mldsa-65",
	"ssh-mldsa44-ed25519",
	"ssh-mldsa-44",
	"ecdsa-sha2-nistp521",
	"ecdsa-sha2-nistp384",
	"ecdsa-sha2-nistp256",
	"ssh-ed25519",
	"rsa-sha2-512",
	"rsa-sha2-256",
] @go(SSHSignatureAlgorithmOrder,type=[]SSHSignatureAlgorithm)

// #SSHSignatureAlgorithm is a signature algorithm strike admits in SSH. It is
// not the type of a key: an RSA key of the type ssh-rsa signs with rsa-sha2-512
// or rsa-sha2-256. #HostKeyType names the types.
#SSHSignatureAlgorithm: or(sshSignatureAlgorithmOrder)

// tls12CipherSuiteOrder lists the cipher suites of TLS 1.2. No suite is in tier
// 1, the AES-GCM suites are tier 2, and the ChaCha20-Poly1305 suites tier 3.
tls12CipherSuiteOrder: [
	"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
	"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
] @go(TLS12CipherSuiteOrder,type=[]TLS12CipherSuite)

// #TLS12CipherSuite is a cipher suite strike admits in TLS 1.2.
#TLS12CipherSuite: or(tls12CipherSuiteOrder)

// tls13CipherSuiteOrder lists the cipher suites of TLS 1.3. No suite is in tier
// 1, the AES-GCM suites are tier 2, and the ChaCha20-Poly1305 suite is tier 3.
tls13CipherSuiteOrder: [
	"TLS_AES_256_GCM_SHA384",
	"TLS_AES_128_GCM_SHA256",
	"TLS_CHACHA20_POLY1305_SHA256",
] @go(TLS13CipherSuiteOrder,type=[]TLS13CipherSuite)

// #TLS13CipherSuite is a cipher suite strike admits in TLS 1.3.
#TLS13CipherSuite: or(tls13CipherSuiteOrder)

// tlsGroupOrder lists the groups of the key exchange in TLS. The ML-KEM hybrids
// are tier 1, the NIST curves tier 2, and x25519 is tier 3.
tlsGroupOrder: [
	"SecP384r1MLKEM1024",
	"SecP256r1MLKEM768",
	"X25519MLKEM768",
	"secp384r1",
	"secp521r1",
	"secp256r1",
	"x25519",
] @go(TLSGroupOrder,type=[]TLSGroup)

// #TLSGroup is a group strike admits for the key exchange in TLS.
#TLSGroup: or(tlsGroupOrder)
