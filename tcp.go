package go_i2cp

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"sync"
	"time"
)

type TcpProperty int

const (
	TCP_PROP_ADDRESS TcpProperty = iota
	TCP_PROP_PORT
	TCP_PROP_USE_TLS
	TCP_PROP_TLS_CLIENT_CERTIFICATE
	NR_OF_TCP_PROPERTIES
)

var defaultRouterAddress = "127.0.0.1:7654"

func ResolveAddr(address string) (net.Addr, error) {
	// check if the address contains a scheme to extract.
	// If it does not, determine if it is an IP:Port or a unix socket path.
	if scheme, err := url.Parse(address); err != nil || scheme.Scheme == "" {
		if _, _, err := net.SplitHostPort(address); err != nil {
			// treat as unix socket path
			address = "unix://" + address
		} else {
			// treat as tcp address
			address = "tcp://" + address
		}
	}
	// extract the scheme, host, and port
	scheme, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	host := scheme.Hostname()
	port := scheme.Port()
	if port == "" {
		port = "7654" // default I2CP port
	}
	switch scheme.Scheme {
	case "tcp":
		return net.ResolveTCPAddr("tcp", net.JoinHostPort(host, port))
	case "tls":
		// TLS scheme detected - caller should call SetupTLS before Connect
		return net.ResolveTCPAddr("tcp", net.JoinHostPort(host, port))
	case "unix":
		return net.ResolveUnixAddr("unix", scheme.Path)
	default:
		return nil, fmt.Errorf("unsupported scheme: %s", scheme.Scheme)
	}
}

func (tcp *Tcp) Init(routerAddress ...string) (err error) {
	addrString := defaultRouterAddress
	if len(routerAddress) > 0 {
		addrString = routerAddress[0]
	}
	addr, err := ResolveAddr(addrString)
	if err == nil {
		tcp.address = addr
	}
	return err
}

// SetupTLS configures TLS for the TCP connection per I2CP 0.8.3+ specification.
// It loads client certificates, CA certificates, and configures TLS settings.
// The insecure parameter allows skipping certificate verification (development only).
//
// Parameters:
//   - certFile: Path to client certificate file (PEM format)
//   - keyFile: Path to client private key file (PEM format)
//   - caFile: Path to CA certificate file (PEM format, optional)
//   - insecure: If true, skip certificate verification (NOT for production)
//
// Returns error if certificate loading fails or TLS configuration is invalid.
func (tcp *Tcp) SetupTLS(certFile, keyFile, caFile string, insecure bool) error {
	tcp.tlsConfig = &tls.Config{
		MinVersion: tls.VersionTLS12, // I2CP requires TLS 1.2+ for security
	}

	if err := tcp.loadClientCertificate(certFile, keyFile); err != nil {
		return err
	}

	if err := tcp.loadCACertificate(caFile); err != nil {
		return err
	}

	tcp.configureInsecureMode(insecure)
	return nil
}

// loadClientCertificate loads client certificate and key for mutual TLS authentication.
func (tcp *Tcp) loadClientCertificate(certFile, keyFile string) error {
	if certFile == "" || keyFile == "" {
		return nil
	}

	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("failed to load client certificate: %w", err)
	}

	tcp.tlsConfig.Certificates = []tls.Certificate{cert}
	Debug("Loaded client certificate from %s", certFile)
	return nil
}

// loadCACertificate loads CA certificate for server validation or uses system CA pool.
func (tcp *Tcp) loadCACertificate(caFile string) error {
	if caFile != "" {
		return tcp.loadCustomCA(caFile)
	}
	return tcp.loadSystemCA()
}

// loadCustomCA loads and configures a custom CA certificate from file.
func (tcp *Tcp) loadCustomCA(caFile string) error {
	caCert, err := os.ReadFile(caFile)
	if err != nil {
		return fmt.Errorf("failed to read CA certificate: %w", err)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caCert) {
		return fmt.Errorf("failed to parse CA certificate from %s", caFile)
	}

	tcp.tlsConfig.RootCAs = caPool
	Debug("Loaded CA certificate from %s", caFile)
	return nil
}

// loadSystemCA configures the system CA certificate pool.
func (tcp *Tcp) loadSystemCA() error {
	roots, err := x509.SystemCertPool()
	if err == nil {
		tcp.tlsConfig.RootCAs = roots
		Debug("Using system CA certificate pool")
		return nil
	}

	Warning("Failed to load system CA pool: %v", err)
	tcp.tlsConfig.RootCAs = x509.NewCertPool()
	return nil
}

// configureInsecureMode sets TLS certificate verification mode.
func (tcp *Tcp) configureInsecureMode(insecure bool) {
	if insecure {
		Warning("TLS certificate verification DISABLED - insecure mode active")
		tcp.tlsConfig.InsecureSkipVerify = true
	} else {
		tcp.tlsConfig.InsecureSkipVerify = false
	}
}

// Connect establishes a TCP or TLS connection to the I2P router.
// Initializes the connection address if needed, then establishes either
// a TLS connection (if configured) or plain TCP connection.
func (tcp *Tcp) Connect() (err error) {
	if err := tcp.ensureAddressInitialized(); err != nil {
		return err
	}

	var conn net.Conn
	if tcp.tlsConfig != nil {
		conn, err = tcp.dialTLS()
		if err != nil {
			return err
		}
	} else {
		conn, err = tcp.dialTCP()
		if err != nil {
			return err
		}
	}

	tcp.mu.Lock()
	tcp.conn = conn
	tcp.reader = bufio.NewReader(conn)
	tcp.mu.Unlock()
	return nil
}

// ensureAddressInitialized verifies the connection address is set,
// initializing it if necessary.
func (tcp *Tcp) ensureAddressInitialized() error {
	if tcp.address == nil {
		if err := tcp.Init(); err != nil {
			return err
		}
	}
	return nil
}

// dialTLS establishes a TLS connection and verifies the handshake.
func (tcp *Tcp) dialTLS() (net.Conn, error) {
	Debug("Establishing TLS connection to %s", tcp.address.String())
	conn, err := tls.Dial("tcp", tcp.address.String(), tcp.tlsConfig)
	if err != nil {
		return nil, fmt.Errorf("i2cp: failed to dial TLS connection to %s: %w", tcp.address, err)
	}

	if err := tcp.verifyTLSHandshake(conn); err != nil {
		conn.Close()
		return nil, err
	}

	return conn, nil
}

// verifyTLSHandshake completes and validates the TLS handshake.
func (tcp *Tcp) verifyTLSHandshake(conn net.Conn) error {
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return nil
	}

	if err := tlsConn.Handshake(); err != nil {
		return fmt.Errorf("i2cp: TLS handshake failed: %w", err)
	}

	state := tlsConn.ConnectionState()
	Debug("TLS connection established: version=%s cipher=%s",
		tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite))
	return nil
}

// dialTCP establishes a plain TCP connection.
func (tcp *Tcp) dialTCP() (net.Conn, error) {
	Debug("Establishing TCP connection to %s", tcp.address.String())
	conn, err := net.Dial("tcp", tcp.address.String())
	if err != nil {
		return nil, fmt.Errorf("i2cp: failed to dial TCP connection to %s: %w", tcp.address, err)
	}
	return conn, nil
}

func (tcp *Tcp) Send(buf *Stream) (i int, err error) {
	tcp.mu.RLock()
	conn := tcp.conn
	tcp.mu.RUnlock()
	if conn == nil {
		return 0, fmt.Errorf("connection not established")
	}
	i, err = conn.Write(buf.Bytes())
	return i, err
}

// Receive fills buf. A single Read can return less, as a message can start
// anywhere in the buffer of the reader.
func (tcp *Tcp) Receive(buf *Stream) (i int, err error) {
	// Use buffered reader to preserve data consumed by CanRead()
	tcp.mu.RLock()
	reader := tcp.reader
	conn := tcp.conn
	tcp.mu.RUnlock()
	if reader != nil {
		i, err = io.ReadFull(reader, buf.Bytes())
	} else if conn != nil {
		i, err = io.ReadFull(conn, buf.Bytes())
	} else {
		err = fmt.Errorf("connection not established")
	}
	return i, err
}

func (tcp *Tcp) CanRead() bool {
	tcp.mu.RLock()
	conn := tcp.conn
	reader := tcp.reader
	tcp.mu.RUnlock()
	if conn == nil {
		return false
	}

	// Use buffered reader's Peek() for non-destructive data availability check
	// This fixes the critical bug where CanRead() consumed bytes from the stream
	if reader != nil {
		return tcp.canReadBuffered(conn, reader)
	}

	// Fallback for unbuffered connection (should not occur in normal operation)
	return tcp.canReadUnbuffered()
}

// canReadBuffered checks if data is available using buffered reader's Peek.
// Returns true if data is available, false otherwise.
func (tcp *Tcp) canReadBuffered(conn net.Conn, reader *bufio.Reader) bool {
	err := tcp.peekBufferedData(conn, reader)

	if err == nil {
		// Data is available and buffered
		return true
	}

	return tcp.handleReadError(err)
}

// peekBufferedData attempts to peek at one byte with a timeout to avoid blocking.
// Returns nil if data is available, error otherwise.
func (tcp *Tcp) peekBufferedData(conn net.Conn, reader *bufio.Reader) error {
	// Set a read deadline to prevent blocking indefinitely.
	// Using 100ms instead of 1ms for more reliable timeout handling.
	// This prevents CanRead() from hanging on closed or unresponsive connections.
	deadline := time.Now().Add(100 * time.Millisecond)
	if conn != nil {
		conn.SetReadDeadline(deadline)
	} else {
		return fmt.Errorf("connection is nil")
	}

	// Peek at 1 byte without consuming it from the buffer
	_, err := reader.Peek(1)

	// Reset deadline to zero (blocking mode) for actual message reads
	var zero time.Time
	if conn != nil {
		conn.SetReadDeadline(zero)
	} else {
		return fmt.Errorf("connection is nil")
	}

	return err
}

// handleReadError processes errors from read operations and determines availability.
// Returns false for EOF, timeout, or other errors.
func (tcp *Tcp) handleReadError(err error) bool {
	// Handle EOF (connection closed)
	if err == io.EOF {
		if tcp.address != nil {
			Debug("%s detected closed connection", tcp.address.String())
		}
		defer tcp.Disconnect()
		return false
	}

	// Check for timeout (expected when no data available)
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		return false
	}

	// Other errors also indicate connection issues
	return false
}

// canReadUnbuffered is a fallback for when the buffered reader is not initialized.
// Returns false to fail safe rather than consuming data from the stream.
func (tcp *Tcp) canReadUnbuffered() bool {
	Warning("CanRead: buffered reader not initialized, failing safe to prevent data consumption")
	return false
}

func (tcp *Tcp) Disconnect() {
	tcp.mu.Lock()
	defer tcp.mu.Unlock()
	if tcp.conn != nil {
		tcp.conn.Close()
		tcp.conn = nil
	}
	// Reset buffered reader to prevent blocking on closed connections
	tcp.reader = nil
}

// hasConnection reports whether there is a connection that was not closed yet.
func (tcp *Tcp) hasConnection() bool {
	tcp.mu.RLock()
	defer tcp.mu.RUnlock()
	return tcp.conn != nil
}

func (tcp *Tcp) IsConnected() bool {
	return tcp.CanRead()
}

func (tcp *Tcp) SetProperty(property TcpProperty, value string) {
	tcp.properties[property] = value
}

func (tcp *Tcp) GetProperty(property TcpProperty) string {
	return tcp.properties[property]
}

type Tcp struct {
	mu         sync.RWMutex // Protects conn and reader from concurrent access
	address    net.Addr
	conn       net.Conn
	reader     *bufio.Reader // Buffered reader for non-destructive peeking (fixes CanRead() bug)
	tlsConfig  *tls.Config
	properties [NR_OF_TCP_PROPERTIES]string
}
