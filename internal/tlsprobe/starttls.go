package tlsprobe

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/textproto"
	"strings"
)

// scheme describes a target URL scheme: its default port and, for protocols
// that upgrade a plaintext connection, the STARTTLS dialect.
type scheme struct {
	port     string
	starttls string // "", "smtp", "imap" or "pop3"
}

// Ports: IANA service names registry; STARTTLS: RFC 3207 (SMTP), RFC 3501 (IMAP), RFC 2595 (POP3).
var schemes = map[string]scheme{
	"https":      {"443", ""},
	"smtp":       {"25", "smtp"},
	"submission": {"587", "smtp"},
	"smtps":      {"465", ""},
	"imap":       {"143", "imap"},
	"imaps":      {"993", ""},
	"pop3":       {"110", "pop3"},
	"pop3s":      {"995", ""},
}

// preambleError is a failure before the TLS handshake started (the plaintext
// STARTTLS exchange). It says nothing about TLS, so it is always Unknown.
type preambleError struct{ err error }

func (e preambleError) Error() string { return "starttls: " + e.err.Error() }
func (e preambleError) Unwrap() error { return e.err }

// startTLS runs the plaintext upgrade for proto on conn. On success the next
// bytes on conn belong to the TLS handshake.
func startTLS(ctx context.Context, conn net.Conn, proto string) error {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	// Servers send nothing after the "go ahead" reply until our ClientHello,
	// so the buffered reader cannot swallow handshake bytes.
	r := textproto.NewReader(bufio.NewReader(conn))
	send := func(cmd string) error {
		_, err := fmt.Fprintf(conn, "%s\r\n", cmd)
		return err
	}
	var err error
	switch proto {
	case "smtp":
		err = smtpStartTLS(r, send)
	case "imap":
		err = imapStartTLS(r, send)
	case "pop3":
		err = pop3StartTLS(r, send)
	default:
		err = fmt.Errorf("unsupported protocol %q", proto)
	}
	if err != nil {
		return preambleError{err}
	}
	return nil
}

func smtpStartTLS(r *textproto.Reader, send func(string) error) error {
	if _, _, err := r.ReadResponse(220); err != nil {
		return fmt.Errorf("greeting: %w", err)
	}
	// .invalid is reserved (RFC 6761): an honest placeholder name for the scanner.
	if err := send("EHLO qscan.invalid"); err != nil {
		return err
	}
	_, msg, err := r.ReadResponse(250)
	if err != nil {
		return fmt.Errorf("EHLO: %w", err)
	}
	if !strings.Contains(strings.ToUpper(msg), "STARTTLS") {
		return fmt.Errorf("server does not advertise STARTTLS")
	}
	if err := send("STARTTLS"); err != nil {
		return err
	}
	if _, _, err := r.ReadResponse(220); err != nil {
		return fmt.Errorf("STARTTLS: %w", err)
	}
	return nil
}

func imapStartTLS(r *textproto.Reader, send func(string) error) error {
	line, err := r.ReadLine()
	if err != nil {
		return fmt.Errorf("greeting: %w", err)
	}
	if !strings.HasPrefix(line, "* OK") {
		return fmt.Errorf("greeting: %q", line)
	}
	if err := send("q1 STARTTLS"); err != nil {
		return err
	}
	for {
		line, err := r.ReadLine()
		if err != nil {
			return fmt.Errorf("STARTTLS: %w", err)
		}
		if strings.HasPrefix(line, "q1 ") {
			if !strings.HasPrefix(line, "q1 OK") {
				return fmt.Errorf("STARTTLS refused: %q", line)
			}
			return nil
		}
	}
}

func pop3StartTLS(r *textproto.Reader, send func(string) error) error {
	line, err := r.ReadLine()
	if err != nil {
		return fmt.Errorf("greeting: %w", err)
	}
	if !strings.HasPrefix(line, "+OK") {
		return fmt.Errorf("greeting: %q", line)
	}
	if err := send("STLS"); err != nil {
		return err
	}
	if line, err = r.ReadLine(); err != nil {
		return fmt.Errorf("STLS: %w", err)
	}
	if !strings.HasPrefix(line, "+OK") {
		return fmt.Errorf("STLS refused: %q", line)
	}
	return nil
}
