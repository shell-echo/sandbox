package egressgateway

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/shell-echo/sandbox/internal/egresscore"
)

const (
	maxDNSMessageBytes = 4 << 10
	dnsResponseTTL     = 30
	dnsIOTimeout       = 5 * time.Second
	maxDNSTCPConns     = 64
)

func (s *Server) serveDNSUDP(ctx context.Context, conn net.PacketConn) error {
	buf := make([]byte, maxDNSMessageBytes+1)
	for {
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if n > maxDNSMessageBytes {
			continue
		}
		resp, ok := s.handleDNSQuery(buf[:n])
		if !ok || len(resp) > maxDNSMessageBytes {
			continue
		}
		if _, err := conn.WriteTo(resp, peer); err != nil {
			return err
		}
	}
}

func (s *Server) serveDNSTCP(ctx context.Context, ln net.Listener, childWG *sync.WaitGroup) error {
	sem := make(chan struct{}, maxDNSTCPConns)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		select {
		case sem <- struct{}{}:
			childWG.Add(1)
			go func(c net.Conn) {
				defer childWG.Done()
				defer func() { <-sem }()
				s.handleDNSTCP(ctx, c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (s *Server) handleDNSTCP(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()
	deadline := time.Now().Add(dnsIOTimeout)
	if parentDeadline, ok := ctx.Deadline(); ok && parentDeadline.Before(deadline) {
		deadline = parentDeadline
	}
	_ = conn.SetDeadline(deadline)

	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return
	}
	length := int(binary.BigEndian.Uint16(header))
	if length == 0 || length > maxDNSMessageBytes {
		return
	}
	req := make([]byte, length)
	if _, err := io.ReadFull(conn, req); err != nil || ctx.Err() != nil {
		return
	}
	resp, ok := s.handleDNSQuery(req)
	if !ok || len(resp) > maxDNSMessageBytes {
		return
	}
	binary.BigEndian.PutUint16(header, uint16(len(resp)))
	_ = writeFull(conn, append(header, resp...))
}

func (s *Server) handleDNSQuery(request []byte) ([]byte, bool) {
	var parser dnsmessage.Parser
	header, err := parser.Start(request)
	if err != nil || header.Response || header.OpCode != 0 {
		return nil, false
	}
	question, err := parser.Question()
	if err != nil {
		return s.buildDNSResponse(header, dnsmessage.Question{}, dnsmessage.RCodeFormatError, false)
	}
	if _, err := parser.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) ||
		!sectionEmpty(parser.AnswerHeader) || !sectionEmpty(parser.AuthorityHeader) || !validAdditionalSection(&parser) {
		return s.buildDNSResponse(header, question, dnsmessage.RCodeFormatError, false)
	}
	rawName := question.Name.String()
	normHost, _ := egresscore.NormalizeHost(rawName)

	if !s.dnsLimiter.Allow() {
		s.emitAudit(egresscore.AuditEvent{
			Proto:    "dns",
			Host:     normHost,
			Port:     DNSPort,
			Decision: egresscore.DecisionQuotaExceeded,
			Reason:   "dns_qps_limit",
		})
		s.recordMetric(egresscore.MetricEvent{
			Kind:     egresscore.MetricDNSQuery,
			Mode:     s.policy.Mode(),
			Proto:    "dns",
			Decision: egresscore.DecisionQuotaExceeded,
			Reason:   "dns_qps_limit",
			Value:    1,
		})
		return s.buildDNSResponse(header, question, dnsmessage.RCodeRefused, false)
	}

	allowed := question.Class == dnsmessage.ClassINET &&
		(question.Type == dnsmessage.TypeA || question.Type == dnsmessage.TypeAAAA) &&
		s.policy.AllowsHost(rawName)
	if !allowed {
		s.emitAudit(egresscore.AuditEvent{
			Proto:    "dns",
			Host:     normHost,
			Port:     DNSPort,
			Decision: egresscore.DecisionDeny,
			Reason:   "policy_denied",
		})
		s.recordMetric(egresscore.MetricEvent{
			Kind:     egresscore.MetricDNSQuery,
			Mode:     s.policy.Mode(),
			Proto:    "dns",
			Decision: egresscore.DecisionDeny,
			Reason:   "policy_denied",
			Value:    1,
		})
		return s.buildDNSResponse(header, question, dnsmessage.RCodeRefused, false)
	}
	s.recordMetric(egresscore.MetricEvent{
		Kind:     egresscore.MetricDNSQuery,
		Mode:     s.policy.Mode(),
		Proto:    "dns",
		Decision: egresscore.DecisionAllow,
		Reason:   "policy_match",
		Value:    1,
	})
	return s.buildDNSResponse(header, question, dnsmessage.RCodeSuccess, question.Type == dnsmessage.TypeA)
}

func validAdditionalSection(parser *dnsmessage.Parser) bool {
	header, err := parser.AdditionalHeader()
	if errors.Is(err, dnsmessage.ErrSectionDone) {
		return true
	}
	if err != nil || header.Type != dnsmessage.TypeOPT || header.Name.String() != "." ||
		uint16(header.Class) < 512 || uint16(header.Class) > maxDNSMessageBytes ||
		header.TTL & ^uint32(0x8000) != 0 {
		return false
	}
	if _, err := parser.OPTResource(); err != nil {
		return false
	}
	return sectionEmpty(parser.AdditionalHeader)
}

func sectionEmpty(next func() (dnsmessage.ResourceHeader, error)) bool {
	_, err := next()
	return errors.Is(err, dnsmessage.ErrSectionDone)
}

func (s *Server) buildDNSResponse(request dnsmessage.Header, question dnsmessage.Question, rcode dnsmessage.RCode, answer bool) ([]byte, bool) {
	header := dnsmessage.Header{
		ID:                 request.ID,
		Response:           true,
		OpCode:             request.OpCode,
		Authoritative:      true,
		RecursionDesired:   request.RecursionDesired,
		RecursionAvailable: false,
		RCode:              rcode,
	}
	builder := dnsmessage.NewBuilder(nil, header)
	builder.EnableCompression()
	if err := builder.StartQuestions(); err != nil {
		return nil, false
	}
	if question.Name.Length != 0 {
		if err := builder.Question(question); err != nil {
			return nil, false
		}
	}
	if answer {
		addr := net.ParseIP(s.cfg.EffectiveAdvertisedAddress()).To4()
		if len(addr) != net.IPv4len || builder.StartAnswers() != nil {
			return nil, false
		}
		var v4 [4]byte
		copy(v4[:], addr)
		if err := builder.AResource(dnsmessage.ResourceHeader{
			Name:  question.Name,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
			TTL:   dnsResponseTTL,
		}, dnsmessage.AResource{A: v4}); err != nil {
			return nil, false
		}
	}
	resp, err := builder.Finish()
	return resp, err == nil
}
