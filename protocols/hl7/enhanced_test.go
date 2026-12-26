package hl7

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// MSH-15=AL, MSH-16=AL enhanced-mode message with repeating PID-3/PID-13.
const adtEnhanced = "MSH|^~\\&|SENDAPP|SENDFAC|RECVAPP|RECVFAC|20261225225300||ADT^A01|MSG200|P|2.5|||AL|AL\r" +
	"PID|1||111^^^HOSP^MR~222^^^HOSP^SS||DOE^JOHN||19800101|M|||1 Main St^^Springfield^IL~2 Oak Ave^^Shelbyville^IL||555-1212~555-3434\r" +
	"OBX|1|ST|NOTE||a&b^c\rOBX|2|ST|NOTE||second\r"

func TestEnhancedAckRules(t *testing.T) {
	m, err := Parse(adtEnhanced)
	if err != nil {
		t.Fatal(err)
	}
	if !m.EnhancedAckRequested() || m.AcceptAckType() != "AL" || m.ApplicationAckType() != "AL" {
		t.Fatalf("MSH-15/16 = %q/%q", m.AcceptAckType(), m.ApplicationAckType())
	}
	if !m.ShouldSendAcceptAck("CA") || !m.ShouldSendApplicationAck("AA") || !m.ShouldSendApplicationAck("AE") {
		t.Fatal("AL should always ack")
	}
	ca, err := BuildEnhancedACK(m, AckCommitAccept, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ca, "MSA|CA|MSG200") || !strings.Contains(ca, "||ACK^A01^ACK|MSG200-ACK|") {
		t.Fatalf("CA ack = %q", ca)
	}
	ce, err := BuildEnhancedACK(m, AckCommitError, "bad|pipe")
	if err != nil || !strings.Contains(ce, "MSA|CE|MSG200") || !strings.Contains(ce, "ERR|||207^") || !strings.Contains(ce, "bad pipe") {
		t.Fatalf("CE ack = %q, %v", ce, err)
	}
	if _, err := BuildEnhancedACK(m, "AA", ""); err == nil {
		t.Fatal("AA accepted as enhanced ack code")
	}
	if !IsEnhancedAckCode("CR") || IsEnhancedAckCode("AA") || !IsApplicationAckCode("AR") {
		t.Fatal("ack code classification wrong")
	}
	// ER/SU/NE rules and original mode.
	orig, _ := Parse(adt)
	if orig.EnhancedAckRequested() || orig.ShouldSendAcceptAck("CA") || !orig.ShouldSendApplicationAck("AE") {
		t.Fatal("original mode rules wrong")
	}
	er, _ := Parse(strings.Replace(adtEnhanced, "AL|AL", "ER|SU", 1))
	if er.ShouldSendAcceptAck("CA") || !er.ShouldSendAcceptAck("CE") || !er.ShouldSendAcceptAck("CR") ||
		!er.ShouldSendApplicationAck("AA") || er.ShouldSendApplicationAck("AE") {
		t.Fatal("ER/SU rules wrong")
	}
	ne, _ := Parse(strings.Replace(adtEnhanced, "AL|AL", "AL|NE", 1))
	if !ne.ShouldSendAcceptAck("CA") || ne.ShouldSendApplicationAck("AA") {
		t.Fatal("AL/NE rules wrong")
	}
}

func TestRepeatingFields(t *testing.T) {
	m, err := Parse(adtEnhanced)
	if err != nil {
		t.Fatal(err)
	}
	if got := m.GetRepetitions("PID", 3); len(got) != 2 || got[0] != "111^^^HOSP^MR" || got[1] != "222^^^HOSP^SS" {
		t.Fatalf("PID-3 repetitions = %v", got)
	}
	if m.RepetitionCount("PID", 13) != 2 || m.GetRepetition("PID", 13, 2) != "555-3434" ||
		m.GetRepetition("PID", 13, 3) != "" || m.RepetitionCount("PID", 99) != 0 {
		t.Fatal("repetition access wrong")
	}
	if got := m.GetComponent("PID", 3, 2, 5); got != "SS" {
		t.Fatalf("PID-3[2].5 = %q", got)
	}
	if got := m.GetComponent("PID", 11, 1, 3); got != "Springfield" {
		t.Fatalf("PID-11[1].3 = %q", got)
	}
	if got := m.GetSubcomponent("OBX", 5, 1, 1, 2); got != "b" {
		t.Fatalf("OBX-5.1.2 = %q", got)
	}
	// MSH-2 contains '~' but is not a repeating field.
	if got := m.GetRepetitions("MSH", 2); len(got) != 1 || got[0] != `^~\&` {
		t.Fatalf("MSH-2 repetitions = %v", got)
	}
	if got := m.GetAll("OBX", 5); len(got) != 2 || got[1] != "second" {
		t.Fatalf("OBX-5 all = %v", got)
	}
	if len(m.SegmentsNamed("OBX")) != 2 {
		t.Fatal("SegmentsNamed wrong")
	}
}

func TestBatchRoundTrip(t *testing.T) {
	raw := "FHS|^~\\&|SENDAPP|SENDFAC|RECVAPP|RECVFAC|20261225225300||FILE1||FCTL1\r" +
		"BHS|^~\\&|SENDAPP|SENDFAC|RECVAPP|RECVFAC|20261225225300||BATCH1||BCTL1\r" +
		adt + strings.Replace(adt, "MSG123", "MSG124", 1) +
		"BTS|2|two messages\r" +
		"BHS|^~\\&|SENDAPP|SENDFAC|RECVAPP|RECVFAC|20261225225300||BATCH2||BCTL2\r" +
		strings.Replace(adt, "MSG123", "MSG125", 1) +
		"BTS|1|\rFTS|2|done\r"
	fb, err := ParseBatch(raw)
	if err != nil {
		t.Fatal(err)
	}
	if fb.Header.ControlID != "FCTL1" || fb.Header.SendingApp != "SENDAPP" || fb.TrailerBatchCount != 2 ||
		len(fb.Batches) != 2 || len(fb.Batches[0].Messages) != 2 ||
		fb.Batches[0].Header.ControlID != "BCTL1" || fb.Batches[0].TrailerMessageCount != 2 ||
		fb.Batches[1].Messages[0].ControlID() != "MSG125" {
		t.Fatalf("batch = %+v", fb)
	}
	enc, err := EncodeBatch(fb)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseBatch(enc)
	if err != nil {
		t.Fatalf("reparse encoded batch: %v\n%s", err, enc)
	}
	if len(back.Batches) != 2 || back.Batches[0].Messages[1].ControlID() != "MSG124" ||
		!strings.Contains(enc, "BTS|2|") || !strings.Contains(enc, "FTS|2|") {
		t.Fatalf("round trip = %+v\n%s", back, enc)
	}
	// Count mismatches and structural errors are rejected.
	for name, bad := range map[string]string{
		"bts count":  strings.Replace(raw, "BTS|2|", "BTS|3|", 1),
		"fts count":  strings.Replace(raw, "FTS|2|", "FTS|1|", 1),
		"no fts":     strings.Replace(raw, "FTS|2|done\r", "", 1),
		"no fhs":     strings.Replace(raw, "FHS|", "XXX|", 1),
		"open batch": strings.Replace(raw, "BTS|2|two messages\r", "", 1),
	} {
		if _, err := ParseBatch(bad); err == nil {
			t.Errorf("%s: malformed batch accepted", name)
		}
	}
}

func TestEnhancedAckOverWire(t *testing.T) {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return kernel.OKReply(nil), nil
	})
	ln, err := Serve("127.0.0.1:0", h)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(Frame(adtEnhanced)); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	ca, err := ReadFrame(r)
	if err != nil || !strings.Contains(ca, "MSA|CA|MSG200") {
		t.Fatalf("accept ack = %q, %v", ca, err)
	}
	aa, err := ReadFrame(r)
	if err != nil || !strings.Contains(aa, "MSA|AA|MSG200") {
		t.Fatalf("application ack = %q, %v", aa, err)
	}
	// MSH-16=NE: only the CA comes back; a following original-mode
	// message on the same connection proves no AA was queued.
	neMsg := strings.Replace(adtEnhanced, "AL|AL", "AL|NE", 1)
	neMsg = strings.Replace(neMsg, "MSG200", "MSG201", 1)
	if _, err := conn.Write(Frame(neMsg)); err != nil {
		t.Fatal(err)
	}
	ca, err = ReadFrame(r)
	if err != nil || !strings.Contains(ca, "MSA|CA|MSG201") {
		t.Fatalf("NE accept ack = %q, %v", ca, err)
	}
	if _, err := conn.Write(Frame(adt)); err != nil {
		t.Fatal(err)
	}
	aa, err = ReadFrame(r)
	if err != nil || !strings.Contains(aa, "MSA|AA|MSG123") {
		t.Fatalf("post-NE ack = %q, %v (stray AA queued?)", aa, err)
	}
}
