package sutra_test

import (
	"testing"

	"github.com/oarkflow/sutra/definitions"
	"github.com/oarkflow/sutra/kernel"
	"github.com/oarkflow/sutra/protocols/cbor"
	"github.com/oarkflow/sutra/protocols/modbus"
	"github.com/oarkflow/sutra/protocols/mqtt"
)

func BenchmarkCatalogLoad(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_ = definitions.All()
	}
}

func BenchmarkCheckDefinition(b *testing.B) {
	d, _ := definitions.Get("mqtt")
	for i := 0; i < b.N; i++ {
		if issues := kernel.CheckDefinition(d.Raw); len(issues) != 0 {
			b.Fatal(issues)
		}
	}
}

func BenchmarkMQTTTopicMatch(b *testing.B) {
	for i := 0; i < b.N; i++ {
		if !mqtt.TopicMatch("sensors/+/temp", "sensors/kitchen/temp") {
			b.Fatal("no match")
		}
	}
}

func BenchmarkModbusRTURoundTrip(b *testing.B) {
	pdu := []byte{0x03, 0, 0, 0, 2}
	for i := 0; i < b.N; i++ {
		frame := modbus.EncodeRTU(1, pdu)
		if _, _, err := modbus.DecodeRTU(frame); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCBORRoundTrip(b *testing.B) {
	v := map[string]any{"temp": 24.5, "unit": "C", "seq": uint64(42)}
	for i := 0; i < b.N; i++ {
		enc, err := cbor.Encode(v)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := cbor.Decode(enc); err != nil {
			b.Fatal(err)
		}
	}
}
