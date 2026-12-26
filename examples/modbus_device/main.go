package main

import (
	"fmt"
	"github.com/oarkflow/sutra/protocols/modbus"
	"log"
)

func main() {
	bank := modbus.NewBank()
	ln, err := modbus.ServeBank("127.0.0.1:0", nil, bank)
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	// write via RTU codec round-trip as a sanity check of the serial framing
	frame := modbus.EncodeRTU(1, []byte{0x03, 0, 0, 0, 2})
	unit, pdu, err := modbus.DecodeRTU(frame)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("RTU unit=%d pdu=% x\n", unit, pdu)
	vals, err := modbus.ReadHolding(ln.Addr().String(), 1, 0, 4)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("holding registers[0:4] = %v\n", vals)
	fmt.Println("OK modbus_device")
}
