package main

import (
	"fmt"
	"github.com/oarkflow/sutra/protocols/mqtt"
	"log"
	"time"
)

func main() {
	ln, err := mqtt.Serve("127.0.0.1:0", nil)
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	sub, err := mqtt.Dial(addr, "subscriber")
	if err != nil {
		log.Fatal(err)
	}
	defer sub.Close()
	msgs, err := sub.Subscribe("sensors/+/temp")
	if err != nil {
		log.Fatal(err)
	}
	pub, err := mqtt.Dial(addr, "publisher")
	if err != nil {
		log.Fatal(err)
	}
	defer pub.Close()
	if err := pub.Publish("sensors/kitchen/temp", []byte("24.5"), 1, false); err != nil {
		log.Fatal(err)
	}
	select {
	case m := <-msgs:
		fmt.Printf("received %s = %s\n", m.Topic, m.Payload)
	case <-time.After(3 * time.Second):
		log.Fatal("timeout")
	}
	fmt.Println("OK mqtt_pubsub")
}
