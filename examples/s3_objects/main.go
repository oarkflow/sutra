package main

import (
	"fmt"
	"github.com/oarkflow/sutra/protocols/s3"
	"io"
	"log"
	"net/http"
	"strings"
)

func main() {
	ln, err := s3.Serve("127.0.0.1:0", nil)
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	base := "http://" + ln.Addr().String()
	req, _ := http.NewRequest("PUT", base+"/media/intro.txt", strings.NewReader("hello sutra"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	resp.Body.Close()
	fmt.Println("PUT status", resp.StatusCode)
	resp, err = http.Get(base + "/media/intro.txt")
	if err != nil {
		log.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	fmt.Printf("GET %d %s\n", resp.StatusCode, b)
	resp, err = http.Get(base + "/media")
	if err != nil {
		log.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	fmt.Printf("LIST contains intro.txt: %v\n", strings.Contains(string(b), "intro.txt"))
	fmt.Println("OK s3_objects")
}
