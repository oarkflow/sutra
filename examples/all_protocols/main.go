package main

import (
	"fmt"
	"github.com/oarkflow/sutra/definitions"
	"log"
)

func main() {
	all := definitions.All()
	tiers := map[string]int{}
	for _, d := range all {
		if issues := d.Validate(); len(issues) > 0 {
			log.Fatalf("%s invalid: %v", d.Name, issues)
		}
		tiers[d.Tier]++
	}
	fmt.Printf("%d protocol definitions, all valid\n", len(all))
	for t, n := range tiers {
		fmt.Printf("tier %s: %d\n", t, n)
	}
	fmt.Println("first:", all[0].Name, " last:", all[len(all)-1].Name)
	fmt.Println("OK all_protocols")
}
