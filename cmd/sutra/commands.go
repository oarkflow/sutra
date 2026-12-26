package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"github.com/oarkflow/sutra/definitions"
	"github.com/oarkflow/sutra/kernel"
)

// cmdNew scaffolds a new protocol definition from a recipe. It NEVER
// overwrites: if any target file exists it refuses and writes nothing.
func cmdNew(args []string, stdout, stderr io.Writer) int {
	// sutra new protocol <name> --recipe <r> [--dir <dir>]
	if len(args) < 2 || args[0] != "protocol" {
		fmt.Fprintln(stderr, "usage: sutra new protocol <name> --recipe <recipe> [--dir <dir>]")
		return 2
	}
	name := args[1]
	recipeName, dir := "", "."
	for i := 2; i < len(args); i++ {
		switch args[i] {
		case "--recipe":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "sutra: --recipe needs a value")
				return 2
			}
			recipeName = args[i+1]
			i++
		case "--dir":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "sutra: --dir needs a value")
				return 2
			}
			dir = args[i+1]
			i++
		default:
			fmt.Fprintf(stderr, "sutra: unknown flag %q\n", args[i])
			return 2
		}
	}
	if recipeName == "" {
		fmt.Fprintln(stderr, "sutra: --recipe is required (see: sutra recipes)")
		return 2
	}
	recipe, ok := kernel.GetRecipe(recipeName)
	if !ok {
		fmt.Fprintf(stderr, "sutra: unknown recipe %q (see: sutra recipes)\n", recipeName)
		return 2
	}
	text, err := recipe.Render(name)
	if err != nil {
		fmt.Fprintf(stderr, "sutra: %v\n", err)
		return 2
	}
	def, err := kernel.ParseDefinition(text)
	if err != nil || len(def.ValidateFull()) > 0 {
		fmt.Fprintf(stderr, "sutra: rendered definition invalid: %v %v\n", err, def.ValidateFull())
		return 1
	}
	files := map[string]string{
		name + ".bcl": text,
		"README.md": "# " + name + "\n\nScaffolded from recipe `" + recipeName +
			"` (" + recipe.Description + ").\n\n```bash\nsutra check " + name +
			".bcl\nsutra compile " + name + ".bcl " + name + " > adapter.go\nsutra simulate " + name + ".bcl\n```\n",
	}
	// Refuse if anything exists — check all before writing any.
	for fname := range files {
		path := filepath.Join(dir, fname)
		if _, err := os.Stat(path); err == nil {
			fmt.Fprintf(stderr, "sutra: refusing to overwrite existing %s\n", path)
			return 1
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fmt.Fprintf(stderr, "sutra: %v\n", err)
		return 1
	}
	for fname, content := range files {
		path := filepath.Join(dir, fname)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			fmt.Fprintf(stderr, "sutra: %v\n", err)
			return 1
		}
		if _, err := f.WriteString(content); err != nil {
			f.Close()
			fmt.Fprintf(stderr, "sutra: %v\n", err)
			return 1
		}
		f.Close()
		fmt.Fprintf(stdout, "created %s\n", path)
	}
	return 0
}

func loadDefinition(arg string) (*kernel.Definition, error) {
	if d, ok := definitions.Get(arg); ok {
		return d, nil
	}
	raw, err := os.ReadFile(arg)
	if err != nil {
		return nil, err
	}
	return kernel.ParseDefinition(string(raw))
}

// cmdSimulate runs the definition's session state machine virtually.
func cmdSimulate(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprintln(stderr, "usage: sutra simulate <protocol|file.bcl> [event...]")
		return 2
	}
	d, err := loadDefinition(args[0])
	if err != nil {
		fmt.Fprintf(stderr, "sutra: %v\n", err)
		return 1
	}
	steps, err := kernel.Simulate(d, args[1:])
	if err != nil {
		fmt.Fprintf(stderr, "sutra: %v\n", err)
		return 1
	}
	failed := 0
	for _, st := range steps {
		if st.Err != nil {
			failed++
			fmt.Fprintf(stdout, "%s --%s--> ERROR %v\n", st.From, st.Event, st.Err)
		} else {
			fmt.Fprintf(stdout, "%s --%s--> %s\n", st.From, st.Event, st.To)
		}
	}
	fmt.Fprintf(stdout, "simulate %s: %d steps, %d illegal\n", d.Name, len(steps), failed)
	if failed > 0 && len(args) > 1 {
		return 1
	}
	return 0
}

// cmdFuzz grammar-fuzzes a definition file.
func cmdFuzz(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 || len(args) > 2 {
		fmt.Fprintln(stderr, "usage: sutra fuzz <file.bcl> [rounds]")
		return 2
	}
	rounds := 1000
	if len(args) == 2 {
		n, err := strconv.Atoi(args[1])
		if err != nil || n <= 0 {
			fmt.Fprintf(stderr, "sutra: bad rounds %q\n", args[1])
			return 2
		}
		rounds = n
	}
	raw, err := os.ReadFile(args[0])
	if err != nil {
		// Allow catalog protocol names too.
		if d, ok := definitions.Get(args[0]); ok {
			raw = []byte(d.Raw)
		} else {
			fmt.Fprintf(stderr, "sutra: %v\n", err)
			return 1
		}
	}
	panics, accepted := kernel.FuzzDefinition(string(raw), rounds)
	fmt.Fprintf(stdout, "fuzz %s: %d rounds, %d panics, %d mutations still valid\n",
		args[0], rounds, panics, accepted)
	if panics > 0 {
		return 1
	}
	return 0
}
