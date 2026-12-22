package core

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// languages maps the extensions Toerail checks to the family of files that
// can import each other.
var languages = map[string]string{
	".py": "py",
	".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js",
	".ts": "js", ".tsx": "js", ".mts": "js", ".cts": "js",
}

func isCode(p string) bool { return languages[path.Ext(p)] != "" }

// graph maps each file to the files it imports.
type graph map[string][]string

var (
	pyFrom   = regexp.MustCompile(`(?m)^[ \t]*from[ \t]+(\.*)([\w.]*)[ \t]+import[ \t]+(\([^)]*\)|[^\n#;]+)`)
	pyImport = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+([^\n#;]+)`)
	jsImport = regexp.MustCompile(`(?:\bfrom|\bimport|\bimport\s*\(|\brequire\s*\()\s*['"\x60]([^'"\x60\n]+)['"\x60]`)
)

// newGraph reads imports with simple patterns. An import that could mean
// several files counts as all of them: scanning too much is safe, and missing
// a file is not.
func newGraph(files map[string][]byte) graph {
	// A module is found by its path without extension, and an absolute import
	// by any ending of that path, because the import root is unknown.
	exact, suffix := map[string][]string{}, map[string][]string{}
	for p := range files {
		family := languages[path.Ext(p)]
		stem := strings.TrimSuffix(p, path.Ext(p))
		stems := []string{stem}
		if base := path.Base(stem); base == "index" || base == "__init__" {
			stems = append(stems, path.Dir(stem))
		}
		for _, m := range stems {
			exact[family+":"+m] = append(exact[family+":"+m], p)
			for {
				suffix[family+":"+m] = append(suffix[family+":"+m], p)
				_, rest, ok := strings.Cut(m, "/")
				if !ok {
					break
				}
				m = rest
			}
		}
	}

	g := graph{}
	for p, content := range files {
		text := string(content)
		add := func(found []string) { g[p] = append(g[p], found...) }
		if languages[path.Ext(p)] == "py" {
			for _, m := range pyFrom.FindAllStringSubmatch(text, -1) {
				module, table := strings.ReplaceAll(m[2], ".", "/"), suffix
				if m[1] != "" {
					dir := path.Dir(p)
					for range len(m[1]) - 1 {
						dir = path.Dir(dir)
					}
					module, table = path.Join(dir, module), exact
				}
				add(table["py:"+module])
				for _, name := range firstWords(strings.Trim(m[3], "()")) {
					add(table["py:"+path.Join(module, name)])
				}
			}
			for _, m := range pyImport.FindAllStringSubmatch(text, -1) {
				for _, name := range firstWords(m[1]) {
					add(suffix["py:"+strings.ReplaceAll(name, ".", "/")])
				}
			}
			continue
		}
		for _, m := range jsImport.FindAllStringSubmatch(text, -1) {
			spec := m[1]
			if isCode(spec) {
				spec = strings.TrimSuffix(spec, path.Ext(spec))
			}
			if strings.HasPrefix(spec, ".") {
				add(exact["js:"+path.Join(path.Dir(p), spec)])
				continue
			}
			add(suffix["js:"+spec])
			// "@/lib/db", "~/lib/db" and "$lib/db" stand for a folder.
			if first, rest, ok := strings.Cut(spec, "/"); ok && strings.ContainsAny(first[:min(1, len(first))], "@~#$") {
				add(suffix["js:"+rest])
			}
		}
	}
	return g
}

// firstWords splits "a, b as c" into a and b.
func firstWords(list string) []string {
	var names []string
	for item := range strings.SplitSeq(list, ",") {
		if f := strings.Fields(item); len(f) > 0 {
			names = append(names, f[0])
		}
	}
	return names
}

// reach returns the changed files, what they import up to depth levels down,
// and the files that import a changed one. The last group matters when a
// change makes an existing helper unsafe: the data then enters in a caller.
// cut reports whether imports go further down than that.
func (g graph) reach(changed []string, depth int) (files []string, cut bool) {
	in := map[string]bool{}
	next := changed
	for range depth + 1 {
		var imported []string
		for _, p := range next {
			if !in[p] {
				in[p] = true
				imported = append(imported, g[p]...)
			}
		}
		next = imported
	}
	cut = slices.ContainsFunc(next, func(p string) bool { return !in[p] })
	for p, imports := range g {
		if slices.ContainsFunc(imports, func(i string) bool { return slices.Contains(changed, i) }) {
			in[p] = true
		}
	}
	for p := range in {
		files = append(files, p)
	}
	slices.Sort(files)
	return files, cut
}
