package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// module writes a module's release BASE, found in the module proxy folder
// FROM, as the release VERSION into the proxy folder TO: the lab's stand-in
// for a newer release that nobody published. It prints the two lines that
// a go.sum holds for it. Every file of a module's zip is under
// MODULE@VERSION/, so the copy differs in that prefix, and in one more file
// when its name and content are given.
func module(from, base, to, version string, extra []string) {
	in, err := zip.OpenReader(filepath.Join(from, base+".zip"))
	must(err)
	defer in.Close()
	files := map[string][]byte{}
	path := ""
	for _, f := range in.File {
		module, name, found := strings.Cut(f.Name, "@"+base+"/")
		want(found, "the file %s of %s.zip is not under MODULE@%s/", f.Name, base, base)
		path = module
		src, err := f.Open()
		must(err)
		files[path+"@"+version+"/"+name], err = io.ReadAll(src)
		must(err)
		must(src.Close())
	}
	want(path != "", "%s.zip in %s is empty", base, from)
	if len(extra) == 2 {
		files[path+"@"+version+"/"+extra[0]] = []byte(extra[1])
	}
	var packed bytes.Buffer
	w := zip.NewWriter(&packed)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		dst, err := w.Create(name)
		must(err)
		_, err = dst.Write(files[name])
		must(err)
	}
	must(w.Close())
	mod, err := os.ReadFile(filepath.Join(from, base+".mod"))
	must(err)
	info, err := os.ReadFile(filepath.Join(from, base+".info"))
	must(err)
	for suffix, content := range map[string][]byte{
		".zip": packed.Bytes(), ".mod": mod, ".info": bytes.ReplaceAll(info, []byte(base), []byte(version)),
	} {
		must(os.WriteFile(filepath.Join(to, version+suffix), content, 0o644))
	}
	fmt.Printf("%s %s %s\n%s %s/go.mod %s\n", path, version, h1(files), path, version, h1(map[string][]byte{"go.mod": mod}))
}

// h1 is the hash by which go.sum and Go's checksum database know a module's
// files: the SHA-256 of one line per file, in the order of the names, that
// holds the file's SHA-256 and its name.
func h1(files map[string][]byte) string {
	lines := sha256.New()
	for _, name := range slices.Sorted(maps.Keys(files)) {
		fmt.Fprintf(lines, "%x  %s\n", sha256.Sum256(files[name]), name)
	}
	return "h1:" + base64.StdEncoding.EncodeToString(lines.Sum(nil))
}
