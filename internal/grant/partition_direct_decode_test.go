package grant

import (
	"bytes"
	"encoding/json/jsontext"
	"strings"
	"testing"
)

const projectionTestRow = `["sample","key","role_binding",null,"user","id","reader",null,"plant","1",1,null,null,"한글 \"quoted\" \uD83D\uDE80"]`

func TestDecodeProjectionBatchReuse(t *testing.T) {
	var input bytes.Buffer
	dec := jsontext.NewDecoder(&input)
	decode := func(raw string, width, want int) [][]any {
		t.Helper()
		input.Reset()
		input.WriteString(raw)
		dec.Reset(&input)
		rows := make([][]any, width)
		for i := range rows {
			rows[i] = make([]any, 14)
		}
		n, err := decodeProjectionBatch(dec, rows, "sample")
		if err != nil || n != want {
			t.Fatalf("decoded %d rows, want %d: %v", n, want, err)
		}
		return rows[:n]
	}
	first := decode(projectionTestRow, 1, 1)
	second := strings.Replace(strings.Replace(projectionTestRow, `"key"`, `"new"`, 1), ",1,null", ",0,null", 1)
	batch := decode("["+second+","+projectionTestRow+"]", 16, 2)
	if first[0][1] != "key" || first[0][10] != int64(1) || first[0][11] != nil || first[0][13] != `한글 "quoted" 🚀` || batch[0][1] != "new" || batch[0][10] != int64(0) || batch[1][10] != int64(1) {
		t.Fatal("decoder changed values or retained mutable input")
	}
}

func TestDecodeProjectionBatchRejectsInvalid(t *testing.T) {
	const row = projectionTestRow
	change := func(old, new string) string { return strings.Replace(row, old, new, 1) }
	cases := map[string]string{
		"truncated":      row[:len(row)-1],
		"trailing":       row + "null",
		"trailing junk":  row + "!",
		"wrong provider": change("sample", "Sample"),
		"short":          change("null,", ""),
		"long":           change("null,", "null,null,"),
		"non-text":       change(`"key"`, "42"),
		"boolean":        change("null", "true"),
		"nested":         change("null", "[]"),
		"invalid UTF8":   change("key", "k\xffy"),
		"lone surrogate": change("key", `\ud800`),
		"bad escape":     change("key", `\q`),
	}
	for _, allow := range []string{"2", "-1", "1.00000000000000001", "1e0", "true", "null", `"1"`} {
		cases["allow "+allow] = change(",1,null", ","+allow+",null")
	}
	reject := func(name, raw string, width int) {
		t.Helper()
		rows := make([][]any, width)
		for i := range rows {
			rows[i] = make([]any, 14)
		}
		n, err := decodeProjectionBatch(jsontext.NewDecoder(strings.NewReader(raw)), rows, "sample")
		if err == nil || n != 0 {
			t.Errorf("%s: returned %d rows, err=%v", name, n, err)
		}
	}
	for name, raw := range cases {
		reject(name, raw, 1)
		reject("second row "+name, "["+row+","+raw+"]", 16)
	}
	reject("empty group", "[]", 16)
	reject("missing group", row, 16)
	reject("nested group", "[["+row+"]]", 16)
	reject("oversized group", "["+strings.Repeat(row+",", 16)+row+"]", 16)
	reject("trailing value", "["+row+"] null", 16)
}
