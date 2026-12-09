package render

import (
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"
)

// Node is one line of a hierarchical breakdown: a label, a value, optional
// child nodes, and whether the node is hidden unless verbose output is requested.
type Node struct {
	Label, Value string
	Children     []Node
	Detail       bool
}

// Leaf returns a Node with no children.
func Leaf(label, value string) Node { return Node{Label: label, Value: value} }

// Detailed marks n as verbose-only detail.
func Detailed(n Node) Node {
	n.Detail = true
	return n
}

// Details marks every node in ns as verbose-only detail.
func Details(ns ...Node) []Node {
	for i := range ns {
		ns[i].Detail = true
	}
	return ns
}

// WriteTree renders nodes as a two-column aligned table, omitting detail nodes
// when verbose is false and noting how many lines were hidden.
func WriteTree(w io.Writer, nodes []Node, verbose bool) error {
	s := NewSheet(w)
	s.Header("field", "value")
	hidden := 0
	var count func(n Node) int
	count = func(n Node) int {
		c := 1
		for _, child := range n.Children {
			c += count(child)
		}
		return c
	}
	var walk func(ns []Node, depth int)
	walk = func(ns []Node, depth int) {
		for _, n := range ns {
			if n.Detail && !verbose {
				hidden += count(n)
				continue
			}
			s.Row(strings.Repeat("  ", depth)+n.Label, n.Value)
			walk(n.Children, depth+1)
		}
	}
	walk(nodes, 0)
	if err := s.Flush(); err != nil {
		return err
	}
	if hidden > 0 {
		_, err := fmt.Fprintf(w, "\n--verbose shows %d more lines\n", hidden)
		return err
	}
	return nil
}

// HexOf encodes b in uppercase hex, or returns "-" when empty.
func HexOf(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

// IsZero reports whether every byte in b is zero (or b is empty).
func IsZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// DateOf formats t as YYYY-MM-DD, or "-" if zero.
func DateOf(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format(time.DateOnly)
}
