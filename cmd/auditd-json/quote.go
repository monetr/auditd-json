package main

import (
	"strings"
	"unicode/utf8"
)

// shellJoin will turn argv into a single command line that pastes back into
// bash as the same arguments.
func shellJoin(argv []string) string {
	var builder strings.Builder
	for i, word := range argv {
		if i > 0 {
			builder.WriteByte(' ')
		}

		writeShellWord(&builder, word, i == 0)
	}

	return builder.String()
}

func writeShellWord(builder *strings.Builder, word string, first bool) {
	if word == "" {
		builder.WriteString("''")
		return
	}

	bare := true
	plain := true
	for i := 0; i < len(word); {
		c := word[i]
		if c < utf8.RuneSelf {
			switch {
			case c >= 'a' && c <= 'z',
				c >= 'A' && c <= 'Z',
				c >= '0' && c <= '9':
			case strings.IndexByte("_@%+=:,./-", c) >= 0:
			case c < 0x20 || c == 0x7f:
				bare = false
				plain = false
			default:
				bare = false
			}

			i++
			continue
		}

		r, size := utf8.DecodeRuneInString(word[i:])
		bare = false
		if (r == utf8.RuneError && size == 1) || (r >= 0x80 && r <= 0x9f) {
			plain = false
		}

		i += size
	}

	// bash looks for the command in the first word. There a bare FOO=bar is a
	// variable assignment and time is a reserved word, quoting them keeps them
	// the command name. One case quoting can't fix: bash runs a command that
	// starts with % as fg, even in quotes.
	if bare && first &&
		(strings.IndexByte(word, '=') >= 0 || isReservedWord(word)) {
		bare = false
	}

	switch {
	case bare:
		builder.WriteString(word)
	case plain:
		// Single quotes keep everything literal, a ' in the word has to close
		// the quotes, add a double quoted ' and open them again.
		builder.WriteByte('\'')
		builder.WriteString(strings.ReplaceAll(word, "'", `'"'"'`))
		builder.WriteByte('\'')
	default:
		// Control characters and bytes that are not valid UTF-8 go through
		// bash's $'...' quoting so they are visible and still round trip.
		builder.WriteString("$'")
		for i := 0; i < len(word); {
			c := word[i]
			if c < utf8.RuneSelf {
				switch {
				case c == '\\':
					builder.WriteString(`\\`)
				case c == '\'':
					builder.WriteString(`\'`)
				case c == '\n':
					builder.WriteString(`\n`)
				case c == '\t':
					builder.WriteString(`\t`)
				case c < 0x20 || c == 0x7f:
					writeHexEscape(builder, c)
				default:
					builder.WriteByte(c)
				}

				i++
				continue
			}

			r, size := utf8.DecodeRuneInString(word[i:])
			if (r == utf8.RuneError && size == 1) || (r >= 0x80 && r <= 0x9f) {
				for j := i; j < i+size; j++ {
					writeHexEscape(builder, word[j])
				}
			} else {
				builder.WriteString(word[i : i+size])
			}

			i += size
		}

		builder.WriteByte('\'')
	}
}

// isReservedWord is true for bash's reserved words that are made of characters
// we would leave bare.
//
// See: https://www.gnu.org/software/bash/manual/html_node/Reserved-Words.html
func isReservedWord(word string) bool {
	switch word {
	case "if", "then", "elif", "else", "fi", "time", "for", "in", "until",
		"while", "do", "done", "case", "esac", "coproc", "select", "function":
		return true
	default:
		return false
	}
}

func writeHexEscape(builder *strings.Builder, c byte) {
	builder.WriteString(`\x`)
	builder.WriteByte(hexDigits[c>>4])
	builder.WriteByte(hexDigits[c&0xf])
}
