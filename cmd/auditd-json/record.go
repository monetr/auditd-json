package main

import (
	"strconv"
	"strings"
	"unsafe"

	"github.com/pkg/errors"
)

type field struct {
	key   string
	value string
	// quoted is true when auditd wrote the value in double quotes, those values
	// are already plain text and never need to be decoded.
	quoted bool
	// nested holds the fields of a { ... } value from the enriched part, like
	// SADDR={ saddr_fam=netlink nlnk-fam=16 nlnk-pid=0 }.
	nested []field
}

type record struct {
	node    string
	kind    string
	id      string
	seconds int64
	millis  int64
	serial  string
	// fields is the raw part of the record, with the contents of msg='...'
	// merged in when it is a key=value list.
	fields []field
	// enriched is everything after the 0x1d separator, auditd's interpretation
	// of the raw fields with uppercase keys.
	enriched []field
	line     string
}

var (
	recordSize = int(unsafe.Sizeof(record{}))
	fieldSize  = int(unsafe.Sizeof(field{}))
)

// memory is about what holding this record costs: the line, which the parsed
// values point into, plus a field for every key=value. A record of one
// character arguments is mostly fields, so the line alone undercounts it
// several times over.
func (r *record) memory() int {
	size := recordSize + len(r.line) + fieldSize*(cap(r.fields)+cap(r.enriched))
	for _, fields := range [][]field{r.fields, r.enriched} {
		for _, item := range fields {
			size += fieldSize * cap(item.nested)
		}
	}

	return size
}

// parseRecord will parse a single line from audit.log. The line looks like
// this, where <GS> is the 0x1d byte that ENRICHED log_format puts before the
// interpreted fields:
//
//	type=SYSCALL msg=audit(1798779962.435:132552): arch=c000003e ... <GS>ARCH=x86_64 ...
func parseRecord(line string) (*record, error) {
	result := &record{
		line: line,
	}

	rest := line
	if strings.HasPrefix(rest, "node=") {
		end := strings.IndexByte(rest, ' ')
		if end < 0 {
			return nil, errors.New("record has a node and nothing else")
		}

		result.node = rest[len("node="):end]
		rest = rest[end+1:]
	}

	if !strings.HasPrefix(rest, "type=") {
		return nil, errors.New("record does not start with a type")
	}

	end := strings.IndexByte(rest, ' ')
	if end < 0 {
		return nil, errors.New("record has a type and nothing else")
	}

	result.kind = rest[len("type="):end]
	rest = rest[end+1:]

	if !strings.HasPrefix(rest, "msg=audit(") {
		return nil, errors.New("record is missing the msg=audit( header")
	}

	rest = rest[len("msg=audit("):]
	end = strings.IndexByte(rest, ')')
	if end < 0 {
		return nil, errors.New(
			"record header is missing the closing parenthesis",
		)
	}

	stamp := rest[:end]
	rest = strings.TrimPrefix(rest[end+1:], ":")
	rest = strings.TrimPrefix(rest, " ")

	{ // Parse 1798779962.435:132552, the serial resets at boot so the whole thing is the Id.
		colon := strings.IndexByte(stamp, ':')
		dot := strings.IndexByte(stamp, '.')
		if colon < 0 || dot < 0 || dot > colon {
			return nil, errors.Errorf("failed to parse audit id [%s]", stamp)
		}

		seconds, err := strconv.ParseInt(stamp[:dot], 10, 64)
		if err != nil {
			return nil, errors.Wrapf(
				err,
				"failed to parse audit id [%s]",
				stamp,
			)
		}

		millis, err := strconv.ParseInt(stamp[dot+1:colon], 10, 64)
		if err != nil {
			return nil, errors.Wrapf(
				err,
				"failed to parse audit id [%s]",
				stamp,
			)
		}

		if _, err := strconv.ParseUint(stamp[colon+1:], 10, 64); err != nil {
			return nil, errors.Wrapf(
				err,
				"failed to parse audit id [%s]",
				stamp,
			)
		}

		// Copied so the Ids kept for spotting late records don't each hold on
		// to their whole line.
		id := strings.Clone(stamp)
		result.id = id
		result.seconds = seconds
		result.millis = millis
		result.serial = id[colon+1:]
	}

	raw, enriched, hasEnriched := strings.Cut(rest, "\x1d")
	fields, text, err := parseFields(raw)
	if err != nil {
		return nil, err
	}

	if len(text) > 0 {
		fields = append(fields, field{
			key:    "text",
			value:  strings.Join(text, " "),
			quoted: true,
		})
	}

	// User space records put their own key=value list inside msg='...'. If
	// that list parses cleanly then its fields get merged into the record,
	// otherwise msg stays as the text it was.
	for i := range fields {
		if fields[i].key != "msg" || !fields[i].quoted {
			continue
		}

		inner, innerText, err := parseFields(fields[i].value)
		if err != nil || len(innerText) > 0 || len(inner) == 0 {
			continue
		}

		merged := make([]field, 0, len(fields)+len(inner))
		merged = append(merged, fields[:i]...)
		for _, item := range inner {
			item.key = decodedFieldKey(item.key, fields)
			merged = append(merged, item)
		}

		merged = append(merged, fields[i+1:]...)
		fields = merged
		break
	}

	result.fields = fields

	if hasEnriched {
		result.enriched, text, err = parseFields(enriched)
		if err != nil {
			return nil, err
		}

		if len(text) > 0 {
			result.enriched = append(result.enriched, field{
				key:    "TEXT",
				value:  strings.Join(text, " "),
				quoted: true,
			})
		}
	}

	return result, nil
}

// decodedFieldKey is used for fields that came out of msg='...'. If the key is
// already used by the outer record, like pid or uid, then it gets a msg_
// prefix.
func decodedFieldKey(key string, outer []field) string {
	for _, item := range outer {
		if item.key == key {
			return "msg_" + key
		}
	}

	return key
}

// parseFields will split a list of key=value pairs. Values can be bare, in
// double quotes, in single quotes (only msg='...' does this) or in braces
// (only the enriched part does this). Words that are not key=value pairs, like
// the text of an SELinux AVC, are returned separately.
func parseFields(input string) ([]field, []string, error) {
	var fields []field
	var text []string
	i := 0
	for i < len(input) {
		if input[i] == ' ' {
			i++
			continue
		}

		start := i
		for i < len(input) && input[i] != '=' && input[i] != ' ' {
			i++
		}

		if i == len(input) || input[i] == ' ' {
			text = append(text, input[start:i])
			continue
		}

		key := input[start:i]
		i++ // Skip the =

		item := field{
			key: key,
		}
		switch {
		case i == len(input) || input[i] == ' ':
			// Empty value, like key= at the end of a record.
		case input[i] == '"':
			end := strings.IndexByte(input[i+1:], '"')
			if end < 0 {
				return nil, nil, errors.Errorf(
					"value for [%s] is missing its closing quote",
					key,
				)
			}

			item.value = input[i+1 : i+1+end]
			item.quoted = true
			i += end + 2
		case input[i] == '\'':
			// The closing quote is the first one followed by a space or the end
			// of the record. Fields inside msg='...' can have quotes of their own
			// but auditd hex encodes anything with a ' in it.
			end := i + 1
			for {
				next := strings.IndexByte(input[end:], '\'')
				if next < 0 {
					return nil, nil, errors.Errorf(
						"value for [%s] is missing its closing quote",
						key,
					)
				}

				end += next
				if end+1 == len(input) || input[end+1] == ' ' {
					break
				}

				end++
			}

			item.value = input[i+1 : end]
			item.quoted = true
			i = end + 1
		case input[i] == '{':
			end := strings.IndexByte(input[i:], '}')
			if end < 0 {
				return nil, nil, errors.Errorf(
					"value for [%s] is missing its closing brace",
					key,
				)
			}

			nested, nestedText, err := parseFields(input[i+1 : i+end])
			if err != nil {
				return nil, nil, err
			}

			if len(nestedText) > 0 {
				nested = append(nested, field{
					key:    "text",
					value:  strings.Join(nestedText, " "),
					quoted: true,
				})
			}

			item.nested = nested
			item.quoted = true
			i += end + 1
		default:
			end := strings.IndexByte(input[i:], ' ')
			if end < 0 {
				end = len(input) - i
			}

			item.value = input[i : i+end]
			i += end
		}

		fields = append(fields, item)
	}

	return fields, text, nil
}
