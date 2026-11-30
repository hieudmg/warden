package wishwire

import (
	"encoding/binary"
	"io"
)

const DBExec = "warden-wish-db-v1"

const endDBResult = ^uint32(0)

func WriteDBRecord(w io.Writer, cells []string) error {
	if err := writeUint32(w, uint32(len(cells))); err != nil {
		return err
	}
	for _, cell := range cells {
		if err := writeUint32(w, uint32(len(cell))); err != nil {
			return err
		}
		for len(cell) > 0 {
			chunk := min(len(cell), 32<<10)
			if _, err := io.WriteString(w, cell[:chunk]); err != nil {
				return err
			}
			cell = cell[chunk:]
		}
	}
	return nil
}

func EndDBResult(w io.Writer) error {
	return writeUint32(w, endDBResult)
}

func ReadDBResult(r io.Reader, maxCols, maxCell uint32) ([]string, [][]string, error) {
	var columns []string
	var rows [][]string
	for {
		var head [4]byte
		if _, err := io.ReadFull(r, head[:]); err != nil {
			return nil, nil, ErrInvalidFrame
		}
		n := binary.BigEndian.Uint32(head[:])
		if n == endDBResult && columns != nil {
			return columns, rows, ReadEnd(r)
		}
		if n > maxCols || (columns != nil && (n == 0 || int(n) != len(columns))) {
			return nil, nil, ErrInvalidFrame
		}
		record := make([]string, n)
		for i := range record {
			cell, err := ReadField(r, maxCell)
			if err != nil {
				return nil, nil, err
			}
			record[i] = string(cell)
		}
		if columns == nil {
			columns = record
		} else {
			rows = append(rows, record)
		}
	}
}

func writeUint32(w io.Writer, n uint32) error {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	_, err := w.Write(b[:])
	return err
}
