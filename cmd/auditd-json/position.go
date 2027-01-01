package main

import (
	"encoding/json"
	"io/fs"
	"os"

	"github.com/pkg/errors"
)

type savedPosition struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
}

// loadPosition returns nil when there is no position file yet, like on the
// first start after an install.
func loadPosition(path string) (*filePosition, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, errors.Wrap(err, "failed to read position file")
	}

	var saved savedPosition
	if err := json.Unmarshal(data, &saved); err != nil {
		return nil, errors.Wrap(err, "failed to parse position file")
	}

	return &filePosition{
		inode:  saved.Inode,
		offset: saved.Offset,
	}, nil
}

// savePosition writes the position to a temporary file and renames it over the
// old one, this way a crash leaves either the old position or the new one and
// never half of a file.
func savePosition(path string, position filePosition) error {
	data, err := json.Marshal(savedPosition{
		Inode:  position.inode,
		Offset: position.offset,
	})
	if err != nil {
		return errors.Wrap(err, "failed to encode position")
	}

	temporary := path + ".tmp"
	file, err := os.OpenFile(
		temporary,
		os.O_WRONLY|os.O_CREATE|os.O_TRUNC,
		0600,
	)
	if err != nil {
		return errors.Wrap(err, "failed to create position file")
	}

	if _, err := file.Write(append(data, '\n')); err != nil {
		file.Close()
		return errors.Wrap(err, "failed to write position file")
	}

	if err := file.Sync(); err != nil {
		file.Close()
		return errors.Wrap(err, "failed to sync position file")
	}

	if err := file.Close(); err != nil {
		return errors.Wrap(err, "failed to close position file")
	}

	if err := os.Rename(temporary, path); err != nil {
		return errors.Wrap(err, "failed to replace position file")
	}

	return nil
}
