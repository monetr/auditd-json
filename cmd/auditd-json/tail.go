package main

import (
	"bytes"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/pkg/errors"
)

// readBufferSize is also the longest line we will read. libaudit's
// MAX_AUDIT_MESSAGE_LENGTH is 8970 bytes, plus the enriched fields, so a line
// that fills this can't be a real record.
const readBufferSize = 64 * 1024

// tail follows audit.log across auditd's rotations. auditd rotates by renaming
// audit.log to audit.log.1 (and .1 to .2 and so on) and then creating a new
// audit.log. We keep reading the file we have open until it ends and then find
// the next newer file by looking for where our inode went.
type tail struct {
	path   string
	file   *os.File
	inode  uint64
	offset int64
	buffer []byte
	filled int
	// discarding is true while skipping the rest of a line that was too long,
	// discardStart is where that line started.
	discarding   bool
	discardStart int64
	// rotated is true once the path points at a different file than ours.
	rotated   bool
	lastCheck time.Time
	// missing counts the polls where we could not find our file after a
	// rotation, auditd may have been in the middle of renaming files.
	missing int
	lines   uint64
	log     *slog.Logger
	stats   *stats
}

// lineHandler gets every complete line without its newline. tooLong is true
// for a line that did not fit in the buffer, then line is only its start.
type lineHandler func(line string, start filePosition, tooLong bool) error

type logFile struct {
	path  string
	inode uint64
	size  int64
}

func inodeOf(info fs.FileInfo) uint64 {
	return info.Sys().(*syscall.Stat_t).Ino
}

// listLogFiles returns the audit log and its rotated copies from newest to
// oldest. Rotated copies are numbered from 1 up, but while auditd is renaming
// them there can be a gap. So this only stops after two missing numbers in a
// row. This uses stat instead of reading the directory because our audit rules
// don't record stat calls in the audit log directory from services.
func listLogFiles(path string) ([]logFile, error) {
	var result []logFile
	misses := 0
	for n := 0; misses < 2; n++ {
		name := path
		if n > 0 {
			name = path + "." + strconv.Itoa(n)
		}

		info, err := os.Stat(name)
		if errors.Is(err, fs.ErrNotExist) {
			if n > 0 {
				misses++
			}

			continue
		}

		if err != nil {
			return nil, errors.Wrapf(err, "failed to stat audit log [%s]", name)
		}

		misses = 0
		result = append(result, logFile{
			path:  name,
			inode: inodeOf(info),
			size:  info.Size(),
		})
	}

	return result, nil
}

func indexOfInode(files []logFile, inode uint64) int {
	for i, item := range files {
		if item.inode == inode {
			return i
		}
	}

	return -1
}

// openTail opens the audit log where saved says we left off. saved is nil on
// the first start, then we read the current audit.log from the beginning.
func openTail(
	path string,
	saved *filePosition,
	log *slog.Logger,
	stats *stats,
) (*tail, error) {
	result := &tail{
		path:   path,
		buffer: make([]byte, readBufferSize),
		log:    log,
		stats:  stats,
	}

	if saved == nil {
		log.Info("no saved position, reading the audit log from the start")
		return result, result.open(path, 0)
	}

	files, err := listLogFiles(path)
	if err != nil {
		return nil, err
	}

	index := indexOfInode(files, saved.inode)
	if index < 0 {
		// We were down for longer than auditd keeps its logs around.
		log.Warn(
			"saved position is not in any audit log, starting over at the current file",
			"inode",
			saved.inode,
			"offset",
			saved.offset,
		)
		stats.positionLost++
		return result, result.open(path, 0)
	}

	offset := saved.offset
	if files[index].size < offset {
		log.Warn(
			"audit log is shorter than the saved position, reading it from the start",
			"path",
			files[index].path,
			"offset",
			saved.offset,
		)
		stats.truncations++
		offset = 0
	}

	if err := result.open(files[index].path, offset); err != nil {
		return nil, err
	}

	if result.inode != saved.inode {
		result.file.Close()
		return nil, errors.New(
			"audit log rotated while resuming from the saved position",
		)
	}

	// A saved position is always right after a newline. If it is not then our
	// file was deleted and a newer audit log got its inode.
	if offset > 0 {
		var previous [1]byte
		if _, err := result.file.ReadAt(previous[:], offset-1); err != nil {
			result.file.Close()
			return nil, errors.Wrapf(
				err,
				"failed to read audit log [%s]",
				files[index].path,
			)
		}

		if previous[0] != '\n' {
			log.Warn(
				"saved position is not at the start of a line, starting over at the current file",
				"path",
				files[index].path,
				"offset",
				saved.offset,
			)
			stats.positionLost++
			return result, result.open(path, 0)
		}
	}

	log.Info("resuming from saved position",
		"path", files[index].path,
		"offset", offset,
	)
	return result, nil
}

func (t *tail) open(path string, offset int64) error {
	file, err := os.Open(path)
	if err != nil {
		return errors.Wrapf(err, "failed to open audit log [%s]", path)
	}

	info, err := file.Stat()
	if err != nil {
		file.Close()
		return errors.Wrapf(err, "failed to stat audit log [%s]", path)
	}

	if offset > 0 {
		if _, err := file.Seek(offset, io.SeekStart); err != nil {
			file.Close()
			return errors.Wrapf(err, "failed to seek audit log [%s]", path)
		}
	}

	if t.file != nil {
		t.file.Close()
	}

	t.file = file
	t.inode = inodeOf(info)
	t.offset = offset
	t.filled = 0
	t.discarding = false
	t.rotated = false
	t.missing = 0
	return nil
}

// position is the end of the last complete line handed out.
func (t *tail) position() filePosition {
	offset := t.offset
	if t.discarding {
		// Resuming in the middle of the long line would make its end look like a
		// line of its own.
		offset = t.discardStart
	}

	return filePosition{
		inode:  t.inode,
		offset: offset,
	}
}

// read does one read and hands every complete line to handle. It returns true
// when there was nothing to read, then the caller should wait a bit before
// calling it again.
func (t *tail) read(now time.Time, handle lineHandler) (bool, error) {
	n, err := t.file.Read(t.buffer[t.filled:])
	if n > 0 {
		t.filled += n
		return false, t.split(handle)
	}

	if err != nil && err != io.EOF {
		return false, errors.Wrap(err, "failed to read audit log")
	}

	if t.rotated {
		switched, err := t.next(handle)
		return !switched, err
	}

	if now.Sub(t.lastCheck) >= time.Second {
		t.lastCheck = now
		readAgain, err := t.check()
		if err != nil {
			return false, err
		}

		return !readAgain, nil
	}

	return true, nil
}

func (t *tail) split(handle lineHandler) error {
	start := 0
	for {
		newline := bytes.IndexByte(t.buffer[start:t.filled], '\n')
		if newline < 0 {
			break
		}

		end := start + newline
		if t.discarding {
			t.discarding = false
		} else {
			t.lines++
			position := filePosition{
				inode:  t.inode,
				offset: t.offset + int64(start),
			}
			if err := handle(
				string(t.buffer[start:end]),
				position,
				false,
			); err != nil {
				return err
			}
		}

		start = end + 1
	}

	t.offset += int64(start)
	t.filled = copy(t.buffer, t.buffer[start:t.filled])
	if t.filled == len(t.buffer) {
		if !t.discarding {
			t.lines++
			position := filePosition{
				inode:  t.inode,
				offset: t.offset,
			}
			if err := handle(
				string(t.buffer[:1024]),
				position,
				true,
			); err != nil {
				return err
			}

			t.discarding = true
			t.discardStart = t.offset
		}

		t.offset += int64(t.filled)
		t.filled = 0
	}

	return nil
}

// check looks at the path to see if auditd rotated or truncated the log. It
// returns true when there is something new to read.
func (t *tail) check() (bool, error) {
	info, err := os.Stat(t.path)
	if errors.Is(err, fs.ErrNotExist) {
		// auditd is in the middle of rotating.
		return false, nil
	}

	if err != nil {
		return false, errors.Wrap(err, "failed to stat audit log")
	}

	// auditd could have written more to our file right before it rotated, so
	// it gets read one more time before moving on.
	if inodeOf(info) != t.inode {
		t.rotated = true
		return true, nil
	}

	if info.Size() < t.offset+int64(t.filled) {
		t.log.Warn("audit log was truncated, reading it again from the start")
		t.stats.truncations++
		return true, t.open(t.path, 0)
	}

	return false, nil
}

// next moves on to the next newer log file once ours has been read to the end.
// It returns false when it could not do that yet and should be tried again on
// the next read.
func (t *tail) next(handle lineHandler) (bool, error) {
	files, err := listLogFiles(t.path)
	if err != nil {
		return false, err
	}

	var target logFile
	index := indexOfInode(files, t.inode)
	switch {
	case index < 0:
		current, err := t.file.Stat()
		if err != nil {
			return false, errors.Wrap(err, "failed to stat audit log")
		}

		// If auditd deleted our file for being the oldest then we still read
		// all of it through our descriptor, and every file left is newer. So the
		// oldest one left is next.
		if current.Sys().(*syscall.Stat_t).Nlink == 0 {
			if len(files) == 0 {
				return false, nil
			}

			target = files[len(files)-1]
			break
		}

		t.missing++
		if t.missing < 10 {
			return false, nil
		}

		t.log.Warn(
			"lost track of the audit log after it rotated, starting over at the current file",
			"inode",
			t.inode,
		)
		t.stats.positionLost++
		if err := t.finishFile(handle); err != nil {
			return false, err
		}

		return true, t.open(t.path, 0)
	case index == 0:
		if files[0].path == t.path {
			// We are the current file after all.
			t.rotated = false
			return true, nil
		}

		// The new audit.log isn't there yet.
		return false, nil
	default:
		target = files[index-1]
	}

	file, err := os.Open(target.path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}

	if err != nil {
		return false, errors.Wrapf(
			err,
			"failed to open audit log [%s]",
			target.path,
		)
	}

	info, err := file.Stat()
	if err != nil {
		file.Close()
		return false, errors.Wrapf(
			err,
			"failed to stat audit log [%s]",
			target.path,
		)
	}

	// Make sure the file we opened is still the one right after ours, or the
	// oldest one if ours is gone. If auditd rotated again between listing and
	// opening then the name could point at a different file now.
	files, err = listLogFiles(t.path)
	if err != nil {
		file.Close()
		return false, err
	}

	ours := indexOfInode(files, t.inode)
	theirs := indexOfInode(files, inodeOf(info))
	following := theirs >= 0 && ours == theirs+1
	if ours < 0 {
		following = theirs >= 0 && theirs == len(files)-1
	}

	if !following {
		file.Close()
		return false, nil
	}

	if err := t.finishFile(handle); err != nil {
		file.Close()
		return false, err
	}

	t.file.Close()
	t.file = file
	t.inode = inodeOf(info)
	t.offset = 0
	t.filled = 0
	t.discarding = false
	t.rotated = false
	t.missing = 0
	t.log.Info("following audit log rotation",
		"path", target.path,
	)
	return true, nil
}

// finishFile hands out a last line that has no newline. auditd always ends its
// lines so this should not happen, but the line should not be lost if it does.
func (t *tail) finishFile(handle lineHandler) error {
	if t.filled == 0 || t.discarding {
		return nil
	}

	t.lines++
	line := string(t.buffer[:t.filled])
	position := filePosition{
		inode:  t.inode,
		offset: t.offset,
	}
	t.offset += int64(t.filled)
	t.filled = 0
	return handle(line, position, false)
}

// lag is how many bytes of the file we have open are still unread.
func (t *tail) lag() int64 {
	info, err := t.file.Stat()
	if err != nil {
		return -1
	}

	return info.Size() - t.offset - int64(t.filled)
}

func (t *tail) close() error {
	return errors.Wrap(t.file.Close(), "failed to close audit log")
}
