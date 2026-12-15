package store

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
)

// Only the objects used by policy repositories are materialized. Limit
// inflated objects and chain depth independently of untrusted size fields.
const maxObject = 128 << 20

var errGit = errors.New("invalid git object or pack")

type gitObject struct {
	kind string
	data []byte
}
type packFile struct {
	file *os.File
	end  int64
	ids  map[int64]string
}
type location struct {
	pack   *packFile
	offset int64
}
type gitReader struct {
	root   string
	packed map[string]location
	packs  []*packFile
}

func (r *gitReader) close() {
	for _, p := range r.packs {
		p.file.Close()
	}
}

func validChecksum(data, expected []byte) bool {
	sum := sha1.Sum(data)
	return bytes.Equal(sum[:], expected)
}

// The v2 index has a fan-out table, sorted names, CRCs, offsets and
// optional 64-bit offsets. The last two SHA-1s identify pack and index.
func (r *gitReader) addPack(base string) error {
	idx, err := ReadFile(r.root, base+".idx")
	if err != nil {
		return err
	}
	const start = 8 + 256*4
	be := binary.BigEndian
	if len(idx) < start+40 || string(idx[:4]) != "\xfftOc" || be.Uint32(idx[4:]) != 2 || !validChecksum(idx[:len(idx)-20], idx[len(idx)-20:]) {
		return errGit
	}
	n := int(be.Uint32(idx[start-4:]))
	if n < 0 || n > (len(idx)-start-40)/28 {
		return errGit
	}
	large := idx[start+n*28 : len(idx)-40]
	f, err := OpenFile(r.root, base+".pack")
	if err != nil {
		return err
	}
	p := &packFile{file: f, ids: make(map[int64]string)}
	r.packs = append(r.packs, p)
	st, err := f.Stat()
	if err != nil {
		return err
	}
	p.end = st.Size() - 20
	var h [12]byte
	if _, err = f.ReadAt(h[:], 0); err != nil || p.end < 12 || string(h[:4]) != "PACK" || be.Uint32(h[4:]) != 2 || int(be.Uint32(h[8:])) != n {
		return errGit
	}
	hash := sha1.New()
	if _, err = io.CopyN(hash, f, p.end); err != nil {
		return err
	}
	var trailer [20]byte
	if _, err = f.ReadAt(trailer[:], p.end); err != nil || !bytes.Equal(trailer[:], hash.Sum(nil)) || !bytes.Equal(trailer[:], idx[len(idx)-40:len(idx)-20]) {
		return errGit
	}
	for i := 0; i < n; i++ {
		id := hex.EncodeToString(idx[start+i*20 : start+(i+1)*20])
		off := int64(be.Uint32(idx[start+n*24+i*4:]))
		if off >= 1<<31 {
			pos := (off & 0x7fffffff) * 8
			if pos+8 > int64(len(large)) {
				return errGit
			}
			off = int64(be.Uint64(large[pos:]))
		}
		if off < 12 || off >= p.end || p.ids[off] != "" {
			return errGit
		}
		p.ids[off] = id
		r.packed[id] = location{p, off}
	}
	return nil
}

func inflate(src io.Reader, size int64) ([]byte, error) {
	if size < 0 || size > maxObject+64 {
		return nil, errGit
	}
	z, err := zlib.NewReader(src)
	if err != nil {
		return nil, err
	}
	defer z.Close()
	data, err := io.ReadAll(io.LimitReader(z, size+1))
	if err != nil || int64(len(data)) > size {
		return nil, errGit
	}
	return data, nil
}

func (r *gitReader) object(id string, depth int) (gitObject, error) {
	var obj gitObject
	if depth > 128 || !fullID.MatchString(id) {
		return obj, errGit
	}
	var err error
	if loc, ok := r.packed[id]; ok {
		obj, err = r.unpack(loc, depth)
		if err != nil {
			return obj, err
		}
	} else {
		f, e := OpenFile(r.root, ".git/objects/"+id[:2]+"/"+id[2:])
		if errors.Is(e, fs.ErrNotExist) {
			return obj, fmt.Errorf("missing git object %s", id)
		}
		if e != nil {
			return obj, e
		}
		defer f.Close()
		raw, e := inflate(f, maxObject+64)
		if e != nil {
			return obj, e
		}
		header, data, ok := bytes.Cut(raw, []byte{0})
		kind, size, _ := bytes.Cut(header, []byte(" "))
		if !ok || string(size) != strconv.Itoa(len(data)) {
			return obj, errGit
		}
		obj = gitObject{string(kind), data}
	}
	hash := sha1.New()
	fmt.Fprintf(hash, "%s %d\x00", obj.kind, len(obj.data))
	hash.Write(obj.data)
	if hex.EncodeToString(hash.Sum(nil)) != id {
		return gitObject{}, errGit
	}
	return obj, nil
}

func (r *gitReader) unpack(loc location, depth int) (gitObject, error) {
	var obj gitObject
	src := io.NewSectionReader(loc.pack.file, loc.offset, loc.pack.end-loc.offset)
	var b [1]byte
	if _, err := io.ReadFull(src, b[:]); err != nil {
		return obj, err
	}
	kind := (b[0] >> 4) & 7
	size := int64(b[0] & 15)
	for shift := 4; b[0]&128 != 0; shift += 7 {
		if _, err := io.ReadFull(src, b[:]); err != nil || shift > 32 {
			return obj, errGit
		}
		size |= int64(b[0]&127) << shift
	}
	if size > maxObject {
		return obj, errGit
	}
	var base string
	switch kind {
	case 1, 2, 3:
		obj.kind = []string{"", "commit", "tree", "blob"}[kind]
	case 6: // OFS_DELTA uses a biased big-endian distance, not a size varint.
		var distance int64
		for {
			if _, err := io.ReadFull(src, b[:]); err != nil || distance > 1<<55 {
				return obj, errGit
			}
			distance = distance<<7 | int64(b[0]&127)
			if b[0]&128 == 0 {
				break
			}
			distance++
		}
		if distance <= 0 || distance > loc.offset {
			return obj, errGit
		}
		base = loc.pack.ids[loc.offset-distance]
		if base == "" {
			return obj, errGit
		}
	case 7:
		var id [20]byte
		if _, err := io.ReadFull(src, id[:]); err != nil {
			return obj, err
		}
		base = hex.EncodeToString(id[:])
	default:
		return obj, errGit
	}
	data, err := inflate(src, size)
	if err != nil || int64(len(data)) != size {
		return obj, errGit
	}
	if base == "" {
		obj.data = data
		return obj, nil
	}
	parent, err := r.object(base, depth+1)
	if err != nil {
		return obj, err
	}
	obj.kind = parent.kind
	obj.data, err = applyDelta(parent.data, data)
	return obj, err
}

func applyDelta(base, delta []byte) ([]byte, error) {
	src := bytes.NewReader(delta)
	before, err := binary.ReadUvarint(src)
	if err != nil || before != uint64(len(base)) {
		return nil, errGit
	}
	after, err := binary.ReadUvarint(src)
	if err != nil || after > maxObject {
		return nil, errGit
	}
	var result []byte
	for src.Len() > 0 {
		op, _ := src.ReadByte()
		if op == 0 {
			return nil, errGit
		}
		if op&128 == 0 {
			n := int(op)
			if n > src.Len() || len(result)+n > int(after) {
				return nil, errGit
			}
			pos := len(delta) - src.Len()
			result = append(result, delta[pos:pos+n]...)
			src.Seek(int64(n), io.SeekCurrent)
			continue
		}
		// Copy instructions encode only nonzero offset/length bytes.
		var fields [8]byte
		for i := 0; i < 7; i++ {
			if op&(1<<i) != 0 {
				if fields[i], err = src.ReadByte(); err != nil {
					return nil, errGit
				}
			}
		}
		offset := int64(binary.LittleEndian.Uint32(fields[:4]))
		size := int64(binary.LittleEndian.Uint32(fields[4:]))
		if size == 0 {
			size = 65536
		}
		if offset+size > int64(len(base)) || int64(len(result))+size > int64(after) {
			return nil, errGit
		}
		result = append(result, base[offset:offset+size]...)
	}
	if uint64(len(result)) != after {
		return nil, errGit
	}
	return result, nil
}
