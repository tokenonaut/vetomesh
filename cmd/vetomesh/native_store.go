package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/tokenonaut/vetomesh/internal/exporters"
	"github.com/tokenonaut/vetomesh/pkg/plugin"
)

func nativeObjectName(digest string) (string, error) {
	value, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(value) != 64 {
		return "", errors.New("invalid native digest")
	}
	raw, err := hex.DecodeString(value)
	if err != nil || hex.EncodeToString(raw) != value {
		return "", errors.New("invalid native digest")
	}
	return "sha256-" + value, nil
}

func openNativeStore(path string) (*os.Root, error) {
	safePath, err := exportFilePath(path)
	if err != nil {
		return nil, err
	}
	return os.OpenRoot(safePath)
}

func restoreNative(store, digest string) ([]byte, error) {
	name, err := nativeObjectName(digest)
	if err != nil {
		return nil, err
	}
	root, err := openNativeStore(store)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return readNativeObject(root, name, digest)
}

func readNativeObject(root *os.Root, name, digest string) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > plugin.MaxEnvelopeBytes {
		return nil, errors.New("invalid native content object")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|exportOpenFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) || info.Size() != opened.Size() {
		return nil, errors.New("native content object changed")
	}
	raw, err := io.ReadAll(io.LimitReader(f, plugin.MaxEnvelopeBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) != opened.Size() || exporters.Reference(raw, "").Digest != digest {
		return nil, errors.New("native content digest mismatch")
	}
	return raw, nil
}

func retainNative(store, digest string, raw []byte) error {
	name, err := nativeObjectName(digest)
	if err != nil {
		return err
	}
	root, err := openNativeStore(store)
	if err != nil {
		return err
	}
	defer root.Close()
	existing, err := readNativeObject(root, name, digest)
	if err == nil {
		if !bytes.Equal(existing, raw) {
			return errors.New("native content differs from existing object")
		}
		return syncNativeStore(root)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	pending := ".native-" + rand.Text()
	f, err := root.OpenFile(pending, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(pending)
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	// Link publishes the completed object without replacing a competing writer.
	if err := root.Link(pending, name); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		existing, err := readNativeObject(root, name, digest)
		if err != nil || !bytes.Equal(existing, raw) {
			return errors.New("could not verify existing native content")
		}
	}
	return syncNativeStore(root)
}

func syncNativeStore(root *os.Root) error {
	// Windows does not expose a directory flush via File.Sync.
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
