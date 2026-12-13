package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/tokenonaut/vetomesh/internal/exporters"
	"github.com/tokenonaut/vetomesh/pkg/plugin"
)

func runExport(args []string, out, diagnostics io.Writer) int {
	if len(args) == 3 && args[0] == "native-ref-v1" {
		data, err := restoreNative(args[2], args[1])
		if err != nil {
			fmt.Fprintln(diagnostics, "could not resolve and verify the retained native record")
			return 2
		}
		return writeExport(out, diagnostics, data)
	}
	otlp := len(args) == 3 && args[0] == exporters.OTLPLogsProfile
	normalized := len(args) == 5 && (args[0] == exporters.ECSProfile || args[0] == exporters.OCSFProfile) && args[3] == "--native-store"
	if (!otlp && !normalized) || (args[1] != "json" && args[1] != "protobuf") {
		fmt.Fprintln(diagnostics, "usage: vetomesh export otlp-logs-v1 (json|protobuf) FILE")
		fmt.Fprintln(diagnostics, "       vetomesh export (ecs-9.5-v1|ocsf-1.10-v1) (json|protobuf) FILE --native-store DIR")
		fmt.Fprintln(diagnostics, "       vetomesh export native-ref-v1 SHA256 DIR")
		return 2
	}
	source, err := readNativeFile(args[2])
	if err != nil {
		fmt.Fprintln(diagnostics, "could not read a nonempty regular file of at most 4 MiB")
		return 2
	}
	var data []byte
	var ref exporters.NativeReference
	if otlp {
		data, err = exporters.MapOTLPLogs(source, args[1])
	} else {
		data, ref, err = exporters.MapNormalized(args[0], source, args[1])
	}
	if err != nil {
		fmt.Fprintln(diagnostics, "input does not match the v1alpha1 NativeEnvelope mapping")
		return 1
	}
	if normalized {
		if err := retainNative(args[4], ref.Digest, source); err != nil {
			fmt.Fprintln(diagnostics, "could not store and verify the native record")
			return 2
		}
	}
	return writeExport(out, diagnostics, append(data, '\n'))
}

func writeExport(out, diagnostics io.Writer, data []byte) int {
	n, err := out.Write(data)
	if err != nil || n != len(data) {
		fmt.Fprintln(diagnostics, "could not write the export record")
		return 2
	}
	return 0
}

func readNativeFile(path string) ([]byte, error) {
	path, err := exportFilePath(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > plugin.MaxEnvelopeBytes {
		return nil, errors.New("invalid input file")
	}
	file, err := os.OpenFile(path, os.O_RDONLY|exportOpenFlags, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Size() != info.Size() {
		return nil, errors.New("input file changed")
	}
	source, err := io.ReadAll(io.LimitReader(file, plugin.MaxEnvelopeBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(source)) != opened.Size() {
		return nil, errors.New("input size changed")
	}
	return source, nil
}
