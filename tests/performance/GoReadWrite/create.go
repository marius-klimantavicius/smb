package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"
)

type fileCycle struct {
	create time.Duration
	write  time.Duration
	close  time.Duration
	total  time.Duration
}

type fileCycleRun struct {
	fixture *benchmarkFile
	names   []string
	samples []fileCycle
	err     error
}

func measureFileCycles(files []*benchmarkFile, operation string, count int) error {
	expectDenied := operation == "create-denied-write-close"
	ready := make(chan struct{}, len(files))
	start := make(chan struct{})
	done := make(chan *fileCycleRun, len(files))
	for _, file := range files {
		trial := &fileCycleRun{
			fixture: file,
			names:   make([]string, count),
			samples: make([]fileCycle, count),
		}
		for index := range trial.names {
			trial.names[index] = fmt.Sprintf("%s-cycle-%d", file.name, index)
		}
		go func(trial *fileCycleRun) {
			ready <- struct{}{}
			<-start
			for index, name := range trial.names {
				binary.LittleEndian.PutUint64(trial.fixture.input, uint64(index))
				trial.samples[index], trial.err = trial.fixture.fileCycle(name, expectDenied)
				if trial.err != nil {
					break
				}
			}
			done <- trial
		}(trial)
	}

	for range files {
		<-ready
	}
	begin := time.Now()
	close(start)
	trials := make([]*fileCycleRun, 0, len(files))
	for range files {
		trials = append(trials, <-done)
	}
	elapsed := time.Since(begin)

	for _, trial := range trials {
		if trial.err != nil {
			return trial.err
		}
		if err := trial.verify(expectDenied); err != nil {
			return err
		}
	}

	size := len(files[0].input)
	cycles := count * len(files)
	fmt.Printf("operation=%s clients=%d size=%d cycles=%d elapsed_ms=%.3f cycles_per_second=%.2f",
		operation, len(files), size, cycles, float64(elapsed)/float64(time.Millisecond), float64(cycles)/elapsed.Seconds())
	for _, metric := range []struct {
		name string
		get  func(fileCycle) time.Duration
	}{
		{"cycle", func(c fileCycle) time.Duration { return c.total }},
		{"create", func(c fileCycle) time.Duration { return c.create }},
		{"write", func(c fileCycle) time.Duration { return c.write }},
		{"close", func(c fileCycle) time.Duration { return c.close }},
	} {
		var samples []time.Duration
		for _, trial := range trials {
			for _, sample := range trial.samples {
				samples = append(samples, metric.get(sample))
			}
		}
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		fmt.Printf(" %s_p50_us=%.2f %s_p99_us=%.2f",
			metric.name, percentile(samples, 50), metric.name, percentile(samples, 99))
	}
	fmt.Println()
	return nil
}

func (f *benchmarkFile) fileCycle(name string, expectDenied bool) (fileCycle, error) {
	flags := os.O_RDWR | os.O_CREATE | os.O_TRUNC
	if expectDenied {
		flags = os.O_RDWR | os.O_CREATE | os.O_EXCL
	}
	beforeCreate := time.Now()
	file, err := f.share.OpenFile(name, flags, 0666)
	if err != nil {
		return fileCycle{}, err
	}
	beforeWrite := time.Now()
	n, writeErr := file.WriteAt(f.input, 0)
	beforeClose := time.Now()
	closeErr := file.Close()
	afterClose := time.Now()
	if closeErr != nil {
		return fileCycle{}, closeErr
	}
	if expectDenied {
		// The pinned client maps access denial to os.ErrPermission and returns -1 for a failed WRITE.
		if n != -1 || !errors.Is(writeErr, os.ErrPermission) {
			return fileCycle{}, fmt.Errorf("%s: expected access denied, wrote %d bytes, error %v", name, n, writeErr)
		}
	} else if n != len(f.input) || writeErr != nil {
		return fileCycle{}, fmt.Errorf("%s: expected %d written bytes, wrote %d, error %v", name, len(f.input), n, writeErr)
	}
	return fileCycle{
		create: beforeWrite.Sub(beforeCreate),
		write:  beforeClose.Sub(beforeWrite),
		close:  afterClose.Sub(beforeClose),
		total:  afterClose.Sub(beforeCreate),
	}, nil
}

func (r *fileCycleRun) verify(expectDenied bool) error {
	f := r.fixture
	for index, name := range r.names {
		file, err := f.share.Open(name)
		if err != nil {
			return err
		}
		binary.LittleEndian.PutUint64(f.input, uint64(index))
		// Read only the expected payload and one extra byte to verify the exact file length.
		n, readErr := io.ReadFull(file, f.output)
		valid := expectDenied && n == 0 && readErr == io.EOF
		if !expectDenied && n == len(f.input) && readErr == nil && bytes.Equal(f.input, f.output) {
			n, readErr = file.Read(f.output[:1])
			valid = n == 0 && readErr == io.EOF
		}
		if err := errors.Join(file.Close(), f.share.Remove(name)); err != nil {
			return err
		}
		if !valid {
			return fmt.Errorf("%s: data or length mismatch after CLOSE", name)
		}
	}
	return nil
}
