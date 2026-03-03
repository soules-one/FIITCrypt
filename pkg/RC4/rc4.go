package rc4

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

type gen struct {
	s [256]byte
	i byte
	j byte
}

func (g *gen) reset(key []byte) error {
	if len(key) == 0 {
		return errors.New("key is empty")
	}
	if len(key) > 256 {
		return fmt.Errorf("invalid key size: %d", len(key))
	}
	var i byte
	for {
		g.s[i] = i
		if i == 255 {
			break
		}
		i++
	}
	var j byte
	i = 0
	for {
		j += g.s[i] + key[int(i)%len(key)]
		g.s[i], g.s[j] = g.s[j], g.s[i]
		if i == 255 {
			break
		}
		i++
	}
	g.i = 0
	g.j = 0
	return nil
}

func (g *gen) next() byte {
	g.i++
	g.j += g.s[g.i]
	g.s[g.i], g.s[g.j] = g.s[g.j], g.s[g.i]
	return g.s[byte(g.s[g.i]+g.s[g.j])]
}

type RC4 struct {
	key    []byte
	g      gen
	input  chan []byte
	output chan []byte
	done   chan struct{}
	wg     sync.WaitGroup
}

func New() *RC4 {
	return &RC4{}
}

func (r *RC4) Init(key []byte) error {
	if len(key) == 0 || len(key) > 256 {
		return fmt.Errorf("invalid key size: %d", len(key))
	}
	r.key = make([]byte, len(key))
	copy(r.key, key)
	r.g = gen{}
	if err := r.g.reset(r.key); err != nil {
		return err
	}
	r.Start()
	go r.process()
	return nil
}

func (r *RC4) Claim() {
	r.wg.Wait()
	r.wg.Add(1)
}
func (r *RC4) Free() {
	r.wg.Done()
}

func (r *RC4) Start() {
	r.done = make(chan struct{})
	r.input = make(chan []byte, 100)
	r.output = make(chan []byte, 100)
}

func (r *RC4) Stop() {
	close(r.input)
}

func (r *RC4) process() {
	for value := range r.input {
		n := len(value)
		res := make([]byte, n)
		for i := 0; i < n; i++ {
			res[i] = value[i] ^ r.g.next()
		}
		r.output <- res
	}
	close(r.done)
	close(r.output)
}

func (r *RC4) SendBytes(input []byte) {
	select {
	case <-r.done:
	default:
		r.input <- input
	}
}
func (r *RC4) RecieveBytes() []byte {
	return <-r.output
}

func (r *RC4) Encrypt(input []byte) ([]byte, error) {
	r.Claim()
	defer r.Free()
	r.SendBytes(input)
	return r.RecieveBytes(), nil
}

func (r *RC4) Decrypt(input []byte) ([]byte, error) {
	r.Claim()
	defer r.Free()
	r.SendBytes(input)
	return r.RecieveBytes(), nil
}

func (r *RC4) ProcessFile(inputPath, outputPath string) error {
	r.Claim()
	defer r.Free()
	inputFile, err := os.Open(inputPath)
	if err != nil {
		return fmt.Errorf("failed to open input file: %w", err)
	}
	defer inputFile.Close()

	outputFile, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("failed to create output file: %w", err)
	}
	defer outputFile.Close()

	errors := make(chan error, 2)
	defer close(errors)
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer r.Stop()

		reader := bufio.NewReader(inputFile)
		buffer := make([]byte, 32*1024)

		for {
			n, err := reader.Read(buffer)
			if n > 0 {
				data := make([]byte, n)
				copy(data, buffer[:n])
				r.SendBytes(data)
			}
			if err == io.EOF {
				return
			}
			if err != nil {
				errors <- fmt.Errorf("read error: %w", err)
				return
			}
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()

		writer := bufio.NewWriter(outputFile)
		defer writer.Flush()

		for {
			data := r.RecieveBytes()
			if data == nil {
				return
			}
			if _, err := writer.Write(data); err != nil {
				errors <- fmt.Errorf("write error: %w", err)
				return
			}
		}
	}()

	wg.Wait()
	select {
	case err, ok := <-errors:
		if ok {
			return err
		}
		return nil
	default:
		return nil
	}
}
